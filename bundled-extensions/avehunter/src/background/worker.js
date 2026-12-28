import { compareVersions } from '../shared/utils.js';
import {
  osvEnrich, nvdEnrich, analyseSecurityHeaders,
  crtshLookup, urlscanLookup, virusTotalLookup, cacheHeaders
} from './api-enrichment.js';

(() => {
  const _setBadgeText = chrome.action.setBadgeText.bind(chrome.action);
  chrome.action.setBadgeText = (details) => {
    try {
      console.log(
        "__AVE_ALERT__" +
          JSON.stringify({
            tabId:
              details && typeof details.tabId === "number"
                ? details.tabId
                : null,
            text: (details && details.text) || "",
          }),
      );
    } catch {}
    return _setBadgeText(details);
  };
})();

const CACHE_TTL = 6 * 60 * 60 * 1000;

// ── Bootstrap ──────────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(async () => {
  await loadBuiltinSignatures();
  chrome.alarms.create('refreshVulnDB', { periodInMinutes: 360 });
});

chrome.alarms.onAlarm.addListener(async alarm => {
  if (alarm.name === 'refreshVulnDB') await refreshFromOSV();
});

// ── HTTP header interception ───────────────────────────────────────────────
chrome.webRequest.onResponseStarted.addListener(
  async (details) => {
    if (details.tabId < 0) return;
    const headers = details.responseHeaders || [];

    // Cache all headers for security analysis
    try {
      const origin = new URL(details.url).origin;
      cacheHeaders(origin, headers);

      // Run security headers analysis on main frame only
      if (details.type === 'main_frame') {
        const findings = analyseSecurityHeaders(headers, details.url);
        if (findings.length) {
          chrome.tabs.get(details.tabId, tab => {
            if (!chrome.runtime.lastError) handleFindings(findings, tab);
          });
        }
      }
    } catch {}

    // x-powered-by: Next.js detection
    const poweredBy = headers.find(h => h.name.toLowerCase() === 'x-powered-by');
    if (poweredBy) {
      const m = poweredBy.value.match(/Next\.js\s*([0-9]+\.[0-9]+\.[0-9]+)?/i);
      if (m) {
        const version = m[1] || 'unknown-nextjs';
        notifyNextJS(details.tabId, version, details.url, 'x-powered-by header');
      }
    }
  },
  { urls: ['<all_urls>'], types: ['main_frame', 'sub_frame', 'xmlhttprequest', 'script'] },
  ['responseHeaders']
);

async function notifyNextJS(tabId, version, source, method) {
  const sigs = await getSignatures();
  if (!sigs) return;
  const lib = sigs.libraries.find(l => l.name === 'next.js');
  if (!lib) return;

  const findings = [];
  for (const vuln of lib.vulnerabilities) {
    if (version === 'unknown-nextjs') {
      findings.push(buildGenericFinding('next.js', 'unknown', vuln, source, method, true));
      break;
    }
    if (!isVulnerableCheck(version, vuln)) continue;
    findings.push(buildGenericFinding('next.js', version, vuln, source, method, false));
  }
  if (findings.length) {
    chrome.tabs.get(tabId, tab => {
      if (!chrome.runtime.lastError) handleFindings(findings, tab);
    });
  }
}

function buildGenericFinding(library, version, vuln, source, method, unknown) {
  const potentialSeverity = vuln.severity;
  return {
    library, version, versionUnknown: unknown,
    severity: unknown ? 'info' : downgradeSeverity(potentialSeverity),
    potentialSeverity,
    confidence: 'low',
    cve: vuln.cve || [], ghsa: vuln.ghsa || null,
    info: unknown
      ? `${library} detected via HTTP header — version undetermined`
      : vuln.info,
    functions: vuln.functions || [],
    source, detectionMethod: method, url: source, timestamp: Date.now()
  };
}

function downgradeSeverity(severity) {
  return { critical: 'high', high: 'medium', medium: 'low', low: 'info' }[severity] || 'info';
}

// ── Message router ─────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((msg, sender, respond) => {
  (async () => {
    switch (msg.type) {
      case 'FINDINGS':       await handleFindings(msg.data, sender.tab); respond({ ok: true }); break;
      case 'GET_FINDINGS':   respond(await getFindings(msg.tabId)); break;
      case 'CLEAR_FINDINGS': await clearFindings(msg.tabId); respond({ ok: true }); break;
      case 'GET_SIGNATURES': respond(await getSignatures()); break;
      case 'GET_SCOPE':      respond(await getScope()); break;
      case 'SET_SCOPE':      await setScope(msg.data); respond({ ok: true }); break;
      case 'GET_SETTINGS':   respond(await getSettings()); break;
      case 'SET_SETTINGS':   await setSettings(msg.data); respond({ ok: true }); break;
      case 'EXPORT':         respond(await exportFindings(msg.tabId, msg.format)); break;
      case 'GET_HISTORY':    respond((await chrome.storage.local.get('history')).history || []); break;
      case 'CLEAR_HISTORY':  await chrome.storage.local.set({ history: [] }); respond({ ok: true }); break;

      // API enrichment messages
      case 'OSV_ENRICH':     respond(await osvEnrich(msg.pkg, msg.version)); break;
      case 'NVD_ENRICH':     respond(await nvdEnrichWithKey(msg.cveId)); break;
      case 'CRTSH_LOOKUP':   respond(await crtshLookup(msg.url)); break;
      case 'URLSCAN_LOOKUP': respond(await urlscanLookupWithKey(msg.url)); break;
      case 'VT_LOOKUP':      respond(await virusTotalLookupWithKey(msg.url)); break;
      case 'FULL_RECON':     respond(await fullRecon(msg.url, msg.tabId)); break;

      default: respond({ error: 'unknown message type' });
    }
  })();
  return true;
});

// ── API wrappers with stored keys ──────────────────────────────────────────
async function nvdEnrichWithKey(cveId) {
  const s = await getSettings();
  return nvdEnrich(cveId, s.nvdApiKey || null);
}

async function urlscanLookupWithKey(url) {
  const s = await getSettings();
  return urlscanLookup(url, s.urlscanApiKey || null);
}

async function virusTotalLookupWithKey(url) {
  const s = await getSettings();
  if (!s.virusTotalApiKey) return { error: 'No VirusTotal API key configured' };
  return virusTotalLookup(url, s.virusTotalApiKey);
}

// ── Full recon (all APIs at once) ──────────────────────────────────────────
async function fullRecon(url, tabId) {
  const settings = await getSettings();
  const results = {};

  const [crtsh, urlscan, vt] = await Promise.allSettled([
    crtshLookup(url),
    urlscanLookupWithKey(url),
    settings.virusTotalApiKey ? virusTotalLookupWithKey(url) : Promise.resolve(null)
  ]);

  results.subdomains = crtsh.status === 'fulfilled' ? crtsh.value : null;
  results.urlscan    = urlscan.status === 'fulfilled' ? urlscan.value : null;
  results.virustotal = vt.status === 'fulfilled' ? vt.value : null;

  // Enrich existing findings with OSV + NVD
  const findings = await getFindings(tabId);
  const enriched = [];
  for (const f of findings) {
    if (f.cve?.length && settings.osvEnrich !== false) {
      const osvData = await osvEnrich(f.library, f.version);
      if (osvData?.length) f.osvData = osvData;
    }
    if (f.cve?.length && settings.nvdApiKey) {
      const nvd = await nvdEnrichWithKey(f.cve[0]);
      if (nvd) {
        f.cvssScore  = nvd.cvssScore;
        f.cvssVector = nvd.cvssVector;
        f.cweId      = nvd.cwe;
        f.nvdDesc    = nvd.description;
      }
    }
    enriched.push(f);
  }

  if (enriched.length) {
    const key = tabId ? `findings_${tabId}` : null;
    if (key) await chrome.storage.session.set({ [key]: enriched });
  }

  await chrome.storage.session.set({ [`recon_${tabId}`]: results });
  return results;
}

// ── Tab management ─────────────────────────────────────────────────────────
chrome.tabs.onUpdated.addListener(async (tabId, info) => {
  if (info.status !== 'complete') return;
  await clearFindings(tabId);
  updateBadge(tabId, []);
});

// ── Findings handling ──────────────────────────────────────────────────────
async function handleFindings(findings, tab) {
  if (!findings?.length || !tab?.id) return;
  const key = `findings_${tab.id}`;
  const stored = await chrome.storage.session.get(key);
  const existing = stored[key] || [];
  const merged = mergeFindingsList(existing, findings);
  await chrome.storage.session.set({ [key]: merged });
  updateBadge(tab.id, merged);

  const settings = await getSettings();
  const newFindings = findings.filter(f =>
    !existing.find(e => findingKey(e) === findingKey(f))
  );
  if (!newFindings.length) return;

  // chrome.storage.session zera quando o navegador fecha -- achados HIGH/CRITICAL
  // ficam também num histórico persistente (storage.local), pra sobreviver a reinícios.
  await persistSevereFindings(newFindings, tab.url);

  // ── Browser notifications ──────────────────────────────────────────────
  if (settings.notifications) {
    const alertable = newFindings.filter(f =>
      ['critical', 'high', 'medium', 'info'].includes(f.severity)
    );
    if (alertable.length && chrome.notifications?.create) {
      const worst = alertable.sort((a, b) => severityRank(b) - severityRank(a))[0];
      chrome.notifications.create(`avehunter_${tab.id}_${Date.now()}`, {
        type: 'basic',
        iconUrl: '../../icons/icon48.png',
        title: `AveHunter — ${worst.severity.toUpperCase()} detected`,
        message: `${worst.library} ${worst.version}: ${worst.info.slice(0, 100)}`
      });
    }
  }

  // ── Discord webhook ────────────────────────────────────────────────────
  if (settings.discordWebhook) {
    for (const f of newFindings) {
      if (f.severity === 'info' && !settings.discordAlertInfo) continue;
      await sendDiscordAlert(f, tab.url, settings.discordWebhook);
    }
  }
}

function severityRank(f) {
  return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[f.severity] || 0;
}

async function sendDiscordAlert(finding, pageUrl, webhookUrl) {
  const colors = { critical: 0xd63031, high: 0xe17055, medium: 0xf9ca24, low: 0x6c5ce7, info: 0x636e72 };
  const color = colors[finding.severity] || 0x636e72;

  const cveLinks = (finding.cve || [])
    .map(c => `[${c}](https://nvd.nist.gov/vuln/detail/${c})`)
    .join(', ') || 'N/A';

  const fields = [
    { name: 'Library', value: `\`${finding.library} ${finding.version}\``, inline: true },
    { name: 'Severity', value: finding.severity.toUpperCase(), inline: true },
    { name: 'CVE', value: cveLinks, inline: true },
    { name: 'Description', value: finding.info.slice(0, 200), inline: false },
    { name: 'Page', value: pageUrl.slice(0, 200), inline: false },
    { name: 'Detected via', value: finding.detectionMethod || 'unknown', inline: true },
  ];

  if (finding.cvssScore) {
    fields.push({ name: 'CVSS', value: String(finding.cvssScore), inline: true });
  }

  try {
    await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'AveHunter',
        avatar_url: 'https://i.imgur.com/4M34hi2.png',
        embeds: [{
          title: `🔍 ${finding.severity.toUpperCase()} — ${finding.library} ${finding.version}`,
          color,
          fields,
          footer: { text: 'AveHunter v1.0.3 • Bug Bounty Scanner' },
          timestamp: new Date().toISOString()
        }]
      })
    });
  } catch { }
}

const HISTORY_MAX = 500;

async function persistSevereFindings(newFindings, pageUrl) {
  const severe = newFindings.filter(f => ['critical', 'high'].includes(f.severity));
  if (!severe.length) return;
  const data = await chrome.storage.local.get('history');
  const history = data.history || [];
  const existingKeys = new Set(history.map(findingKey));
  for (const f of severe) {
    const fk = findingKey(f);
    if (existingKeys.has(fk)) continue;
    existingKeys.add(fk);
    history.unshift({ ...f, pageUrl });
  }
  await chrome.storage.local.set({ history: history.slice(0, HISTORY_MAX) });
}

function mergeFindingsList(existing, incoming) {
  const map = new Map(existing.map(f => [findingKey(f), f]));
  for (const f of incoming) {
    const key = findingKey(f);
    if (!map.has(key)) map.set(key, f);
  }
  return [...map.values()];
}

function findingKey(f) {
  return `${f.library}@${f.version}::${(f.cve || []).join(',')}::${f.info?.slice(0, 40)}`;
}

function updateBadge(tabId, findings) {
  const total = findings.length;
  if (!total) { chrome.action.setBadgeText({ tabId, text: '' }); return; }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) if (counts[f.severity] !== undefined) counts[f.severity]++;
  const color = counts.critical > 0 ? '#d63031'
              : counts.high > 0    ? '#e17055'
              : counts.medium > 0  ? '#fdcb6e'
              : counts.low > 0     ? '#6c5ce7'
              : '#636e72'; // info = grey
  chrome.action.setBadgeText({ tabId, text: String(total) });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

// ── Storage helpers ────────────────────────────────────────────────────────
async function getFindings(tabId) {
  const data = await chrome.storage.session.get(`findings_${tabId}`);
  return data[`findings_${tabId}`] || [];
}

async function clearFindings(tabId) {
  await chrome.storage.session.remove([`findings_${tabId}`, `recon_${tabId}`]);
  chrome.action.setBadgeText({ tabId: Number(tabId), text: '' });
}

async function getSignatures() {
  const cached = await chrome.storage.local.get('signatures');
  return cached.signatures || null;
}

async function loadBuiltinSignatures() {
  try {
    const url = chrome.runtime.getURL('data/signatures.json');
    const res  = await fetch(url);
    const sigs = await res.json();
    await chrome.storage.local.set({ signatures: sigs, signaturesTs: Date.now() });
  } catch (e) {
    console.error('[AveHunter] Failed to load signatures', e);
  }
}

// NOTA: apesar do nome, isso NÃO consulta a API do OSV.dev pra atualizar
// nada -- só recarrega o mesmo data/signatures.json estático embutido na
// extensão. Enrichment de verdade contra a OSV só acontece sob demanda,
// por achado já existente, via osvEnrich() (mensagem OSV_ENRICH / FULL_RECON).
// Atualizar a base de assinaturas em si continua exigindo publicar uma nova
// versão da extensão.
async function refreshFromOSV() {
  const ts = (await chrome.storage.local.get('signaturesTs')).signaturesTs || 0;
  if (Date.now() - ts < CACHE_TTL) return;
  await loadBuiltinSignatures();
}

async function getScope() {
  const data = await chrome.storage.local.get('scope');
  return data.scope || { enabled: false, domains: [], platform: 'manual' };
}

async function setScope(scope) {
  await chrome.storage.local.set({ scope });
}

async function getSettings() {
  const data = await chrome.storage.local.get('settings');
  // Sem chave default aqui de propósito -- chave de API real embutida no
  // código de uma extensão de navegador é pública assim que alguém instala
  // (dá pra extrair do source ou do chrome.storage.local). Cada usuário
  // configura a própria chave em Settings; sem chave, o enrichment daquela
  // API específica só fica desativado (ver urlscanLookupWithKey/virusTotalLookupWithKey).
  return data.settings || {
    notifications: true, deepScan: true, osvEnrich: true, showUnknown: false,
    nvdApiKey: '',
    urlscanApiKey: '',
    virusTotalApiKey: '',
    discordWebhook: '',
    discordAlertInfo: true
  };
}

async function setSettings(settings) {
  await chrome.storage.local.set({ settings });
}

// ── Vulnerability check ────────────────────────────────────────────────────
function isVulnerableCheck(version, vuln) {
  if (!version) return false;
  const below = vuln.below ? compareVersions(version, vuln.below) < 0 : true;
  const above = vuln.atOrAbove ? compareVersions(version, vuln.atOrAbove) >= 0 : true;
  return below && above;
}

// ── Export ─────────────────────────────────────────────────────────────────
async function exportFindings(tabId, format) {
  const findings = await getFindings(tabId);
  const recon = (await chrome.storage.session.get(`recon_${tabId}`))[`recon_${tabId}`] || null;
  if (format === 'json')      return JSON.stringify({ findings, recon }, null, 2);
  if (format === 'markdown')  return buildMarkdownReport(findings, recon);
  if (format === 'hackerone') return buildHackerOneTemplate(findings);
  return null;
}

function buildMarkdownReport(findings, recon) {
  const date = new Date().toISOString().split('T')[0];
  let md = `# AveHunter Report — ${date}\n\n`;
  md += `**Total findings:** ${findings.length}\n\n`;

  const vulns = findings.filter(f => f.severity !== 'info');
  const info  = findings.filter(f => f.severity === 'info');

  if (vulns.length) {
    md += `## Vulnerabilities\n\n`;
    md += `| Severity | Library | Version | CVE | Description |\n|---|---|---|---|---|\n`;
    for (const f of vulns) {
      md += `| ${f.severity.toUpperCase()} | ${f.library} | ${f.version} | ${(f.cve||[]).join(', ')||'N/A'} | ${f.info} |\n`;
    }
    md += '\n';
  }

  if (info.length) {
    md += `## Informational\n\n`;
    for (const f of info) md += `- **${f.library}**: ${f.info}\n`;
    md += '\n';
  }

  if (recon?.subdomains?.subdomains?.length) {
    md += `## Subdomains (crt.sh)\n\n`;
    md += `Found **${recon.subdomains.count}** subdomains:\n\n`;
    for (const s of recon.subdomains.subdomains.slice(0, 50)) md += `- \`${s}\`\n`;
    md += '\n';
  }

  if (recon?.virustotal) {
    const vt = recon.virustotal;
    md += `## VirusTotal\n\n`;
    md += `- Reputation: ${vt.reputation}\n`;
    md += `- Malicious: ${vt.malicious} | Suspicious: ${vt.suspicious}\n`;
    if (vt.tags?.length) md += `- Tags: ${vt.tags.join(', ')}\n`;
    md += '\n';
  }

  for (const f of vulns) {
    md += `### ${f.library} ${f.version} — ${f.severity.toUpperCase()}\n`;
    if (f.cvssScore) md += `**CVSS:** ${f.cvssScore} (${f.cvssVector || ''})\n`;
    md += `**CVE:** ${(f.cve||[]).map(c => `[${c}](https://nvd.nist.gov/vuln/detail/${c})`).join(', ')||'N/A'}\n`;
    md += `**GHSA:** ${f.ghsa ? `[${f.ghsa}](https://github.com/advisories/${f.ghsa})` : 'N/A'}\n`;
    md += `**Description:** ${f.nvdDesc || f.info}\n`;
    if (f.cweId) md += `**CWE:** ${f.cweId}\n`;
    if (f.recommendation) md += `**Recommendation:** ${f.recommendation}\n`;
    md += `**Source:** ${f.source}\n\n`;
  }
  return md;
}

function buildHackerOneTemplate(findings) {
  const high = findings.filter(f => ['critical','high'].includes(f.severity));
  if (!high.length) return buildMarkdownReport(findings, null);
  const f = high[0];
  const cvss = f.cvssScore ? `CVSS ${f.cvssScore}` : f.severity.toUpperCase();
  return `## Summary
Outdated and vulnerable JavaScript library \`${f.library} ${f.version}\` detected in production.

## Severity
**${f.severity.toUpperCase()}** — ${cvss}
${f.cvssVector ? `Vector: \`${f.cvssVector}\`` : ''}

## Vulnerability Details
**Library:** ${f.library} ${f.version}
**CVE:** ${(f.cve||[]).join(', ')}
${f.cweId ? `**CWE:** ${f.cweId}` : ''}
**Description:** ${f.nvdDesc || f.info}

## Steps to Reproduce
1. Visit [TARGET URL]
2. Open DevTools → Network or Sources tab
3. Observe \`${f.library}\` loaded at version \`${f.version}\`
4. Cross-reference: ${(f.cve||['N/A'])[0]}

## Impact
${f.info}

## Remediation
Upgrade \`${f.library}\` to the latest stable version (above ${f.version}).

## References
${(f.cve||[]).map(c => `- https://nvd.nist.gov/vuln/detail/${c}`).join('\n')}
${f.ghsa ? `- https://github.com/advisories/${f.ghsa}` : ''}
`;
}
