import { severityScore } from '../shared/utils.js';

// ── Navigation ─────────────────────────────────────────────────────────────
document.querySelectorAll('.nav-item').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.page').forEach(p => { p.classList.remove('active'); p.classList.add('hidden'); });
    btn.classList.add('active');
    const page = document.getElementById(`page-${btn.dataset.page}`);
    page.classList.remove('hidden');
    page.classList.add('active');
    if (btn.dataset.page === 'recon') loadReconFromCache();
    if (btn.dataset.page === 'history') loadHistory();
  });
});

// ── Secret menu: 5 rapid clicks on logo reveals hidden nav items ───────────
let logoClicks = 0;
let logoTimer  = null;
let menuRevealed = false;

document.querySelector('.sidebar-logo').addEventListener('click', () => {
  logoClicks++;
  clearTimeout(logoTimer);
  logoTimer = setTimeout(() => { logoClicks = 0; }, 1500);

  if (logoClicks >= 5) {
    logoClicks = 0;
    menuRevealed = !menuRevealed;
    document.querySelectorAll('.nav-item.secret').forEach(btn => {
      btn.classList.toggle('revealed', menuRevealed);
    });
  }
});

// ── Dashboard ──────────────────────────────────────────────────────────────
async function loadDashboard() {
  const tabs = await chrome.tabs.query({});
  const allFindings = [];
  for (const tab of tabs) {
    try {
      const f = await msg('GET_FINDINGS', { tabId: tab.id });
      allFindings.push(...f);
    } catch {}
  }
  const sorted = allFindings.sort((a, b) => severityScore(b.severity) - severityScore(a.severity));
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of sorted) if (counts[f.severity] !== undefined) counts[f.severity]++;

  document.getElementById('dash-stats').innerHTML =
    Object.entries(counts).map(([sev, n]) => `
      <div class="dash-stat ${sev}">
        <div class="n">${n}</div>
        <div class="l">${sev}</div>
      </div>`).join('') +
    `<div class="dash-stat"><div class="n" style="color:#eaeaea">${sorted.length}</div><div class="l">Total</div></div>`;

  const tbody = document.getElementById('findings-tbody');
  const noF   = document.getElementById('no-findings');
  if (!sorted.length) { noF.classList.remove('hidden'); return; }
  noF.classList.add('hidden');

  tbody.innerHTML = sorted.map(f => `
    <tr>
      <td><span class="badge ${f.severity}">${f.severity}</span>${confidenceTag(f)}</td>
      <td><strong>${f.library}</strong></td>
      <td><code>${f.version}</code></td>
      <td>${(f.cve||[]).map(c => `<a href="https://nvd.nist.gov/vuln/detail/${c}" target="_blank" style="color:#e94560">${c}</a>`).join('<br>')||'N/A'}</td>
      <td>${f.cvssScore ? `<span class="cvss-badge">${f.cvssScore}</span>` : '—'}</td>
      <td>${f.info}</td>
      <td style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${f.url}">${f.url}</td>
    </tr>`).join('');
}

// Selo "confirmado"/"não confirmado" -- só aparece quando o achado tem
// funções vulneráveis conhecidas pra checar (ver scanner.js functionsConfirmed).
function confidenceTag(f) {
  if (!f.functions || !f.functions.length) return '';
  return f.confirmed
    ? ` <span title="Uso de ${f.functions.join(', ')} encontrado no código da página" style="font-size:9px;color:#55efc4">✓ confirmado</span>`
    : ` <span title="Versão vulnerável, mas uso de ${f.functions.join(', ')} não encontrado — possível falso-positivo" style="font-size:9px;color:#fdcb6e">? não confirmado</span>`;
}

// ── History ────────────────────────────────────────────────────────────────
async function loadHistory() {
  const history = await msg('GET_HISTORY');
  const tbody = document.getElementById('history-tbody');
  const noH   = document.getElementById('no-history');
  if (!history.length) { noH.classList.remove('hidden'); tbody.innerHTML = ''; return; }
  noH.classList.add('hidden');
  tbody.innerHTML = history.map(f => `
    <tr>
      <td><span class="badge ${f.severity}">${f.severity}</span>${confidenceTag(f)}</td>
      <td><strong>${f.library}</strong></td>
      <td><code>${f.version}</code></td>
      <td>${(f.cve||[]).map(c => `<a href="https://nvd.nist.gov/vuln/detail/${c}" target="_blank" style="color:#e94560">${c}</a>`).join('<br>')||'N/A'}</td>
      <td>${f.info}</td>
      <td style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${f.pageUrl||f.url}">${f.pageUrl||f.url}</td>
      <td style="white-space:nowrap;color:#888;font-size:11px">${new Date(f.timestamp).toLocaleString()}</td>
    </tr>`).join('');
}

document.getElementById('btn-clear-history').addEventListener('click', async () => {
  if (!confirm('Clear all persisted HIGH/CRITICAL history?')) return;
  await msg('CLEAR_HISTORY');
  loadHistory();
});

// ── Recon ──────────────────────────────────────────────────────────────────
document.getElementById('btn-run-recon').addEventListener('click', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;

  const loading = document.getElementById('recon-loading');
  const btn     = document.getElementById('btn-run-recon');
  btn.disabled  = true;
  loading.classList.remove('hidden');

  try {
    const result = await msg('FULL_RECON', { url: tab.url, tabId: tab.id });
    renderRecon(result, tab.url);
  } catch (e) {
    console.error(e);
  } finally {
    btn.disabled = false;
    loading.classList.add('hidden');
  }
});

async function loadReconFromCache() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  const stored = await chrome.storage.session.get(`recon_${tab.id}`);
  const result = stored[`recon_${tab.id}`];
  if (result) renderRecon(result, tab.url);

  // Also show security header findings
  const findings = await msg('GET_FINDINGS', { tabId: tab.id });
  const headerFindings = findings.filter(f => f.category === 'security-headers');
  renderSecurityHeaders(headerFindings);
}

function renderRecon(result, url) {
  renderSubdomains(result?.subdomains);
  renderURLScan(result?.urlscan);
  renderVirusTotal(result?.virustotal);
}

function renderSubdomains(data) {
  const el = document.getElementById('subdomain-list');
  if (!data?.subdomains?.length) {
    el.innerHTML = '<span class="recon-empty">No subdomains found.</span>'; return;
  }
  el.innerHTML = `
    <div class="recon-meta">Found <strong>${data.count}</strong> subdomains via ${data.source}</div>
    <div class="subdomain-grid">
      ${data.subdomains.slice(0, 100).map(s => `<span class="subdomain-tag">${s}</span>`).join('')}
    </div>
    ${data.count > 100 ? `<div class="recon-meta">…and ${data.count - 100} more</div>` : ''}`;
}

function renderURLScan(data) {
  const el = document.getElementById('urlscan-list');
  if (!data?.scans?.length) {
    el.innerHTML = '<span class="recon-empty">No recent scans found.</span>'; return;
  }
  el.innerHTML = data.scans.map(s => `
    <div class="scan-row">
      <div class="scan-header">
        <span class="scan-date">${new Date(s.date).toLocaleDateString()}</span>
        <span class="scan-ip">${s.ip || '—'}</span>
        <span class="scan-country">${s.country || ''}</span>
        ${s.malicious ? '<span class="badge critical">MALICIOUS</span>' : '<span class="badge low">clean</span>'}
      </div>
      <div class="scan-url">${s.url || '—'}</div>
      ${s.server ? `<div class="scan-server">Server: <code>${s.server}</code></div>` : ''}
      ${s.tags?.length ? `<div class="scan-tags">${s.tags.map(t => `<span class="tag">${t}</span>`).join('')}</div>` : ''}
    </div>`).join('');
}

function renderVirusTotal(data) {
  const el = document.getElementById('vt-result');
  if (!data) { el.innerHTML = '<span class="recon-empty">Requires VirusTotal API key in Settings.</span>'; return; }
  if (data.error) { el.innerHTML = `<span class="recon-empty">${data.error}</span>`; return; }

  const repColor = data.reputation > 0 ? '#00b894' : data.reputation < 0 ? '#d63031' : '#636e72';
  el.innerHTML = `
    <div class="vt-grid">
      <div class="vt-stat">
        <div class="vt-n" style="color:${repColor}">${data.reputation}</div>
        <div class="vt-l">Reputation</div>
      </div>
      <div class="vt-stat">
        <div class="vt-n" style="color:${data.malicious>0?'#d63031':'#00b894'}">${data.malicious}</div>
        <div class="vt-l">Malicious</div>
      </div>
      <div class="vt-stat">
        <div class="vt-n" style="color:${data.suspicious>0?'#fdcb6e':'#00b894'}">${data.suspicious}</div>
        <div class="vt-l">Suspicious</div>
      </div>
      <div class="vt-stat">
        <div class="vt-n" style="color:#00b894">${data.harmless}</div>
        <div class="vt-l">Harmless</div>
      </div>
    </div>
    ${data.registrar ? `<div class="vt-detail">Registrar: <strong>${data.registrar}</strong></div>` : ''}
    ${data.tags?.length ? `<div class="vt-detail">Tags: ${data.tags.map(t=>`<span class="tag">${t}</span>`).join('')}</div>` : ''}
    ${Object.keys(data.categories||{}).length ? `<div class="vt-detail">Categories: ${Object.values(data.categories).join(', ')}</div>` : ''}`;
}

function renderSecurityHeaders(findings) {
  const el = document.getElementById('headers-list');
  if (!findings.length) {
    el.innerHTML = '<span class="recon-empty">No header findings yet. Browse a page first.</span>'; return;
  }
  el.innerHTML = findings.map(f => `
    <div class="header-finding ${f.severity}">
      <div class="header-top">
        <span class="badge ${f.severity}">${f.severity}</span>
        <strong>${f.library}</strong>
      </div>
      <div class="header-info">${f.info}</div>
      ${f.recommendation ? `<div class="header-rec"><code>${f.recommendation}</code></div>` : ''}
    </div>`).join('');
}

// ── Scope ──────────────────────────────────────────────────────────────────
async function loadScope() {
  const scope = await msg('GET_SCOPE');
  document.getElementById('scope-enabled').checked  = scope.enabled;
  document.getElementById('scope-platform').value   = scope.platform || 'manual';
  document.getElementById('scope-domains').value    = (scope.domains||[]).join('\n');
}

document.getElementById('btn-save-scope').addEventListener('click', async () => {
  await msg('SET_SCOPE', {
    data: {
      enabled:  document.getElementById('scope-enabled').checked,
      platform: document.getElementById('scope-platform').value,
      domains:  document.getElementById('scope-domains').value.split('\n').map(d=>d.trim()).filter(Boolean)
    }
  });
  showSaved('scope-saved');
});

// ── Settings ───────────────────────────────────────────────────────────────
async function loadSettings() {
  const s = await msg('GET_SETTINGS');
  document.getElementById('set-deep-scan').checked     = s.deepScan !== false;
  document.getElementById('set-osv-enrich').checked    = s.osvEnrich !== false;
  document.getElementById('set-show-unknown').checked  = !!s.showUnknown;
  document.getElementById('set-notifications').checked = s.notifications !== false;
  document.getElementById('set-nvd-key').value         = s.nvdApiKey || '';
  document.getElementById('set-urlscan-key').value     = s.urlscanApiKey || '';
  document.getElementById('set-vt-key').value          = s.virusTotalApiKey || '';
  document.getElementById('set-discord-webhook').value = s.discordWebhook || '';
  document.getElementById('set-discord-info').checked  = s.discordAlertInfo !== false;
}

document.getElementById('btn-save-settings').addEventListener('click', async () => {
  await msg('SET_SETTINGS', {
    data: {
      deepScan:         document.getElementById('set-deep-scan').checked,
      osvEnrich:        document.getElementById('set-osv-enrich').checked,
      showUnknown:      document.getElementById('set-show-unknown').checked,
      notifications:    document.getElementById('set-notifications').checked,
      nvdApiKey:        document.getElementById('set-nvd-key').value.trim(),
      urlscanApiKey:    document.getElementById('set-urlscan-key').value.trim(),
      virusTotalApiKey: document.getElementById('set-vt-key').value.trim(),
      discordWebhook:   document.getElementById('set-discord-webhook').value.trim(),
      discordAlertInfo: document.getElementById('set-discord-info').checked,
    }
  });
  showSaved('settings-saved');
});

// ── About version ──────────────────────────────────────────────────────────
document.getElementById('about-version').textContent =
  `AveHunter v${chrome.runtime.getManifest().version} — Built for bug bounty hunters`;

// ── Helpers ────────────────────────────────────────────────────────────────
function showSaved(id) {
  const el = document.getElementById(id);
  el.classList.remove('hidden');
  setTimeout(() => el.classList.add('hidden'), 2000);
}

function msg(type, extra = {}) {
  return new Promise(resolve => chrome.runtime.sendMessage({ type, ...extra }, resolve));
}

loadDashboard();
loadScope();
loadSettings();
