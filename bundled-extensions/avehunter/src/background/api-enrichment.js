// ── API Enrichment Module ──────────────────────────────────────────────────
// OSV.dev, NVD, SecurityHeaders, crt.sh, URLScan, VirusTotal

const OSV_API     = 'https://api.osv.dev/v1/query';
const NVD_API     = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const SECHDRS_API = 'https://securityheaders.com/?q=';
const CRTSH_API   = 'https://crt.sh/?q=';
const URLSCAN_API = 'https://urlscan.io/api/v1/search/?q=domain:';
const VT_API      = 'https://www.virustotal.com/api/v3/domains/';

// ── OSV.dev enrichment ─────────────────────────────────────────────────────
export async function osvEnrich(packageName, version) {
  try {
    const res = await fetch(OSV_API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        version,
        package: { name: packageName, ecosystem: 'npm' }
      })
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data.vulns?.length) return null;

    return data.vulns.map(v => ({
      id: v.id,
      summary: v.summary || '',
      severity: v.severity?.[0]?.score || null,
      severityType: v.severity?.[0]?.type || null,
      aliases: v.aliases || [],
      published: v.published,
      modified: v.modified,
      references: (v.references || []).map(r => r.url).slice(0, 5)
    }));
  } catch {
    return null;
  }
}

// ── NVD CVE enrichment ─────────────────────────────────────────────────────
export async function nvdEnrich(cveId, apiKey = null) {
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (apiKey) headers['apiKey'] = apiKey;

    const res = await fetch(`${NVD_API}?cveId=${cveId}`, { headers });
    if (!res.ok) return null;
    const data = await res.json();

    const item = data.vulnerabilities?.[0]?.cve;
    if (!item) return null;

    const metrics = item.metrics?.cvssMetricV31?.[0] ||
                    item.metrics?.cvssMetricV30?.[0] ||
                    item.metrics?.cvssMetricV2?.[0];

    const desc = item.descriptions?.find(d => d.lang === 'en')?.value || '';

    return {
      id: cveId,
      description: desc,
      cvssScore: metrics?.cvssData?.baseScore || null,
      cvssVector: metrics?.cvssData?.vectorString || null,
      severity: metrics?.cvssData?.baseSeverity || null,
      cwe: item.weaknesses?.[0]?.description?.[0]?.value || null,
      references: (item.references || []).map(r => r.url).slice(0, 5),
      published: item.published,
      lastModified: item.lastModified
    };
  } catch {
    return null;
  }
}

// ── SecurityHeaders check ──────────────────────────────────────────────────
export async function checkSecurityHeaders(url) {
  try {
    const origin = new URL(url).origin;

    // Fetch the page and inspect response headers via service worker
    // We capture headers in webRequest listener (see worker.js)
    // This function analyses cached headers
    const cached = await getCachedHeaders(origin);
    if (!cached) return null;

    return analyseSecurityHeaders(cached, origin);
  } catch {
    return null;
  }
}

export function analyseSecurityHeaders(headers, url) {
  const h = {};
  for (const { name, value } of headers) h[name.toLowerCase()] = value;

  const findings = [];

  const checks = [
    {
      header: 'content-security-policy',
      severity: 'low',
      cve: [],
      info: 'Content-Security-Policy ausente — hardening recomendado; isso não confirma XSS',
      recommendation: "Add: Content-Security-Policy: default-src 'self'",
    },
    {
      header: 'strict-transport-security',
      severity: 'info',
      cve: [],
      info: 'HSTS não observado — revisar somente quando o alvo usa HTTPS',
      recommendation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains',
      skip_if: () => /^http:/i.test(url),
    },
    {
      header: 'x-frame-options',
      severity: 'low',
      cve: [],
      info: 'Missing X-Frame-Options — site may be vulnerable to Clickjacking',
      recommendation: 'Add: X-Frame-Options: DENY',
      skip_if: h => h['content-security-policy']?.includes('frame-ancestors'),
    },
    {
      header: 'x-content-type-options',
      severity: 'info',
      cve: [],
      info: 'Missing X-Content-Type-Options — allows MIME-type sniffing attacks',
      recommendation: 'Add: X-Content-Type-Options: nosniff',
    },
    {
      header: 'referrer-policy',
      severity: 'info',
      cve: [],
      info: 'Missing Referrer-Policy — may leak sensitive URL data to third parties',
      recommendation: 'Add: Referrer-Policy: strict-origin-when-cross-origin',
    },
    {
      header: 'permissions-policy',
      severity: 'info',
      cve: [],
      info: 'Missing Permissions-Policy — browser features not restricted',
      recommendation: "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
  ];

  for (const check of checks) {
    if (check.skip_if?.(h)) continue;
    if (!h[check.header]) {
      findings.push({
        library: 'HTTP Headers',
        version: 'missing',
        severity: check.severity,
        cve: check.cve,
        ghsa: null,
        info: check.info,
        recommendation: check.recommendation,
        functions: [],
        source: url,
        detectionMethod: 'http-header-analysis',
        url,
        timestamp: Date.now(),
        category: 'security-headers'
      });
    }
  }

  // Check for dangerous header values
  if (h['content-security-policy']) {
    const csp = h['content-security-policy'];
    if (csp.includes("'unsafe-inline'")) {
      findings.push({
        library: 'Content-Security-Policy',
        version: 'misconfigured',
        severity: 'info',
        cve: [],
        ghsa: null,
        info: "CSP contains 'unsafe-inline' — reduces XSS protection significantly",
        recommendation: "Remove 'unsafe-inline' from CSP directives",
        functions: [],
        source: url, detectionMethod: 'http-header-analysis',
        url, timestamp: Date.now(), category: 'security-headers'
      });
    }
    if (csp.includes("'unsafe-eval'")) {
      findings.push({
        library: 'Content-Security-Policy',
        version: 'misconfigured',
        severity: 'info',
        cve: [],
        ghsa: null,
        info: "CSP contains 'unsafe-eval' — allows dynamic code execution, increases XSS risk",
        recommendation: "Remove 'unsafe-eval' from CSP directives",
        functions: [],
        source: url, detectionMethod: 'http-header-analysis',
        url, timestamp: Date.now(), category: 'security-headers'
      });
    }
    const executableDirectives = csp.split(';')
      .map(part => part.trim())
      .filter(part => /^(default-src|script-src)\b/i.test(part));
    if (executableDirectives.some(part => /\*/.test(part))) {
      findings.push({
        library: 'Content-Security-Policy',
        version: 'misconfigured',
        severity: 'info',
        cve: [],
        ghsa: null,
        info: 'CSP usa wildcard em default-src/script-src — revisar a política; não confirma injeção',
        recommendation: 'Replace wildcards with specific allowed origins',
        functions: [],
        source: url, detectionMethod: 'http-header-analysis',
        url, timestamp: Date.now(), category: 'security-headers'
      });
    }
  }

  return findings;
}

// ── crt.sh subdomain enumeration ───────────────────────────────────────────
export async function crtshLookup(domain) {
  try {
    const hostname = new URL(domain).hostname.replace(/^www\./, '');
    const res = await fetch(
      `https://crt.sh/?q=%.${hostname}&output=json`,
      { headers: { 'Accept': 'application/json' } }
    );
    if (!res.ok) return null;
    const data = await res.json();

    const subdomains = new Set();
    for (const cert of data) {
      const names = cert.name_value?.split('\n') || [];
      for (const name of names) {
        const clean = name.trim().replace(/^\*\./, '');
        if (clean && clean.endsWith(hostname) && !clean.includes('*')) {
          subdomains.add(clean);
        }
      }
    }

    const sorted = [...subdomains].sort();
    return {
      domain: hostname,
      subdomains: sorted,
      count: sorted.length,
      source: 'crt.sh (Certificate Transparency)',
      timestamp: Date.now()
    };
  } catch {
    return null;
  }
}

// ── URLScan.io lookup ──────────────────────────────────────────────────────
export async function urlscanLookup(domain, apiKey = null) {
  try {
    const hostname = new URL(domain).hostname.replace(/^www\./, '');
    const headers = { 'Content-Type': 'application/json' };
    if (apiKey) headers['API-Key'] = apiKey;

    const res = await fetch(`${URLSCAN_API}${hostname}&size=5`, { headers });
    if (!res.ok) return null;
    const data = await res.json();

    if (!data.results?.length) return { domain: hostname, scans: [], count: 0 };

    const scans = data.results.slice(0, 5).map(r => ({
      id: r._id,
      url: r.page?.url,
      ip: r.page?.ip,
      country: r.page?.country,
      server: r.page?.server,
      technologies: r.page?.domain,
      screenshot: r.screenshot,
      date: r.task?.time,
      malicious: r.verdicts?.overall?.malicious || false,
      score: r.verdicts?.overall?.score || 0,
      tags: r.verdicts?.overall?.tags || []
    }));

    return { domain: hostname, scans, count: data.total, source: 'urlscan.io' };
  } catch {
    return null;
  }
}

// ── VirusTotal lookup ──────────────────────────────────────────────────────
export async function virusTotalLookup(domain, apiKey) {
  if (!apiKey) return null;
  try {
    const hostname = new URL(domain).hostname.replace(/^www\./, '');
    const res = await fetch(`${VT_API}${hostname}`, {
      headers: { 'x-apikey': apiKey }
    });
    if (!res.ok) return null;
    const data = await res.json();
    const attr = data.data?.attributes;
    if (!attr) return null;

    return {
      domain: hostname,
      reputation: attr.reputation,
      malicious: attr.last_analysis_stats?.malicious || 0,
      suspicious: attr.last_analysis_stats?.suspicious || 0,
      harmless: attr.last_analysis_stats?.harmless || 0,
      categories: attr.categories || {},
      tags: attr.tags || [],
      registrar: attr.registrar || null,
      creationDate: attr.creation_date || null,
      lastAnalysis: attr.last_analysis_date || null,
      source: 'VirusTotal'
    };
  } catch {
    return null;
  }
}

// ── Header cache helpers ───────────────────────────────────────────────────
const headerCache = new Map();

export function cacheHeaders(origin, headers) {
  headerCache.set(origin, { headers, ts: Date.now() });
}

async function getCachedHeaders(origin) {
  const cached = headerCache.get(origin);
  if (cached && Date.now() - cached.ts < 5 * 60 * 1000) return cached.headers;
  return null;
}
