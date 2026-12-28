// AveOne Recon Pro v2 — Content Script
// Autor: AndréV AveOne — aveone.com.br

(function () {
  'use strict';

  const FINGERPRINTS    = window.__AveOneFingerprints    || [];
  const SECRET_PATTERNS = window.__AveOneSecretPatterns  || [];
  const jqVulnDB        = window.__AveOneJqVulns;
  const WAF_SIGS        = window.__AveOneWAF             || [];

  const html     = document.documentElement.innerHTML || '';
  const allText  = html.toLowerCase();
  const scripts  = Array.from(document.querySelectorAll('script[src]'));
  const inlines  = Array.from(document.querySelectorAll('script:not([src])')).map(s => s.textContent).join('\n');
  const allJS    = inlines + '\n' + html;

  function hasGlobal(n) { try { return typeof window[n] !== 'undefined'; } catch { return false; } }
  function pageHas(s)   { return allText.includes(s.toLowerCase()); }

  // ── 1. TECH STACK ──────────────────────────────────────────────────────────
  function detectTechs() {
    const out = [];
    for (const fp of FINGERPRINTS) {
      let found = false;
      if (!found && fp.signals.globals)  found = fp.signals.globals.some(g => hasGlobal(g));
      if (!found && fp.signals.html)     found = fp.signals.html.some(h => pageHas(h));
      if (!found && fp.signals.scripts)  found = fp.signals.scripts.some(p => scripts.some(s => s.src.toLowerCase().includes(p.toLowerCase())));
      if (!found && fp.signals.meta)     found = fp.signals.meta.some(p => Array.from(document.querySelectorAll('meta')).some(m => (m.name+':'+m.content).toLowerCase().includes(p.toLowerCase())));
      if (!found && fp.signals.cookies)  found = fp.signals.cookies.some(c => document.cookie.toLowerCase().includes(c.toLowerCase()));
      if (!found) continue;

      let version = null;
      if (fp.name === 'jQuery') version = detectJQueryVersion();
      else if (fp.versionRegex) { const m = html.match(fp.versionRegex); if (m) version = m[1] || m[0]; }

      out.push({ name: fp.name, category: fp.category, icon: fp.icon, version, bugHunterNote: fp.bugHunterNote });
    }
    return out;
  }

  // ── 2. JQUERY VERSION (multi-method) ───────────────────────────────────────
  function detectJQueryVersion() {
    try { if (window.jQuery?.fn?.jquery && /^\d+\.\d+/.test(window.jQuery.fn.jquery)) return window.jQuery.fn.jquery.trim(); } catch {}
    try { if (window.$?.fn?.jquery && /^\d+\.\d+/.test(window.$.fn.jquery)) return window.$.fn.jquery.trim(); } catch {}
    for (const s of scripts) { const m = s.src.match(/jquery[.\-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i); if (m) return m[1]; }
    const m2 = inlines.match(/jQuery\.fn\.jquery\s*=\s*["']([\d.]+)/); if (m2) return m2[1];
    const m3 = html.match(/jquery[.\-v](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i); if (m3) return m3[1];
    return null;
  }

  // ── 3. JQUERY XSS ──────────────────────────────────────────────────────────
  function analyzeJQuery(techs) {
    if (!jqVulnDB) return [];
    const jq = techs.find(t => t.name === 'jQuery');
    return (jq?.version) ? jqVulnDB.getJqueryVulns(jq.version) : [];
  }

  // ── 4. WAF DETECTION ────────────────────────────────────────────────────────
  function detectWAF() {
    const cookieStr = document.cookie.toLowerCase();
    const metaStr   = html.toLowerCase();
    const found = [];
    for (const w of WAF_SIGS) {
      let matched = false;
      if (w.cookies) matched = matched || w.cookies.some(c => cookieStr.includes(c.toLowerCase()));
      if (w.headers) matched = matched || w.headers.some(h => metaStr.includes(h.toLowerCase()));
      if (matched) found.push({ name: w.name, icon: w.icon, bypass: w.bypass });
    }
    return found;
  }

  // ── 5. SECURITY HEADERS (meta-based) ───────────────────────────────────────
  function detectSecHints() {
    const hints = [];
    const csp = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    if (csp) hints.push({ type: 'CSP', value: csp.content, present: true });
    const xfo = document.querySelector('meta[http-equiv="X-Frame-Options"]');
    if (xfo) hints.push({ type: 'X-Frame-Options', value: xfo.content, present: true });
    return hints;
  }

  // ── 6. INSECURE COOKIES ─────────────────────────────────────────────────────
  function detectBadCookies() {
    if (!document.cookie) return [];
    const out = [];
    const rx  = /SESS|session|auth|token|jwt|user|login|sid|uid/i;
    document.cookie.split(';').forEach(pair => {
      const name = pair.split('=')[0].trim();
      if (rx.test(name)) out.push({ name, issue: 'Sem HttpOnly — acessível via JS', severity: 'MEDIUM' });
    });
    return out;
  }

  // ── 7. API ENDPOINTS ────────────────────────────────────────────────────────
  function detectEndpoints() {
    const eps  = new Set();
    const re   = /["'`](\/(?:api|v\d+|rest|graphql|service|backend|internal|auth|user|account|admin)[\/a-zA-Z0-9_\-?=&.]{2,80})["'`]/g;
    let m;
    while ((m = re.exec(inlines)) !== null) { if (!m[1].includes('//') && m[1].length < 80) eps.add(m[1]); }
    document.querySelectorAll('[data-url],[data-endpoint],[data-api],[action]').forEach(el => {
      const v = el.getAttribute('data-url') || el.getAttribute('data-endpoint') || el.getAttribute('data-api') || el.getAttribute('action');
      if (v?.startsWith('/') && v.length < 80) eps.add(v);
    });
    return [...eps].slice(0, 25);
  }

  // ── 8. SECRETS ──────────────────────────────────────────────────────────────
  function detectSecrets() {
    const found = [], seen = new Set();
    for (const pat of SECRET_PATTERNS) {
      const rx = new RegExp(pat.regex.source, pat.regex.flags.includes('g') ? pat.regex.flags : pat.regex.flags + 'g');
      let m;
      while ((m = rx.exec(allJS)) !== null) {
        if (pat.validate && !pat.validate(m)) continue;
        if (pat.context) {
          const ctx = allJS.slice(Math.max(0, m.index-200), m.index+200).toLowerCase();
          if (!ctx.includes(pat.context.toLowerCase())) continue;
        }
        const value = (pat.extract ? pat.extract(m) : m[0]) || '';
        const key   = pat.name + ':' + value.slice(0, 20);
        if (seen.has(key)) continue;
        seen.add(key);
        found.push({ name: pat.name, severity: pat.severity, value: value.slice(0, 60) + (value.length > 60 ? '…' : ''), ref: pat.ref || null });
      }
    }
    return found;
  }

  // ── 9. JWT TOKENS na página ─────────────────────────────────────────────────
  function detectJWTs() {
    const rx   = /\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g;
    const seen = new Set();
    const out  = [];
    let m;
    while ((m = rx.exec(allJS)) !== null) {
      const token = m[0];
      if (seen.has(token.slice(0,40))) continue;
      seen.add(token.slice(0,40));
      try {
        const pad  = s => s + '==='.slice(s.length % 4);
        const hdr  = JSON.parse(atob(pad(token.split('.')[0].replace(/-/g,'+').replace(/_/g,'/'))));
        const pay  = JSON.parse(atob(pad(token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/'))));
        const vulns = [];
        if (String(hdr.alg||'').toLowerCase() === 'none') vulns.push('alg:none — sem assinatura');
        if (['HS256','HS384','HS512'].includes(hdr.alg))  vulns.push('HS256 — brute-force possível');
        if (!pay.exp) vulns.push('Sem expiração (exp)');
        else if (pay.exp - Date.now()/1000 > 86400*365)   vulns.push('Expira em >1 ano');
        out.push({ token: token.slice(0,80)+'…', alg: hdr.alg, sub: pay.sub||pay.email||pay.id||'—', exp: pay.exp ? new Date(pay.exp*1000).toLocaleString('pt-BR') : 'nunca', vulns });
      } catch {}
    }
    return out.slice(0, 5);
  }

  // ── 10. SOURCE MAPS expostos ────────────────────────────────────────────────
  function detectSourceMaps() {
    return scripts
      .filter(s => s.src && !s.src.includes('extension://'))
      .map(s => s.src + '.map')
      .slice(0, 8);
  }

  // ── 11. SCA — Bibliotecas com vulns conhecidas ──────────────────────────────
  const SCA_DB = [
    { name:'Lodash', globalKey:'_', regex:/lodash[.\-](\d+\.\d+(?:\.\d+)?)/i, vuln:'< 4.17.21', cve:'CVE-2021-23337', type:'Prototype Pollution + Command Injection' },
    { name:'Moment.js', globalKey:'moment', regex:/moment[.\-](\d+\.\d+(?:\.\d+)?)/i, vuln:'< 2.29.4', cve:'CVE-2022-24785', type:'Path Traversal' },
    { name:'Axios', globalKey:'axios', regex:/axios[.\-](\d+\.\d+(?:\.\d+)?)/i, vuln:'< 1.6.0', cve:'CVE-2023-45857', type:'CSRF via cross-site request' },
    { name:'Angular.js', globalKey:'angular', regex:/angular[.\-](\d+\.\d+(?:\.\d+)?)/i, vuln:'< 1.8.0', cve:'CVE-2019-14863', type:'XSS / CSTI' },
    { name:'Handlebars', globalKey:'Handlebars', regex:/handlebars[.\-](\d+\.\d+(?:\.\d+)?)/i, vuln:'< 4.7.7', cve:'CVE-2021-23369', type:'Prototype Pollution → RCE' },
    { name:'Underscore.js', globalKey:'_', regex:/underscore[.\-](\d+\.\d+(?:\.\d+)?)/i, vuln:'< 1.13.0', cve:'CVE-2021-23358', type:'Arbitrary Code Execution' },
  ];

  function detectSCA() {
    const out = [];
    function semverLt(a, vuln) {
      const pa = a.split('.').map(Number), pv = vuln.replace(/[<>=]/g,'').trim().split('.').map(Number);
      for (let i=0; i<Math.max(pa.length,pv.length); i++) {
        const d = (pa[i]||0) - (pv[i]||0);
        if (d !== 0) return d < 0;
      }
      return false;
    }
    for (const lib of SCA_DB) {
      let version = null;
      const m = html.match(lib.regex);
      if (m) version = m[1];
      if (!version && hasGlobal(lib.globalKey)) {
        try { version = window[lib.globalKey].VERSION || window[lib.globalKey].version || null; } catch {}
      }
      if (!version) continue;
      const threshold = lib.vuln.replace(/[<>=\s]/g,'');
      if (semverLt(version, threshold)) {
        out.push({ name: lib.name, version, vuln: lib.vuln, cve: lib.cve, type: lib.type });
      }
    }
    return out;
  }

  // ── COMPILE & SEND ──────────────────────────────────────────────────────────
  const techs    = detectTechs();
  const payload  = {
    url:        location.href,
    domain:     location.hostname,
    title:      document.title,
    techs,
    jqVulns:   analyzeJQuery(techs),
    waf:        detectWAF(),
    secHints:  detectSecHints(),
    badCookies:detectBadCookies(),
    endpoints: detectEndpoints(),
    secrets:   detectSecrets(),
    jwts:      detectJWTs(),
    sourceMaps:detectSourceMaps(),
    sca:       detectSCA(),
    ts:        Date.now(),
  };

  chrome.storage.local.set({ [`scan_${location.hostname}`]: payload });
  chrome.runtime.sendMessage({ type: 'SCAN_RESULT', data: payload }).catch(() => {});
})();
