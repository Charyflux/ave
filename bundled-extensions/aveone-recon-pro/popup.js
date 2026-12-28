// AveOne Recon Pro v2 — Popup Logic
// Autor: AndréV AveOne — aveone.com.br

// ── Toggle definido GLOBALMENTE (antes de qualquer async) ─────────────────────
window.toggleSection = function(id) {
  const body = document.getElementById('body-' + id);
  const chev = document.getElementById('chev-' + id);
  if (!body) return;
  const isOpen = body.classList.contains('open');
  body.classList.toggle('open', !isOpen);
  if (chev) chev.classList.toggle('open', !isOpen);
};

window.copyToClipboard = function(text) {
  navigator.clipboard.writeText(text).catch(() => {});
};

// ── Event delegation no documento (fallback para onclicks que falhem) ─────────
document.addEventListener('click', function(e) {
  const hdr = e.target.closest('.section-header');
  if (hdr) {
    const id = hdr.getAttribute('data-section');
    if (id) window.toggleSection(id);
  }
});

(async function () {
  'use strict';

  const $ = id => document.getElementById(id);
  const main = $('main-content');

  // ── Obter tab activa ──────────────────────────────────────────────────────
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url?.startsWith('http')) {
    main.innerHTML = '<div class="empty" style="padding:24px">Navegue para um website para analisar.</div>';
    return;
  }

  const url      = new URL(tab.url);
  const hostname = url.hostname;
  $('domain-pill').textContent = hostname;

  // Actualizar link do AveOne com target preenchido
  $('btn-open-aveone').href = `https://www.aveone.com.br/app?t=${encodeURIComponent(hostname)}`;

  // ── Ler dados do storage ──────────────────────────────────────────────────
  const key     = `scan_${hostname}`;
  const hdrKey  = `headers_${hostname}`;

  const stored  = await chrome.storage.local.get([key, hdrKey]);
  const scan    = stored[key];
  const hdrs    = stored[hdrKey];

  if (!scan) {
    main.innerHTML = '<div class="empty" style="padding:24px;line-height:1.7">Nenhum dado ainda.<br>Recarrega a página para analisar.</div>';
    $('status-dot').className = 'status-dot idle';
    $('status-text').textContent = 'Sem dados — recarrega a página';
    return;
  }

  // Status
  $('status-dot').className = 'status-dot';
  const ago = Math.round((Date.now() - scan.ts) / 1000);
  $('status-text').textContent = `Análise concluída · há ${ago < 60 ? ago+'s' : Math.round(ago/60)+'min'}`;

  // ── Render ────────────────────────────────────────────────────────────────
  function esc(s) {
    return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  function sevClass(sev) {
    const map = { CRITICAL:'sev-crit', HIGH:'sev-high', MEDIUM:'sev-med', LOW:'sev-low' };
    return map[sev] || 'sev-low';
  }

  function section(id, icon, title, badgeText, badgeClass, content, startOpen) {
    return `
    <div class="section">
      <div class="section-header" data-section="${id}" onclick="toggleSection('${id}')">
        <div class="section-title">
          <span>${icon}</span>
          <span>${title}</span>
        </div>
        <div style="display:flex;align-items:center;gap:6px;">
          ${badgeText ? `<span class="section-badge ${badgeClass}">${esc(badgeText)}</span>` : ''}
          <span class="section-chevron ${startOpen ? 'open' : ''}" id="chev-${id}">▼</span>
        </div>
      </div>
      <div class="section-body ${startOpen ? 'open' : ''}" id="body-${id}">
        ${content}
      </div>
    </div>`;
  }

  // ── TECNOLOGIAS ───────────────────────────────────────────────────────────
  function renderTechs(techs) {
    if (!techs?.length) return '<div class="empty">Nenhuma tecnologia detectada.</div>';
    return techs.map(t => `
      <div class="tech-item">
        <div class="tech-icon">${esc(t.icon || '🔧')}</div>
        <div class="tech-info">
          <div>
            <span class="tech-name">${esc(t.name)}</span>
            ${t.version ? `<span class="tech-version">${esc(t.version)}</span>` : ''}
          </div>
          <div class="tech-category">${esc(t.category)}</div>
          ${t.bugHunterNote ? `<div class="tech-note">${esc(t.bugHunterNote)}</div>` : ''}
        </div>
      </div>`).join('');
  }

  // ── JQUERY XSS ────────────────────────────────────────────────────────────
  function renderJqVulns(vulns, techs) {
    const jq = techs?.find(t => t.name === 'jQuery');
    if (!jq) return '<div class="empty">jQuery não detectado nesta página.</div>';
    if (!jq.version) return `<div class="empty">jQuery detectado mas versão não identificada.<br>Inspecionar manualmente: jQuery.fn.jquery</div>`;
    if (!vulns?.length) return `<div class="empty" style="color:var(--g)">✅ jQuery ${esc(jq.version)} — sem vulnerabilidades XSS conhecidas.</div>`;

    return vulns.map(v => `
      <div class="jq-vuln">
        <div class="jq-vuln-header">
          <span class="jq-vuln-id">${esc(v.id)}</span>
          <span class="jq-vuln-cvss">CVSS ${esc(v.cvss)}</span>
          <span class="sev-badge ${sevClass(v.severity)}">${esc(v.severity)}</span>
        </div>
        <div class="jq-vuln-title">⚠️ ${esc(v.title)}</div>
        <div class="jq-vuln-detail">${esc(v.detail)}</div>
        <div class="jq-vuln-poc" title="Clica para copiar">${esc(v.poc)}</div>
        ${v.ref ? `<div style="margin-top:5px"><a href="${esc(v.ref)}" target="_blank" style="font-size:9px;color:var(--c);text-decoration:none;">📎 ${esc(v.ref)}</a></div>` : ''}
      </div>`).join('');
  }

  // ── HEADERS DE SEGURANÇA ─────────────────────────────────────────────────
  function renderHeaders(hdrs, hints) {
    const REQUIRED = [
      'content-security-policy',
      'strict-transport-security',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
    ];
    const LABELS = {
      'content-security-policy':   'Content-Security-Policy',
      'strict-transport-security': 'Strict-Transport-Security (HSTS)',
      'x-frame-options':           'X-Frame-Options',
      'x-content-type-options':    'X-Content-Type-Options',
      'referrer-policy':           'Referrer-Policy',
      'permissions-policy':        'Permissions-Policy',
    };

    const sh = hdrs?.securityHeaders || {};
    const hintMap = {};
    (hints || []).forEach(h => { hintMap[h.type.toLowerCase()] = h.value; });

    return REQUIRED.map(key => {
      const present = sh[key]?.present || !!hintMap[key];
      const value   = sh[key]?.value   || hintMap[key] || null;
      return `
        <div class="hdr-item">
          <div>
            <div class="hdr-name">${esc(LABELS[key])}</div>
            ${value ? `<div class="hdr-value" title="${esc(value)}">${esc(value)}</div>` : ''}
          </div>
          <span class="hdr-status ${present ? 'hdr-ok' : 'hdr-missing'}">${present ? '✓ OK' : '✗ FALTA'}</span>
        </div>`;
    }).join('');
  }

  // ── SERVER INFO ────────────────────────────────────────────────────────────
  function renderServerInfo(hdrs) {
    if (!hdrs?.serverInfo) return '<div class="empty">Headers não capturados (recarrega a página).</div>';
    const si = hdrs.serverInfo;
    const rows = [
      ['Servidor',     si.server],
      ['X-Powered-By', si.poweredBy],
      ['CDN/Proxy',    si.via || (si.cfRay ? 'Cloudflare' : null)],
      ['CF-Cache',     si.cfCacheStatus],
      ['CORS',         si.cors],
    ].filter(([,v]) => v);
    if (!rows.length) return '<div class="empty">Sem informação de servidor detectada.</div>';
    return rows.map(([k,v]) => `
      <div class="hdr-item">
        <div class="hdr-name">${esc(k)}</div>
        <div class="hdr-value" style="color:var(--w)">${esc(v)}</div>
      </div>`).join('');
  }

  // ── COOKIES INSEGUROS ─────────────────────────────────────────────────────
  function renderCookies(cookies) {
    if (!cookies?.length) return '<div class="empty" style="color:var(--g)">✅ Nenhum cookie de sessão acessível via JS detectado.</div>';
    return cookies.map(c => `
      <div class="cookie-item">
        <span>⚠️</span>
        <div>
          <div class="cookie-name">${esc(c.name)}</div>
          <div class="cookie-issue">${esc(c.issue)}</div>
        </div>
      </div>`).join('');
  }

  // ── SECRETS ───────────────────────────────────────────────────────────────
  function renderSecrets(secrets) {
    if (!secrets?.length) return '<div class="empty" style="color:var(--g)">✅ Nenhum secret encontrado no código da página.</div>';
    return secrets.map(s => `
      <div class="secret-item">
        <div class="secret-header">
          <span class="sev-badge ${sevClass(s.severity)}">${esc(s.severity)}</span>
          <span class="secret-name">${esc(s.name)}</span>
        </div>
        <div class="secret-val">${esc(s.value)}</div>
        ${s.ref ? `<div style="margin-top:4px"><a href="${esc(s.ref)}" target="_blank" style="font-size:9px;color:var(--c);text-decoration:none;">📎 Referência</a></div>` : ''}
      </div>`).join('');
  }

  // ── ENDPOINTS ─────────────────────────────────────────────────────────────
  function renderEndpoints(eps) {
    if (!eps?.length) return '<div class="empty">Nenhum endpoint de API detectado no código.</div>';
    return eps.map(ep => `
      <div class="ep-item" onclick="copyToClipboard('${esc(ep)}')" title="Clica para copiar">
        ${esc(ep)}
      </div>`).join('');
  }

  // ── WAF DETECTION ─────────────────────────────────────────────────────────
  function renderWAF(hdrs, wafList) {
    const detected = hdrs?.waf || (wafList?.length ? wafList[0] : null);
    if (!detected) return '<div class="empty" style="color:var(--g)">✅ Nenhum WAF detectado nos headers.</div>';
    return `<div class="hdr-item">
      <div class="hdr-name">🛡️ WAF Detectado</div>
      <span class="hdr-status" style="background:rgba(255,153,0,.12);color:var(--w);border:1px solid rgba(255,153,0,.3);">${esc(detected.toUpperCase())}</span>
    </div>
    <div style="font-size:9px;color:var(--text3);padding:6px 0;line-height:1.5">
      WAF presente — use modo WAF-evasion no AveOne para bypass (delay+encoding).
    </div>`;
  }

  // ── CORS MISCONFIGURATION ─────────────────────────────────────────────────
  function renderCORSMisc(hdrs) {
    if (!hdrs?.corsMisc) return '<div class="empty" style="color:var(--g)">✅ CORS sem wildcard+credentials.</div>';
    const origin = new URL(tab.url).origin;
    return `<div class="jq-vuln">
      <div class="jq-vuln-header">
        <span class="jq-vuln-id">CORS-MISC</span>
        <span class="jq-vuln-cvss">CVSS 7.5</span>
        <span class="sev-badge sev-high">HIGH</span>
      </div>
      <div class="jq-vuln-title">⚠️ ACAO: * + Credentials: true</div>
      <div class="jq-vuln-detail">Qualquer origem pode ler respostas autenticadas deste servidor.</div>
      <div class="jq-vuln-poc">curl -H "Origin: https://evil.com" -I "${esc(origin)}"</div>
    </div>`;
  }

  // ── CONTAGEM DE PROBLEMAS ─────────────────────────────────────────────────
  const jqCount   = scan.jqVulns?.length   || 0;
  const secCount  = scan.secrets?.length   || 0;
  const ckCount   = scan.badCookies?.length || 0;
  const wafCount  = (scan.wafFound?.length || hdrs?.waf) ? 1 : 0;
  const corsIssue = hdrs?.corsMisc ? 1 : 0;
  const hdrMissing = ['content-security-policy','strict-transport-security','x-frame-options',
                       'x-content-type-options','referrer-policy','permissions-policy']
    .filter(k => !hdrs?.securityHeaders?.[k]?.present).length;

  // ── MONTAR HTML ───────────────────────────────────────────────────────────
  const techCount = scan.techs?.length || 0;
  const epCount   = scan.endpoints?.length || 0;

  main.innerHTML = [
    section('techs',   '🖥️',  'Stack Tecnológico',
      techCount ? `${techCount} detectadas` : 'Nada detectado',
      techCount ? 'badge-info' : 'badge-ok',
      renderTechs(scan.techs), true),

    section('jqvulns', '⚠️',  'jQuery · Vulnerabilidades XSS',
      jqCount ? `${jqCount} CVE${jqCount>1?'s':''}` : 'OK',
      jqCount ? 'badge-crit' : 'badge-ok',
      renderJqVulns(scan.jqVulns, scan.techs), !!jqCount),

    section('waf',     '🛡️',  'WAF Detection',
      wafCount ? (hdrs?.waf || 'DETECTADO').toUpperCase() : 'Não detectado',
      wafCount ? 'badge-warn' : 'badge-ok',
      renderWAF(hdrs, scan.wafFound), false),

    section('cors',    '🔓',  'CORS Misconfiguration',
      corsIssue ? '⚠️ CRÍTICO' : 'OK',
      corsIssue ? 'badge-crit' : 'badge-ok',
      renderCORSMisc(hdrs), !!corsIssue),

    section('headers', '🔐',  'Headers de Segurança',
      hdrMissing ? `${hdrMissing} faltando` : 'OK',
      hdrMissing ? 'badge-warn' : 'badge-ok',
      renderHeaders(hdrs, scan.secHints), !!hdrMissing),

    section('server',  '🌐',  'Info do Servidor',
      null, null,
      renderServerInfo(hdrs), false),

    section('secrets', '🔑',  'Secrets & API Keys',
      secCount ? `${secCount} encontrados` : 'OK',
      secCount ? 'badge-crit' : 'badge-ok',
      renderSecrets(scan.secrets), !!secCount),

    section('cookies', '🍪',  'Cookies Inseguros',
      ckCount ? `${ckCount} sem HttpOnly` : 'OK',
      ckCount ? 'badge-warn' : 'badge-ok',
      renderCookies(scan.badCookies), !!ckCount),

    section('eps',     '📡',  'Endpoints de API',
      epCount ? `${epCount} encontrados` : '0',
      'badge-info',
      renderEndpoints(scan.endpoints), false),
  ].join('');

  // Clicks em PoC também copiam
  document.querySelectorAll('.jq-vuln-poc').forEach(el => {
    el.addEventListener('click', () => {
      navigator.clipboard.writeText(el.textContent).catch(() => {});
      el.style.borderColor = 'var(--g)';
      setTimeout(() => el.style.borderColor = '', 1000);
    });
  });

})();
