(() => {
  'use strict';

  if (window.__avehunter_loaded) return;
  window.__avehunter_loaded = true;

  let signatures = null;
  let settings = null;
  const findings = [];
  const scannedSources = new Set();
  const sriSeen = new Set();
  const mapSeen = new Set();
  // Corpo de texto acumulado (scripts inline + externos já buscados) --
  // usado só pra confirmar se a função realmente vulnerável (vuln.functions)
  // aparece sendo chamada na página, em vez de confiar só na versão da lib.
  let scannedCorpus = '';

  async function init() {
    signatures = await getSignatures();
    if (!signatures) return;
    settings = await getSettings();

    // Se estamos a ver um ficheiro JS diretamente (não uma página HTML)
    if (isRawJSFile()) {
      await scanRawJSFile();
      return;
    }

    scanInlineScripts();
    scanDOM();
    scanGlobals();
    scanScriptTags();
    scanSRI();
    await scanNextJS();
    await scanMetaTags();
    observeNewScripts();
  }

  function isRawJSFile() {
    const ct = document.contentType || '';
    const path = location.pathname;
    return ct.includes('javascript') ||
           ct.includes('text/plain') && /\.js(\?.*)?$/i.test(path) ||
           /\.js(\?.*)?$/i.test(path) && document.querySelector('script') === null;
  }

  async function scanRawJSFile() {
    // Tenta URL regex primeiro
    scanScriptURL(location.href);

    // Lê o conteúdo visível da página (texto do ficheiro JS)
    const text = document.body ? document.body.innerText : '';
    if (text) scanTextContent(text, location.href);
  }

  function getSignatures() {
    return new Promise(resolve => {
      chrome.runtime.sendMessage({ type: 'GET_SIGNATURES' }, resolve);
    });
  }

  function getSettings() {
    return new Promise(resolve => {
      chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }, resolve);
    });
  }

  // ── Corpo de texto pra confirmação de função vulnerável ─────────────────
  function appendCorpus(text) {
    if (text) scannedCorpus += '\n' + text;
  }

  function scanInlineScripts() {
    for (const s of document.querySelectorAll('script:not([src])')) {
      appendCorpus(s.textContent || '');
    }
  }

  // Confirma se alguma das funções vulneráveis (vuln.functions, ex: "extend",
  // "html") é de fato CHAMADA em algum script (inline ou já buscado) da
  // página -- reduz o falso-positivo de "versão vulnerável presente, mas a
  // função nunca é usada". Não é garantia 100% (minificação pode renomear
  // símbolos, e string matching não prova alcançabilidade real), mas já filtra
  // a maioria do ruído puramente "biblioteca carregada e nunca usada".
  function functionsConfirmed(fnNames) {
    if (!fnNames || !fnNames.length || !scannedCorpus) return false;
    return fnNames.some(fn => {
      const esc = fn.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return new RegExp('\\.' + esc + '\\s*\\(').test(scannedCorpus);
    });
  }

  // ── 0. DOM-based detection (CMS + meta generator) ──────────────────────
  function scanDOM() {
    for (const lib of signatures.libraries) {
      for (const det of lib.detectors) {
        if (det.type !== 'dom') continue;
        try {
          const el = document.querySelector(det.selector);
          if (!el) continue;
          const val = det.versionAttr ? el.getAttribute(det.versionAttr) : el.textContent;
          if (!val) continue;
          if (det.pattern) {
            const m = val.match(new RegExp(det.pattern, 'i'));
            if (m) { checkLibrary(lib, m[1] || val.trim(), det.selector, 'dom-scan'); continue; }
          }
          checkLibrary(lib, val.trim(), det.selector, 'dom-scan');
        } catch {}
      }
    }
  }

  // ── 1. Globals ─────────────────────────────────────────────────────────
  function scanGlobals() {
    for (const lib of signatures.libraries) {
      for (const det of lib.detectors) {
        if (det.type !== 'global') continue;
        const value = resolveGlobal(det.identifier);
        // Exige formato de versão de verdade (X.Y ou X.Y.Z) -- "^[0-9]" sozinho
        // aceitava qualquer string começando com dígito, incluindo lixo tipo "123abc".
        if (value && typeof value === 'string' && /^\d+\.\d+(\.\d+)?/.test(value)) {
          checkLibrary(lib, value, `window.${det.identifier}`, 'global');
        }
      }
    }
  }

  function resolveGlobal(path) {
    try {
      return path.split('.').reduce((o, k) => (o ? o[k] : undefined), window);
    } catch { return undefined; }
  }

  // ── 2. Script URL regex ────────────────────────────────────────────────
  function scanScriptTags() {
    for (const script of document.querySelectorAll('script[src]')) {
      scanScriptURL(script.src);
    }
  }

  function scanScriptURL(url) {
    if (!url || scannedSources.has(url)) return;
    scannedSources.add(url);

    for (const lib of signatures.libraries) {
      if (lib.name === 'next.js') continue;
      for (const det of lib.detectors) {
        if (det.type !== 'regex') continue;
        const re = new RegExp(det.pattern, det.flags || 'i');
        const match = url.match(re);
        if (match) checkLibrary(lib, match[1], url, 'script-url');
      }
    }

    if (shouldDeepScan(url)) fetchAndScanContent(url);
  }

  function shouldDeepScan(url) {
    try {
      const u = new URL(url);
      const cdns = ['cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'unpkg.com',
                    'code.jquery.com', 'ajax.googleapis.com', 'stackpath.bootstrapcdn.com'];
      return u.origin === location.origin || cdns.some(c => u.hostname.includes(c));
    } catch { return false; }
  }

  async function fetchAndScanContent(url) {
    try {
      const res = await fetch(url, { credentials: 'omit' });
      if (!res.ok) return;
      const text = await res.text();
      appendCorpus(text);
      scanTextContent(text, url);
      if (settings?.deepScan) scanSourceMap(url);
    } catch { }
  }

  // ── Source map exposto (recon: código-fonte original pode vazar via .map) ──
  function scanSourceMap(scriptUrl) {
    try {
      const u = new URL(scriptUrl);
      if (u.origin !== location.origin) return; // só same-origin, evita ruído/abuso em CDN de terceiros
      const mapUrl = scriptUrl.replace(/\?.*$/, '') + '.map';
      if (mapSeen.has(mapUrl)) return;
      mapSeen.add(mapUrl);
      fetch(mapUrl, { method: 'GET', credentials: 'omit', cache: 'no-store', redirect: 'manual' }).then(async res => {
        if (!res.ok || res.status >= 300 || res.type === 'opaqueredirect') return;
        const contentType = res.headers.get('content-type') || '';
        const text = await res.text();
        // Uma SPA pode devolver a mesma página para qualquer .map. Exige
        // assinatura de source map antes de criar o finding.
        if (!/json|javascript|text\/plain/i.test(contentType) ||
            !/"(?:version|sources|mappings)"\s*:/i.test(text.slice(0, 20000))) return;
        storeFinding({
          library: 'source-map-exposed', version: 'n/a', versionUnknown: true,
          severity: 'low', cve: [], ghsa: null,
          info: `Source map público válido acessível — pode expor código-fonte original: ${mapUrl}`,
          functions: [], confirmed: true,
          source: mapUrl, detectionMethod: 'source-map-scan', url: location.href, timestamp: Date.now()
        });
      }).catch(() => {});
    } catch {}
  }

  // ── SRI ausente em script de terceiros (Subresource Integrity) ─────────────
  function scanSRI() {
    for (const script of document.querySelectorAll('script[src]')) {
      const src = script.getAttribute('src');
      if (!src) continue;
      try {
        const u = new URL(src, location.href);
        if (u.origin === location.origin) continue; // só terceiros importam pra SRI
        if (script.integrity) continue;
        if (sriSeen.has(u.href)) continue;
        sriSeen.add(u.href);
        storeFinding({
          library: 'missing-sri', version: 'n/a', versionUnknown: true,
          severity: 'low', cve: [], ghsa: null,
          info: `Script de terceiro carregado sem Subresource Integrity (SRI): ${u.hostname}`,
          functions: [], confirmed: true,
          source: u.href, detectionMethod: 'sri-check', url: location.href, timestamp: Date.now()
        });
      } catch {}
    }
  }

  function scanTextContent(text, source) {
    for (const lib of signatures.libraries) {
      if (lib.name === 'next.js') continue;
      for (const det of lib.detectors) {
        if (det.type !== 'content') continue;
        const re = new RegExp(det.pattern, 'i');
        const match = text.match(re);
        if (match) checkLibrary(lib, match[1], source, 'content-scan');
      }
    }
  }

  // ── 3. Next.js dedicated detection ────────────────────────────────────
  async function scanNextJS() {
    const isNext = !!window.__NEXT_DATA__ || !!document.querySelector('script[src*="/_next/"]');
    if (!isNext) return;

    const lib = signatures.libraries.find(l => l.name === 'next.js');
    if (!lib) return;

    // Immediately report "detected but scanning" so popup shows something
    storeFinding({
      library: 'next.js', version: 'scanning...', versionUnknown: true,
      severity: 'info',
      cve: [], ghsa: null,
      info: 'Next.js detected — scanning chunks for version...',
      functions: [], source: location.href,
      detectionMethod: 'framework-detection', url: location.href,
      timestamp: Date.now(), _pending: true
    });

    const version = await extractNextVersion();

    if (version && version !== 'unknown') {
      // Remove pending finding, report real ones
      removePendingFindings();
      checkLibrary(lib, version, 'Next.js bundle content', 'ast-scan');
    } else {
      // Update pending to confirmed-unknown
      updatePendingFinding('Next.js detected — version could not be determined. Manual verification required.');
    }
  }

  function removePendingFindings() {
    const idx = findings.findIndex(f => f._pending);
    if (idx !== -1) findings.splice(idx, 1);
  }

  function updatePendingFinding(info) {
    const f = findings.find(f => f._pending);
    if (f) { f.info = info; delete f._pending; }
  }

  async function extractNextVersion() {
    // Method 1: window.next.version
    const nextVer = resolveGlobal('next.version');
    if (nextVer && /^[0-9]/.test(nextVer)) return nextVer;

    // Method 2: __NEXT_VERSION global
    if (window.__NEXT_VERSION && /^[0-9]/.test(window.__NEXT_VERSION)) return window.__NEXT_VERSION;

    // Method 3: Scan ALL /_next/ chunks (like Retire.js scans all 46 scripts)
    return await scanAllNextChunks();
  }

  async function scanAllNextChunks() {
    const scripts = [...document.querySelectorAll('script[src*="/_next/"]')];

    // Prioritize chunks most likely to contain version
    const sorted = scripts.sort((a, b) => {
      const rank = s => {
        if (s.includes('framework')) return 0;
        if (s.includes('main-')) return 1;
        if (s.includes('webpack')) return 2;
        if (s.includes('_app')) return 3;
        if (s.includes('polyfills')) return 4;
        return 5;
      };
      return rank(a.src) - rank(b.src);
    });

    // Patterns "específicos" -- têm "next" no próprio padrão, então só podem
    // bater na versão do Next.js mesmo dentro de um bundle com dezenas de
    // outras libs. Tentamos esses primeiro, em TODOS os chunks.
    const specificPatterns = [
      /next@([0-9]+\.[0-9]+\.[0-9]+[^"'\s]*)/,
      /__NEXT[A-Z_]*_?VERSION[^0-9"']{0,10}"([0-9]+\.[0-9]+\.[0-9]+)"/i,
      /[Nn]ext\.?[Jj][Ss]?\s+v?([0-9]+\.[0-9]+\.[0-9]+)/,
      /\bnext\/([0-9]+\.[0-9]+\.[0-9]+)\b/,
    ];
    // Patterns "genéricos" -- "version":"X.Y.Z" aparece pra QUALQUER pacote
    // embutido no bundle (não só o Next.js), então só usamos como fallback e
    // só nos chunks mais prováveis de conter o próprio framework
    // (framework-*/webpack-*), nunca em chunks de página/vendor aleatórios --
    // isso evita atribuir a versão de uma dependência qualquer ao Next.js.
    const genericPatterns = [
      /"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"/,
      /version:"([0-9]+\.[0-9]+\.[0-9]+)"/,
      /version:'([0-9]+\.[0-9]+\.[0-9]+)'/,
      /\.version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"/,
      /\\"version\\":\\"([0-9]+\.[0-9]+\.[0-9]+)\\"/,
    ];

    const fetched = [];
    for (const script of sorted) {
      try {
        const res = await fetch(script.src, { credentials: 'omit' });
        if (!res.ok) continue;
        const text = await res.text();
        fetched.push({ src: script.src, text });
        for (const pattern of specificPatterns) {
          const match = text.match(pattern);
          if (match && match[1] && /^[0-9]/.test(match[1])) return match[1];
        }
      } catch { }
    }

    // Fallback genérico só nos chunks do próprio framework
    for (const { src, text } of fetched) {
      if (!/framework|webpack/i.test(src)) continue;
      for (const pattern of genericPatterns) {
        const match = text.match(pattern);
        if (match && match[1] && /^[0-9]/.test(match[1])) return match[1];
      }
    }

    return null;
  }

  // ── 4. Meta tags ───────────────────────────────────────────────────────
  async function scanMetaTags() {
    const metas = document.querySelectorAll('meta[name][content], meta[property][content]');
    for (const lib of signatures.libraries) {
      for (const det of lib.detectors) {
        if (det.type !== 'meta') continue;
        for (const meta of metas) {
          const name = meta.name || meta.getAttribute('property') || '';
          if (name.toLowerCase() !== det.name.toLowerCase()) continue;
          const re = new RegExp(det.pattern, 'i');
          const match = meta.content.match(re);
          if (match) checkLibrary(lib, match[1] || meta.content, meta.content, 'meta-tag');
        }
      }
    }
  }

  // ── 5. MutationObserver ────────────────────────────────────────────────
  function observeNewScripts() {
    new MutationObserver(mutations => {
      for (const m of mutations)
        for (const node of m.addedNodes) {
          if (node.tagName !== 'SCRIPT') continue;
          if (node.src) { scanScriptURL(node.src); scanSRI(); }
          else appendCorpus(node.textContent || '');
        }
    }).observe(document.documentElement, { childList: true, subtree: true });
  }

  // ── Core logic ─────────────────────────────────────────────────────────
  function checkLibrary(lib, version, source, detectionMethod) {
    for (const vuln of lib.vulnerabilities) {
      if (!isVulnerable(version, vuln)) continue;
      const confirmed = functionsConfirmed(vuln.functions);
      const reportedSeverity = confirmed ? vuln.severity : downgradeSeverity(vuln.severity);
      storeFinding({
        library: lib.name, version, versionUnknown: false,
        severity: reportedSeverity,
        potentialSeverity: vuln.severity,
        confidence: confirmed ? 'high' : 'low',
        cve: vuln.cve || [], ghsa: vuln.ghsa || null,
        info: confirmed ? vuln.info : `Possível correspondência de versão; uso da função vulnerável não foi confirmado. ${vuln.info}`,
        // confirmed=true: achamos a função vulnerável sendo chamada no código
        // da página. confirmed=false: só a versão bate, uso real não confirmado
        // (reduz confiança, mas não escondemos -- ainda pode ser explorável).
        confirmed,
        source, detectionMethod, url: location.href, timestamp: Date.now()
      });
    }

    // Library detected but no known vuln — still report as info
    if (lib.vulnerabilities.every(v => !isVulnerable(version, v))) {
      storeFinding({
        library: lib.name, version, versionUnknown: false,
        severity: 'info',
        cve: [], ghsa: null,
        info: `${lib.name} ${version} detected — no known vulnerabilities for this version.`,
        functions: [], source, detectionMethod, url: location.href, timestamp: Date.now()
      });
    }
  }

  function downgradeSeverity(severity) {
    return { critical: 'high', high: 'medium', medium: 'low', low: 'info' }[severity] || 'info';
  }

  function storeFinding(finding) {
    const key = `${finding.library}@${finding.version}::${(finding.cve||[]).join(',')}`;
    if (!findings.find(f => `${f.library}@${f.version}::${(f.cve||[]).join(',')}` === key)) {
      findings.push(finding);
      chrome.runtime.sendMessage({ type: 'FINDINGS', data: [finding] });
    }
  }

  function isVulnerable(version, vuln) {
    if (!version || version === 'unknown' || version === 'scanning...') return false;
    const below = vuln.below ? compareVersions(version, vuln.below) < 0 : true;
    const above = vuln.atOrAbove ? compareVersions(version, vuln.atOrAbove) >= 0 : true;
    return below && above;
  }

  // Mesma lógica de shared/utils.js (duplicada de propósito -- content script
  // não pode fazer `import` de módulo aqui). Respeita pré-release: "4.0.0-beta.1"
  // conta como MENOR que "4.0.0", não maior (era isso que dava antes).
  function compareVersions(v1, v2) {
    const parse = v => {
      const s = String(v).trim();
      const dash = s.indexOf('-');
      const core = dash === -1 ? s : s.slice(0, dash);
      const pre  = dash === -1 ? null : s.slice(dash + 1);
      const nums = core.replace(/[^0-9.]/g, '').split('.').map(n => parseInt(n, 10) || 0);
      return { nums, pre };
    };
    const a = parse(v1); const b = parse(v2);
    const len = Math.max(a.nums.length, b.nums.length);
    for (let i = 0; i < len; i++) {
      const diff = (a.nums[i] || 0) - (b.nums[i] || 0);
      if (diff !== 0) return diff > 0 ? 1 : -1;
    }
    if (a.pre && !b.pre) return -1;
    if (!a.pre && b.pre) return 1;
    if (a.pre && b.pre) return a.pre < b.pre ? -1 : (a.pre > b.pre ? 1 : 0);
    return 0;
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
