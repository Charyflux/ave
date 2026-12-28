// AveOne XSS Hunter — agente de varredura em página

// ---------- funções puras (testáveis em Node) ----------
function detectContext(body, idx) {
  const before = body.slice(Math.max(0, idx - 500), idx);
  const lastScript = before.lastIndexOf("<script");
  const lastScriptEnd = before.lastIndexOf("</script");
  if (lastScript > lastScriptEnd) return "script";
  const lastLt = before.lastIndexOf("<");
  const lastGt = before.lastIndexOf(">");
  if (lastLt > lastGt) {
    const tagChunk = before.slice(lastLt);
    if (tagChunk.startsWith("<!--")) return "html";
    const m = /([\w-]+)\s*=\s*(["']?)[^<>]*$/.exec(tagChunk);
    if (m) {
      if (/^(href|src|action|formaction|data)$/i.test(m[1])) return "url";
      return m[2] === '"' ? "attr_double" : m[2] === "'" ? "attr_single" : "attr_unquoted";
    }
    return "attr_unquoted";
  }
  return "html";
}

const PAYLOAD_BY_CONTEXT = {
  html: "<svg/onload=alert(document.domain)>",
  html_newline: "%0A%3Cimg%20src=x%20onerror=alert(document.domain)%3E",
  attr_double: '"%0aonfocus=alert(document.domain)%0aautofocus="',
  attr_single: "'%0aonfocus=alert(document.domain)%0aautofocus='",
  attr_unquoted: "%0aonfocus=alert(document.domain)%0aautofocus=x",
  script: "';alert(document.domain)//",
  url: "javascript:alert(document.domain)"
};

function analyzeReflection(body, token, contentType) {
  const idx = body.indexOf(token);
  if (idx === -1) return null;

  const after = body.slice(idx + token.length, idx + token.length + 12);
  // o probe é TOKEN + \n + " + ' + < + > : verificar os primeiros chars, não só o 1º
  const probe = after.slice(0, 6);
  const alive = {
    newline: /[\n\r]/.test(probe),
    dquote: probe.includes('"'),
    squote: probe.includes("'"),
    angle: probe.includes("<")
  };
  const context = detectContext(body, idx);
  const isJson = /application\/json|text\/plain/i.test(contentType || "");

  const isHtml = /text\/html|application\/xhtml/i.test(contentType || "");
  let severity = "low";
  if (context === "html") severity = alive.angle && isHtml ? "medium" : "low";
  else if (context === "script") severity = (alive.dquote || alive.squote) && isHtml ? "medium" : "low";
  else if (context === "url") severity = isHtml ? "medium" : "low";
  else {
    const quoteAlive =
      context === "attr_double" ? alive.dquote :
      context === "attr_single" ? alive.squote : true;
    severity = (quoteAlive || alive.newline) && isHtml ? "medium" : "low";
  }

  let note = "";
  if (isJson) {
    severity = "low";
    note = "resposta JSON/texto — reflexão não confirma XSS no navegador";
  } else if (severity === "medium" && alive.newline) {
    note = "newline (%0A) sobreviveu — candidato, ainda sem prova de execução";
  }

  let payload;
  if (context === "html") payload = alive.newline ? PAYLOAD_BY_CONTEXT.html_newline : PAYLOAD_BY_CONTEXT.html;
  else payload = PAYLOAD_BY_CONTEXT[context] || PAYLOAD_BY_CONTEXT.html;

  const aliveList = Object.entries(alive).filter(([, v]) => v).map(([k]) => k);
  return { context, alive, aliveList, severity, payload, note, confidence: severity === "low" ? "low" : "candidate" };
}

// exporta para testes em Node
if (typeof module !== "undefined" && module.exports) {
  module.exports = { detectContext, analyzeReflection, PAYLOAD_BY_CONTEXT };
}

// ---------- parte browser (não roda em Node) ----------
if (typeof window !== "undefined" && typeof chrome !== "undefined" && chrome.runtime?.id) (() => {
  if (window.__aveoneScanner) return;
  window.__aveoneScanner = true;

  const DOM_SINKS = [
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
    "eval(", "setTimeout(", "setInterval(", "new Function",
    "location.hash", "location.search", "window.name", "document.referrer",
    "postMessage", "srcdoc"
  ];

  // nossos próprios probes/payloads — não reportar como finding
  const SELF_PATTERN = /av3[a-z0-9]{5,}|onerror=alert|svg\/onload|<img src=x/i;

  function report(findings) {
    if (!findings.length) return;
    chrome.runtime.sendMessage({ type: "findings", findings }).catch(() => {});
    showBadge(findings.length);
  }

  // ---------- detecção de WordPress ----------
  function detectWordPress() {
    const html = document.documentElement.innerHTML;
    const isWp = /wp-content|wp-includes/.test(html) ||
      !!document.querySelector('meta[name="generator"][content*="WordPress"]');
    if (!isWp) return { isWp: false, plugins: [] };
    const gen = document.querySelector('meta[name="generator"]');
    const version = gen ? (/WordPress\s+([\d.]+)/.exec(gen.content || "")?.[1] || null) : null;
    const plugins = new Set();
    let theme = null;
    document.querySelectorAll("script[src], link[href]").forEach(el => {
      const u = el.src || el.href || "";
      const mp = /\/wp-content\/plugins\/([^/]+)\//.exec(u);
      if (mp) plugins.add(mp[1]);
      const mt = /\/wp-content\/themes\/([^/]+)\//.exec(u);
      if (mt) theme = mt[1];
    });
    return {
      isWp, version, theme,
      plugins: [...plugins],
      cf7: /wpcf7|contact-form-7/i.test(html),
      search: !!document.querySelector('form[role="search"], input[name="s"]')
    };
  }

  // ---------- varredura passiva ----------
  function passiveScan() {
    const findings = [];
    const url = new URL(location.href);

    for (const [k, v] of url.searchParams) {
      if (SELF_PATTERN.test(v)) continue;
      findings.push({
        severity: "info",
        kind: "param",
        dedupeKey: `param:${k}`,
        title: `Parâmetro de URL: ${k}`,
        detail: `valor atual: ${v.slice(0, 80)}`,
        payload: PAYLOAD_BY_CONTEXT.html_newline
      });
    }

    if (location.hash.length > 1 && !SELF_PATTERN.test(location.hash)) {
      findings.push({
        severity: "info",
        kind: "hash",
        dedupeKey: "hash",
        title: "Fragmento # presente (DOM XSS?)",
        detail: location.hash.slice(0, 100),
        payload: "#<img src=x onerror=alert(document.domain)>"
      });
    }

    document.querySelectorAll("form").forEach((f, i) => {
      const fields = [...f.querySelectorAll("input,textarea,select")]
        .map(el => el.name || el.id || el.type).filter(Boolean);
      findings.push({
        severity: "info",
        kind: "form",
        dedupeKey: `form:${f.action || location.href}:${f.method || "GET"}`,
        title: `Formulário #${i + 1}: ${(f.method || "GET").toUpperCase()} ${f.action || location.href}`,
        detail: `campos: ${fields.join(", ") || "(nenhum nomeado)"}`
      });
    });

    document.querySelectorAll("script:not([src])").forEach((s, i) => {
      const t = s.textContent || "";
      const hits = DOM_SINKS.filter(sink => t.includes(sink));
      if (hits.length) {
        findings.push({
          severity: "info",
          kind: "dom-sink",
          dedupeKey: `sink:${i}:${hits[0]}`,
          title: `Script inline #${i + 1} usa sinks — revisar fluxo de dados`,
          detail: `${hits.join(", ")} · nenhum fluxo externo confirmado`,
          payload: PAYLOAD_BY_CONTEXT.script
        });
      }
    });

    let handlerCount = 0;
    const all = document.querySelectorAll("*");
    const cap = Math.min(all.length, 3000);
    for (let i = 0; i < cap; i++) {
      for (const attr of all[i].attributes || []) {
        if (/^on/i.test(attr.name)) { handlerCount++; break; }
      }
    }
    if (handlerCount > 0) {
      findings.push({
        severity: "info",
        kind: "handlers",
        dedupeKey: "handlers",
        title: `${handlerCount} elemento(s) com handlers inline (on*)`,
        detail: "superfície para XSS baseado em eventos"
      });
    }

    // ---------- WordPress ----------
    const wp = detectWordPress();
    if (wp.isWp) {
      findings.push({
        severity: "info",
        kind: "wordpress",
        dedupeKey: "wp:core",
        title: `WordPress detectado${wp.version ? " v" + wp.version : ""}${wp.theme ? " (tema: " + wp.theme + ")" : ""}`,
        detail: wp.version
          ? "versão exposta — confira CVEs conhecidos (wpscan.com)"
          : "versão não exposta (bom para eles)"
      });
      for (const p of wp.plugins.slice(0, 15)) {
        findings.push({
          severity: "info",
          kind: "wordpress",
          dedupeKey: "wp:plugin:" + p,
          title: `Plugin WP: ${p}`,
          detail: `pesquise vulns: wpscan.com / site:exploit-db.com ${p}`,
          payload: `/wp-content/plugins/${p}/`
        });
      }
      if (wp.cf7) {
        findings.push({
          severity: "medium",
          kind: "wordpress",
          dedupeKey: "wp:cf7",
          title: "Contact Form 7 — alvo clássico de Stored XSS",
          detail: "mensagens enviadas renderizam no wp-admin. Use 'Canário em forms' e aguarde o monitoramento de 24h.",
          payload: "<img src=x onerror=alert(document.domain)>"
        });
      }
      if (wp.search) {
        findings.push({
          severity: "info",
          kind: "wordpress",
          dedupeKey: "wp:search",
          title: "Busca nativa do WordPress presente (?s=)",
          detail: "teste reflexão: /?s=PAYLOAD — historicamente já teve XSS",
          payload: '/?s="><svg/onload=alert(document.domain)>'
        });
      }
    }

    checkPendingCanary(findings);
    checkStoredCanaries(findings);

    // modo auto-test: dispara o teste de reflexão sozinho (read-only, via fetch)
    chrome.storage.local.get("aveone_autotest", (data) => {
      if (data.aveone_autotest && new URL(location.href).searchParams.size) {
        setTimeout(() => testParams(), 800);
      }
    });
  }

  // ---------- stored XSS: canários persistentes por origem ----------
  function checkStoredCanaries(findings) {
    chrome.storage.local.get("aveone_canaries", (data) => {
      const list = (data.aveone_canaries || [])
        .filter(c => c.origin === location.origin && Date.now() - c.ts < 864e5);
      const html = document.documentElement.innerHTML;
      for (const c of list) {
        if (html.includes(c.token)) {
          findings.push({
            severity: "medium",
            kind: "stored",
            dedupeKey: "stored:" + c.token,
            title: "Candidato a XSS armazenado — canário persistente refletido",
            detail: `canário ${c.token} presente na página (plantado em ${new Date(c.ts).toLocaleString()}); execução não confirmada`,
            confidence: "candidate",
            payload: PAYLOAD_BY_CONTEXT.html
          });
        }
      }
      report(findings);
    });
  }

  // ---------- escuta do hook de DOM (world MAIN) ----------
  const seenDom = new Set();
  window.addEventListener("message", (e) => {
    const d = e.data;
    if (!d || !d.__aveone) return;
    const key = d.kind + "|" + (d.snippet || "");
    if (seenDom.has(key)) return;
    seenDom.add(key);
    report([{
      severity: "medium",
      kind: "dom-xss",
      dedupeKey: "dom:" + key.slice(0, 60),
      title: `Candidato a DOM XSS: fonte externa chegou ao sink ${d.kind}`,
      detail: `${(d.snippet || "").slice(0, 150)} · execução não confirmada`,
      confidence: "high-candidate",
      payload: "#<img src=x onerror=alert(document.domain)>"
    }]);
  });

  // ---------- canário de formulário (persiste entre páginas) ----------
  function checkPendingCanary(findings) {
    const canary = sessionStorage.getItem("aveone_canary");
    if (!canary) return;
    sessionStorage.removeItem("aveone_canary");
    const html = document.documentElement.innerHTML;
    const idx = html.indexOf(canary);
    if (idx === -1) return;
    const res = analyzeReflection(html, canary, "text/html");
    if (!res) return;
    findings.push({
      severity: res.severity === "low" ? "info" : "medium",
      kind: "form-reflection",
      dedupeKey: "form-reflection:" + canary,
      title: res.severity === "low"
        ? "Canário de formulário refletido (escapado ou contexto não executável)"
        : "Candidato a XSS refletido via formulário",
      detail: `${res.context}; caracteres vivos: ${res.aliveList.join(", ") || "nenhum"} · execução não confirmada`,
      confidence: res.confidence,
      payload: PAYLOAD_BY_CONTEXT.html
    });
  }

  function fillForms() {
    const token = "av3" + Math.random().toString(36).slice(2, 8);
    sessionStorage.setItem("aveone_canary", token);
    chrome.storage.local.get("aveone_canaries", (data) => {
      const list = (data.aveone_canaries || []).filter(c => Date.now() - c.ts < 864e5);
      list.push({ token, origin: location.origin, ts: Date.now() });
      chrome.storage.local.set({ aveone_canaries: list });
    });
    let count = 0;
    document.querySelectorAll("input,textarea").forEach(el => {
      const t = (el.type || "").toLowerCase();
      if (["hidden", "submit", "button", "checkbox", "radio", "file", "password"].includes(t)) return;
      el.value = token + "\"'><";
      el.style.outline = "2px solid #f85149";
      el.style.background = "#3d1d1d";
      count++;
    });
    return { ok: true, count, token };
  }

  // ---------- teste ativo: um parâmetro por vez ----------
  async function fetchProbe(url) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      return await fetch(url, {
        credentials: "omit",
        cache: "no-store",
        redirect: "manual",
        signal: controller.signal,
        headers: { "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.8,*/*;q=0.1" }
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async function testParams() {
    const url = new URL(location.href);
    const keys = [...new Set([...url.searchParams.keys()])];
    if (!keys.length) {
      return { ok: false, error: "Esta URL não tem parâmetros (?a=b)." };
    }
    const token = "av3" + Math.random().toString(36).slice(2, 8);
    // canário + %0A (quebra de linha) + aspas e ângulos, tudo URL-encoded
    const probe = token + "%0a%22%27%3C%3E";
    const findings = [];
    let reflected = 0;

    for (const k of keys.slice(0, 8)) {
      const testUrl = new URL(location.href);
      testUrl.searchParams.set(k, probe);
      if (testUrl.origin !== location.origin) continue;
      let body, ct;
      try {
        const r = await fetchProbe(testUrl.toString());
        if (r.status < 200 || r.status >= 400 || r.type === "opaqueredirect") continue;
        ct = r.headers.get("content-type") || "";
        body = await r.text();
      } catch (e) {
        continue;
      }
      const res = analyzeReflection(body, token, ct);
      if (!res) continue;
      reflected++;
      findings.push({
        severity: res.severity,
        kind: "reflection",
        dedupeKey: `reflection:${location.pathname}:${k}`,
        title: `Reflexão em "${k}" — contexto: ${res.context.toUpperCase()}`,
        detail:
          `caracteres vivos: ${res.aliveList.join(", ") || "nenhum"}` +
          (res.note ? ` | ${res.note}` : "") +
          ` | confiança: ${res.confidence} | content-type: ${ct.split(";")[0] || "?"}`,
        confidence: res.confidence,
        payload: res.payload
      });
    }

    report(findings);
    return {
      ok: true,
      count: findings.length,
      reflected,
      tested: Math.min(keys.length, 8),
      findings: findings.map(f => ({ title: f.title, severity: f.severity, detail: f.detail }))
    };
  }

  // ---------- alerta visual na página ----------
  function showBadge(n) {
    let el = document.getElementById("aveone-badge");
    if (!el) {
      el = document.createElement("div");
      el.id = "aveone-badge";
      el.style.cssText =
        "position:fixed;bottom:12px;right:12px;z-index:2147483647;" +
        "background:#161b22;color:#3fb950;border:1px solid #3fb950;" +
        "padding:8px 12px;border-radius:8px;font:600 12px monospace;" +
        "box-shadow:0 4px 14px rgba(0,0,0,.5);cursor:pointer";
      el.onclick = () => el.remove();
      document.documentElement.appendChild(el);
    }
    const total = (parseInt(el.dataset.n || "0", 10) + n);
    el.dataset.n = total;
    el.textContent = `AveOne: ${total} ponto(s) de injeção`;
  }

  // ---------- API exposta para testes E2E ----------
  window.__aveone = { testParams, fillForms, analyzeReflection, detectContext };

  // ---------- comandos do popup ----------
  chrome.runtime.onMessage.addListener((msg, _s, sendResponse) => {
    if (msg.type === "fillForms") { sendResponse(fillForms()); return; }
    if (msg.type === "fuzzForms") {
      chrome.storage.local.get({ aveone_allow_form_submit: false }, (data) => {
        if (!data.aveone_allow_form_submit) {
          sendResponse({ ok: false, error: "Submissão automática bloqueada por segurança; use preencher e submeta manualmente." });
          return;
        }
        const forms = document.querySelectorAll("form");
        if (!forms.length) { sendResponse({ ok: false, error: "Nenhum formulário na página." }); return; }
        const r = fillForms();
        const f = forms[0];
        if (f.requestSubmit) f.requestSubmit(); else f.submit();
        sendResponse({ ok: true, count: r.count, submitted: true });
      });
      return true;
    }
    if (msg.type === "testParams") {
      testParams().then(sendResponse);
      return true;
    }
    if (msg.type === "rescan") {
      passiveScan();
      sendResponse({ ok: true });
      return;
    }
  });

  passiveScan();
})();
