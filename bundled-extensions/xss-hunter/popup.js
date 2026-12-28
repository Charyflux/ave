// AveOne XSS Hunter — popup
const $ = (id) => document.getElementById(id);
const statusEl = $("status");
let activeTabId = null;

function setStatus(msg, level = "ok") {
  statusEl.textContent = msg;
  statusEl.className = level === "err" ? "err" : level === "warn" ? "warn" : "";
  setTimeout(() => { statusEl.textContent = ""; statusEl.className = ""; }, 3000);
}

async function getTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

// ---------- Scanner ----------
let currentWaf = null;

async function loadFindings() {
  const tab = await getTab();
  activeTabId = tab.id;
  const resp = await chrome.runtime.sendMessage({ type: "getFindings", tabId: tab.id });
  const findings = resp?.findings || [];
  currentWaf = resp?.waf || null;
  renderFindings(findings);
  renderWaf(currentWaf);
  renderHistory(tab.url);
}

function renderWaf(waf) {
  $("waf").innerHTML = waf
    ? `WAF/CDN detectado: <b>${waf}</b> — use os bypasses da aba Arsenal`
    : "";
}

function renderHistory(url) {
  try {
    const host = new URL(url).host;
    chrome.storage.local.get("history", (data) => {
      const h = (data.history || {})[host];
      if (h) {
        $("waf").innerHTML += `<br>Histórico deste domínio: <b>${h.high}</b> altos / ${h.total} achados — último scan ${new Date(h.last).toLocaleString()}`;
      }
    });
  } catch (e) {}
}

function renderFindings(findings) {
  const stats = $("stats");
  const box = $("findings");
  box.innerHTML = "";

  const count = (s) => findings.filter(f => f.severity === s).length;
  stats.innerHTML =
    `<span class="sev-high"><b>${count("high")}</b> altos</span>` +
    `<span class="sev-medium"><b>${count("medium")}</b> médios</span>` +
    `<span><b>${count("low") + count("info")}</b> info</span>`;

  if (!findings.length) {
    box.innerHTML = '<div class="empty">Nenhum ponto encontrado nesta página ainda.</div>';
    return;
  }

  const order = { high: 0, medium: 1, low: 2, info: 3 };
  findings.sort((a, b) => (order[a.severity] ?? 3) - (order[b.severity] ?? 3));

  for (const f of findings) {
    const div = document.createElement("div");
    div.className = `finding sev-${f.severity}`;
    div.innerHTML = `<div class="title"></div><div class="detail"></div>`;
    div.querySelector(".title").textContent = f.title;
    const tag = document.createElement("span");
    tag.className = "tag";
    tag.textContent = f.severity;
    div.querySelector(".title").appendChild(tag);
    div.querySelector(".detail").textContent = f.detail || "";
    if (f.payload) {
      const p = document.createElement("code");
      p.className = "payload-sug";
      p.textContent = f.payload;
      p.title = "Clique para copiar";
      p.onclick = () => copyText(f.payload);
      div.appendChild(p);
    }
    // botão de análise do Assistant (offline)
    const abtn = document.createElement("button");
    abtn.className = "analysis-btn";
    abtn.textContent = "🤖 O que significa?";
    const box2 = document.createElement("div");
    box2.className = "analysis";
    box2.hidden = true;
    abtn.onclick = () => {
      if (!box2.hidden) { box2.hidden = true; return; }
      const a = explainFinding(f, currentWaf);
      box2.innerHTML =
        `<div class="veredito"></div><div class="resumo"></div>` +
        `<b>Próximos passos:</b><ol></ol>` +
        `<b>Melhor payload:</b> <code></code>` +
        `<div class="waf-tip"></div>`;
      box2.querySelector(".veredito").textContent = a.veredito;
      box2.querySelector(".resumo").textContent = a.resumo;
      const ol = box2.querySelector("ol");
      for (const s of a.passos) {
        const li = document.createElement("li");
        li.textContent = s;
        ol.appendChild(li);
      }
      box2.querySelector("code").textContent = a.melhorPayload || "";
      box2.querySelector(".waf-tip").textContent = "🛡 " + a.waf;
      box2.hidden = false;
    };
    div.appendChild(abtn);
    div.appendChild(box2);
    box.appendChild(div);
  }
}

async function sendCommand(command, btn) {
  const tab = await getTab();
  btn.disabled = true;
  try {
    const resp = await chrome.runtime.sendMessage({ type: "command", tabId: tab.id, command });
    if (!resp) {
      setStatus("Recarregue a página para ativar o agente", "err");
    } else if (resp.ok === false) {
      setStatus(resp.error || "Falha", "warn");
    } else if (command === "fillForms") {
      setStatus(`${resp.count} campo(s) preenchidos — submeta o form`);
    } else if (command === "fuzzForms") {
      setStatus(`Fuzz: ${resp.count} campo(s) preenchidos + form submetido`);
    } else if (command === "testParams") {
      setStatus(resp.count
        ? `${resp.count} reflexão(ões) em ${resp.tested} parâmetro(s) testados`
        : (resp.note || `Sem reflexão (${resp.tested || 0} testados)`));
    }
  } catch (e) {
    setStatus("Erro: " + e.message, "err");
  }
  btn.disabled = false;
  setTimeout(loadFindings, 400);
}

$("btn-test").onclick = (e) => sendCommand("testParams", e.target);
$("btn-fill").onclick = (e) => sendCommand("fillForms", e.target);
$("btn-fuzz").onclick = (e) => sendCommand("fuzzForms", e.target);
$("btn-export").onclick = exportReport;

// toggle do modo auto-test
const autoEl = $("autotest");
chrome.storage.local.get("aveone_autotest", (d) => { autoEl.checked = !!d.aveone_autotest; });
autoEl.onchange = () => {
  chrome.storage.local.set({ aveone_autotest: autoEl.checked });
  setStatus(autoEl.checked ? "Auto-test LIGADO — parâmetros serão testados sozinhos" : "Auto-test desligado");
};

// ---------- IA em nuvem (opcional) ----------
$("ai-toggle").onclick = () => {
  const body = $("ai-body");
  body.hidden = !body.hidden;
  $("ai-toggle").querySelector("span").textContent = body.hidden ? "▸" : "▾";
};

chrome.storage.local.get("aveone_ai", (d) => {
  const cfg = d.aveone_ai || {};
  $("ai-endpoint").value = cfg.endpoint || "";
  $("ai-key").value = cfg.key || "";
  $("ai-model").value = cfg.model || "";
});

$("ai-save").onclick = () => {
  chrome.storage.local.set({
    aveone_ai: {
      endpoint: $("ai-endpoint").value.trim().replace(/\/+$/, ""),
      key: $("ai-key").value.trim(),
      model: $("ai-model").value.trim()
    }
  });
  setStatus("Config de IA salva!");
};

$("ai-run").onclick = async () => {
  const endpoint = $("ai-endpoint").value.trim().replace(/\/+$/, "");
  const key = $("ai-key").value.trim();
  const model = $("ai-model").value.trim();
  const out = $("ai-output");
  if (!endpoint || !key || !model) {
    out.textContent = "Preencha endpoint, API key e modelo. Compatível com OpenAI, OpenRouter, Groq e Ollama (/v1).";
    return;
  }
  const tab = await getTab();
  const resp = await chrome.runtime.sendMessage({ type: "getFindings", tabId: tab.id });
  const findings = resp?.findings || [];
  if (!findings.length) {
    out.textContent = "Sem achados nesta página para analisar.";
    return;
  }
  const prompt = buildLlmPrompt(tab.url, resp?.waf, findings);
  out.textContent = "Analisando...";
  try {
    const r = await fetch(`${endpoint}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${key}`
      },
      body: JSON.stringify({
        model,
        messages: [
          { role: "system", content: prompt.system },
          { role: "user", content: prompt.user }
        ],
        temperature: 0.3
      })
    });
    const data = await r.json();
    const text = data.choices?.[0]?.message?.content;
    out.textContent = text || ("Resposta inesperada: " + JSON.stringify(data).slice(0, 300));
  } catch (e) {
    out.textContent = "Falha na chamada de IA: " + e.message;
  }
};

async function exportReport() {
  const tab = await getTab();
  const resp = await chrome.runtime.sendMessage({ type: "getFindings", tabId: tab.id });
  const findings = resp?.findings || [];
  const lines = [
    `# Relatório XSS — AveOne XSS Hunter`,
    ``,
    `- Alvo: ${tab.url}`,
    `- Data: ${new Date().toISOString()}`,
    `- WAF/CDN: ${resp?.waf || "não detectado"}`,
    ``,
    `## Achados (${findings.length})`,
    ``
  ];
  for (const f of findings) {
    lines.push(`### [${(f.severity || "").toUpperCase()}] ${f.title}`);
    if (f.detail) lines.push(`- Detalhe: \`${f.detail}\``);
    if (f.payload) lines.push(`- Payload sugerido: \`${f.payload}\``);
    lines.push(``);
  }
  lines.push(`---`, `Gerado pela AveOne XSS Hunter v3.0 — testes autorizados apenas.`);
  const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `aveone-report-${new URL(tab.url).host}-${Date.now()}.md`;
  a.click();
  URL.revokeObjectURL(a.href);
  setStatus("Relatório exportado!");
}
$("btn-clear").onclick = async () => {
  const tab = await getTab();
  await chrome.runtime.sendMessage({ type: "clear", tabId: tab.id });
  loadFindings();
  setStatus("Limpo");
};

// ---------- Arsenal ----------
let activeCategory = "all";
let query = "";
const categories = ["all", ...PAYLOADS.map(c => c.category)];

function renderArsenal() {
  const tabsEl = $("cat-tabs");
  const listEl = $("payloads");
  tabsEl.innerHTML = "";
  listEl.innerHTML = "";

  for (const cat of categories) {
    const btn = document.createElement("button");
    btn.textContent = cat === "all" ? "Todos" : cat;
    btn.className = cat === activeCategory ? "active" : "";
    btn.onclick = () => { activeCategory = cat; renderArsenal(); };
    tabsEl.appendChild(btn);
  }

  const cats = PAYLOADS.filter(c => activeCategory === "all" || c.category === activeCategory);
  let shown = 0;
  for (const cat of cats) {
    for (const group of cat.groups) {
      const items = group.items.filter(p =>
        !query || p.code.toLowerCase().includes(query) || p.desc.toLowerCase().includes(query));
      if (!items.length) continue;
      shown += items.length;
      const title = document.createElement("div");
      title.className = "group-title";
      title.textContent = `${cat.category} — ${group.title}`;
      listEl.appendChild(title);
      for (const p of items) {
        const btn = document.createElement("button");
        btn.className = "payload";
        btn.innerHTML = "<code></code><span class=desc></span>";
        btn.querySelector("code").textContent = p.code;
        btn.querySelector(".desc").textContent = p.desc;
        btn.onclick = () => copyText(p.code);
        listEl.appendChild(btn);
      }
    }
  }
  if (!shown) listEl.innerHTML = '<div class="empty">Nenhum payload encontrado.</div>';
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus("Copiado!");
  } catch {
    setStatus("Falha ao copiar", "err");
  }
}

$("search").addEventListener("input", () => {
  query = $("search").value.trim().toLowerCase();
  renderArsenal();
});

// ---------- alternância de visão ----------
$("tab-scanner").onclick = () => {
  $("tab-scanner").classList.add("active");
  $("tab-arsenal").classList.remove("active");
  $("view-scanner").hidden = false;
  $("view-arsenal").hidden = true;
  loadFindings();
};
$("tab-arsenal").onclick = () => {
  $("tab-arsenal").classList.add("active");
  $("tab-scanner").classList.remove("active");
  $("view-arsenal").hidden = false;
  $("view-scanner").hidden = true;
};

renderArsenal();
loadFindings();
