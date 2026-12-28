// Endpoint Harvester — popup logic
// Injeta uma função extratora na aba ativa que varre o HTML e os scripts
// INLINE já carregados (leitura passiva, sem baixar recursos externos) e
// devolve URLs, paths/APIs e parâmetros encontrados.

// Esta função roda no contexto da página (via chrome.scripting.executeScript).
function extractFromPage() {
  const urls = new Set();
  const paths = new Set();
  const params = new Set();

  // 1) Texto bruto de onde extrair: HTML completo + conteúdo de scripts inline.
  const buckets = [document.documentElement.outerHTML];
  for (const s of document.scripts) {
    if (!s.src && s.textContent) buckets.push(s.textContent);
  }
  const blob = buckets.join("\n");

  // 2) URLs absolutas (http/https).
  const urlRe = /https?:\/\/[^\s"'`<>()\[\]{}\\]+/gi;
  let m;
  while ((m = urlRe.exec(blob))) {
    const clean = m[0].replace(/[.,;:]+$/, "");
    urls.add(clean);
  }

  // 3) Paths relativos e endpoints de API (começam com / ou têm cara de rota).
  const pathRe = /["'`](\/[a-zA-Z0-9_\-./]+(?:\?[^"'`]*)?)["'`]/g;
  while ((m = pathRe.exec(blob))) {
    const p = m[1];
    if (p.length > 1 && !/\.(png|jpe?g|gif|svg|css|woff2?|ico|webp)(\?|$)/i.test(p)) {
      paths.add(p);
    }
  }

  // 4) Atributos que apontam para recursos (src, href, action, data-url).
  document.querySelectorAll("[src],[href],[action],[data-url]").forEach((el) => {
    ["src", "href", "action", "data-url"].forEach((a) => {
      const val = el.getAttribute(a);
      if (val && /^\/[^/]/.test(val)) paths.add(val);
      if (val && /^https?:/i.test(val)) urls.add(val);
    });
  });

  // 5) Nomes de parâmetros (de query strings encontradas nas URLs/paths).
  const collectParams = (str) => {
    const q = str.indexOf("?");
    if (q === -1) return;
    str
      .slice(q + 1)
      .split(/[&;]/)
      .forEach((kv) => {
        const k = kv.split("=")[0];
        if (k && /^[a-zA-Z0-9_\-\[\]]+$/.test(k)) params.add(k);
      });
  };
  [...urls, ...paths].forEach(collectParams);

  // Marca APIs prováveis.
  const tagOf = (p) =>
    /\/(api|graphql|rest|v\d+|wp-json|_next\/data|ajax|rpc)\b/i.test(p) ? "api" : "path";

  return {
    urls: [...urls].sort(),
    paths: [...paths].map((p) => ({ v: p, tag: tagOf(p) })).sort((a, b) => a.v.localeCompare(b.v)),
    params: [...params].sort()
  };
}

function getActiveTab() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => resolve(tabs[0]));
  });
}

let DATA = { urls: [], paths: [], params: [] };
let currentTab = "paths";

function renderList() {
  const resultsEl = document.getElementById("results");
  const filter = document.getElementById("filter").value.toLowerCase();
  let rows = [];

  if (currentTab === "paths") {
    rows = DATA.paths
      .filter((p) => p.v.toLowerCase().includes(filter))
      .map((p) => `<div class="row"><span class="tag ${p.tag}">${p.tag}</span>${escapeHtml(p.v)}</div>`);
  } else if (currentTab === "urls") {
    rows = DATA.urls
      .filter((u) => u.toLowerCase().includes(filter))
      .map((u) => `<div class="row">${escapeHtml(u)}</div>`);
  } else {
    rows = DATA.params
      .filter((p) => p.toLowerCase().includes(filter))
      .map((p) => `<div class="row"><span class="tag">param</span>${escapeHtml(p)}</div>`);
  }

  resultsEl.innerHTML = rows.length
    ? rows.join("")
    : '<div class="empty">Nada encontrado.</div>';

  document.getElementById("summary").textContent =
    `${DATA.paths.length} paths · ${DATA.urls.length} URLs · ${DATA.params.length} params`;
}

function currentVisibleText() {
  const filter = document.getElementById("filter").value.toLowerCase();
  if (currentTab === "paths")
    return DATA.paths.filter((p) => p.v.toLowerCase().includes(filter)).map((p) => p.v).join("\n");
  if (currentTab === "urls")
    return DATA.urls.filter((u) => u.toLowerCase().includes(filter)).join("\n");
  return DATA.params.filter((p) => p.toLowerCase().includes(filter)).join("\n");
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function init() {
  const tab = await getActiveTab();
  document.getElementById("url").textContent = tab ? tab.url : "";

  if (!tab || !/^https?:/.test(tab.url || "")) {
    document.getElementById("results").innerHTML =
      '<div class="empty">Abra uma página http(s) para extrair endpoints.</div>';
    return;
  }

  try {
    const [res] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractFromPage
    });
    DATA = res.result || DATA;
  } catch (e) {
    document.getElementById("results").innerHTML =
      '<div class="empty">Não foi possível injetar nesta página (talvez seja uma página protegida do navegador).</div>';
    return;
  }
  renderList();
}

// Abas
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentTab = btn.dataset.tab;
    renderList();
  });
});

document.getElementById("filter").addEventListener("input", renderList);

document.getElementById("copy").addEventListener("click", () => {
  navigator.clipboard.writeText(currentVisibleText()).then(() => {
    const btn = document.getElementById("copy");
    const old = btn.textContent;
    btn.textContent = "Copiado!";
    setTimeout(() => (btn.textContent = old), 1200);
  });
});

// Clicar numa linha copia só aquele item.
document.getElementById("results").addEventListener("click", (e) => {
  const row = e.target.closest(".row");
  if (row) navigator.clipboard.writeText(row.textContent.replace(/^(api|path|param)/i, "").trim());
});

init();
