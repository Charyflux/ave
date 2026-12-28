const tabsEl = document.getElementById("tabs");
const listEl = document.getElementById("payloads");
const searchEl = document.getElementById("search");
const statusEl = document.getElementById("status");

let activeCategory = "all";
let query = "";

const categories = ["all", ...PAYLOADS.map(c => c.category)];

function renderTabs() {
  tabsEl.innerHTML = "";
  for (const cat of categories) {
    const btn = document.createElement("button");
    btn.textContent = cat === "all" ? "Todos" : cat;
    btn.className = cat === activeCategory ? "active" : "";
    btn.onclick = () => { activeCategory = cat; render(); };
    tabsEl.appendChild(btn);
  }
}

function matches(text) {
  return text.toLowerCase().includes(query);
}

function render() {
  renderTabs();
  listEl.innerHTML = "";

  const cats = PAYLOADS.filter(c => activeCategory === "all" || c.category === activeCategory);
  let shown = 0;

  for (const cat of cats) {
    for (const group of cat.groups) {
      const items = group.items.filter(p => !query || matches(p.code) || matches(p.desc));
      if (!items.length) continue;
      shown += items.length;

      const title = document.createElement("div");
      title.className = "group-title";
      title.textContent = `${cat.category} — ${group.title}`;
      listEl.appendChild(title);

      for (const p of items) {
        const btn = document.createElement("button");
        btn.className = "payload";
        btn.innerHTML = `<code></code><span class="desc"></span>`;
        btn.querySelector("code").textContent = p.code;
        btn.querySelector(".desc").textContent = p.desc;
        btn.onclick = (e) => e.ctrlKey || e.metaKey ? injectPayload(p.code) : copyPayload(p.code);
        listEl.appendChild(btn);
      }
    }
  }

  if (!shown) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "Nenhum payload encontrado.";
    listEl.appendChild(empty);
  }
}

function setStatus(msg, isErr = false) {
  statusEl.textContent = msg;
  statusEl.className = isErr ? "err" : "";
  setTimeout(() => { statusEl.textContent = ""; statusEl.className = ""; }, 2500);
}

async function copyPayload(code) {
  try {
    await navigator.clipboard.writeText(code);
    setStatus("Copiado!");
  } catch {
    setStatus("Falha ao copiar", true);
  }
}

async function injectPayload(code) {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: (payload) => {
        let el = document.activeElement;
        if (!el || !/^(INPUT|TEXTAREA)$/.test(el.tagName) && !el.isContentEditable) {
          el = document.querySelector("input:not([type=hidden]):not([type=submit]):not([type=button]), textarea, [contenteditable=true]");
        }
        if (!el) return false;
        if (el.isContentEditable) {
          el.textContent = payload;
        } else {
          el.value = payload;
        }
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        el.focus();
        return true;
      },
      args: [code]
    }).then(([result]) => {
      setStatus(result?.result ? "Injetado no campo!" : "Nenhum campo encontrado", !result?.result);
    });
  } catch {
    setStatus("Sem permissão nesta página", true);
  }
}

searchEl.addEventListener("input", () => {
  query = searchEl.value.trim().toLowerCase();
  render();
});

render();
