const AveLinks = (() => {
  function parse(text, fmt = "txt") {
    if (text.length > 2097152) throw Error("Arquivo acima do limite de 2 MiB.");
    let lines;
    if (fmt === "json") {
      const data = JSON.parse(text);
      lines = Array.isArray(data) ? data : data?.urls;
      if (!Array.isArray(lines)) throw Error("Lista esperada");
    } else {
      lines = text
        .replace(/^\uFEFF/, "")
        .split(/\r?\n/)
        .filter((s) => s.trim());
      if (fmt === "csv") {
        if (/^"?url"?$/i.test(lines[0]?.trim())) lines.shift();
        lines = lines.map((s) => s.replace(/^"([^"]*)"$/, "$1"));
      }
    }
    if (lines.length > 10000) throw Error("Lista extensa");
    const rows = [];
    for (const value of lines) {
      if (typeof value !== "string") continue;
      const s = value.trim();
      if (
        s.length > 4096 ||
        !/^https?:\/\//i.test(s) ||
        /[\s\\<>"\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(s)
      )
        continue;
      try {
        const u = new URL(s);
        if (u.username || u.password || !u.hostname) continue;
        u.search = "";
        u.hash = "";
        u.hostname = u.hostname.replace(/\.$/, "");
        if (!u.hostname || u.href.length > 4096) continue;
        rows.push({
          url: u.href,
          host: u.hostname,
          ext:
            u.pathname.match(/\.[a-z\d]{1,12}$/i)?.[0].toLowerCase() ||
            "Sem extensão",
        });
      } catch {
        continue;
      }
    }
    return { rows, invalid: lines.length - rows.length };
  }
  function filter(
    rows,
    { ignore = "", query = "", ext = "", unique = true, group = true } = {},
  ) {
    const rules = new Set(
      ignore
        .toLowerCase()
        .split(/[,\s]+/)
        .filter(Boolean)
        .map((s) => s.replace(/\.$/, "")),
    );
    const q = query.trim().toLowerCase(),
      seen = new Set();
    const result = rows.filter((r) => {
      if (
        (ext && r.ext !== ext) ||
        !r.url.toLowerCase().includes(q) ||
        (unique && seen.has(r.url))
      )
        return false;
      let h = r.host;
      while (h) {
        if (rules.has(h)) return false;
        const dot = h.indexOf(".");
        if (dot < 0) break;
        h = h.slice(dot + 1);
      }
      seen.add(r.url);
      return true;
    });
    return group ? result.sort((a, b) => a.host.localeCompare(b.host)) : result;
  }
  function serialize(rows, fmt) {
    const urls = rows.map((r) => r.url);
    if (fmt === "JSON") return JSON.stringify(urls, null, 2);
    if (fmt === "CSV")
      return [
        "url",
        ...urls.map((s) => '"' + s.replaceAll('"', '""') + '"'),
      ].join("\r\n");
    return urls.join("\n");
  }
  return { parse, filter, serialize };
})();
if (typeof module !== "undefined") module.exports = AveLinks;
else initLinks();
function initLinks() {
  const get = (id) => document.getElementById("links" + id);
  let rows = [],
    visible = [],
    page = 0,
    revision = 0;
  const status = (t) => (get("Status").textContent = t);
  function draw() {
    const list = get("List");
    list.replaceChildren();
    let parent = list,
      last;
    for (const row of visible.slice(page * 50, page * 50 + 50)) {
      if (get("Group").checked && last !== row.host) {
        last = row.host;
        parent = document.createElement("details");
        parent.open = true;
        const heading = document.createElement("summary");
        heading.textContent = row.host;
        parent.append(heading);
        list.append(parent);
      }
      const label = document.createElement("div");
      label.textContent = row.url;
      parent.append(label);
    }
    if (!visible.length)
      list.textContent = rows.length
        ? "Nenhum resultado para os filtros atuais."
        : "Cole uma lista ou clique em Exemplo.";
    list.scrollTop = 0;
    get("Page").textContent =
      page + 1 + " / " + Math.max(1, Math.ceil(visible.length / 50));
    get("Prev").disabled = !page;
    get("Next").disabled = (page + 1) * 50 >= visible.length;
    get("Save").disabled = get("Copy").disabled = !visible.length;
  }
  function apply() {
    page = 0;
    visible = AveLinks.filter(rows, {
      query: get("Find").value,
      ignore: get("Ignore").value,
      ext: get("Ext").value,
      group: get("Group").checked,
      unique: get("Unique").checked,
    });
    const label = (n, one, many) => n + " " + (n === 1 ? one : many);
    get("Stats").textContent = [
      label(rows.length, "link", "links"),
      label(new Set(rows.map((r) => r.url)).size, "único", "únicos"),
      label(new Set(rows.map((r) => r.host)).size, "domínio", "domínios"),
      label(visible.length, "filtrado", "filtrados"),
    ].join(" · ");
    draw();
  }
  function refresh() {
    const ext = get("Ext"),
      selected = ext.value;
    ext.replaceChildren(
      new Option("Todas as extensões", ""),
      ...[...new Set(rows.map((r) => r.ext))]
        .sort()
        .map((s) => new Option(s, s)),
    );
    if (rows.length) ext.value = selected;
    apply();
  }
  function add(text, fmt) {
    try {
      const parsed = AveLinks.parse(text, fmt);
      if (rows.length + parsed.rows.length > 10000 || !parsed.rows.length)
        throw Error();
      rows.push(...parsed.rows);
      refresh();
      status(
        "Adicionados: " +
          parsed.rows.length +
          " · Inválidos: " +
          parsed.invalid,
      );
      return true;
    } catch {
      status(
        "Verifique o formato. Até 10 mil links e 2 MiB por arquivo. Lista preservada.",
      );
      return false;
    }
  }
  get("Add").onclick = () => {
    if (add(get("Paste").value)) get("Paste").value = "";
  };
  get("Import").onclick = () => get("File").click();
  get("File").onchange = async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    const token = ++revision,
      fmt = file.name.split(".").pop().toLowerCase();
    if (file.size > 2097152 || !["txt", "csv", "json"].includes(fmt))
      return status("Use TXT, CSV ou JSON de até 2 MiB.");
    try {
      const content = await file.text();
      if (revision === token) add(content, fmt);
    } catch {
      status("Falha de leitura.");
    }
  };
  get("Demo").onclick = () =>
    add(
      "https://example.org/guia.pdf\nhttps://example.org/guia.pdf\nhttps://docs.example.org/manual.html\nhttps://example.net/",
    );
  get("Clear").onclick = () => {
    revision++;
    rows = [];
    for (const k of ["Paste", "Find", "Ignore"]) get(k).value = "";
    get("Unique").checked = get("Group").checked = true;
    refresh();
    status("Lista limpa.");
  };
  for (const k of ["Find", "Ignore", "Unique", "Group", "Ext"])
    get(k).oninput = () => {
      status("");
      apply();
    };
  get("Prev").onclick = () => {
    page--;
    draw();
  };
  get("Next").onclick = () => {
    page++;
    draw();
  };
  get("Close").onclick = () => get("").close();
  get("Copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText(AveLinks.serialize(visible, "TXT"));
      status("Lista filtrada copiada.");
    } catch {
      status("Não foi possível copiar.");
    }
  };
  get("Save").onclick = () => {
    const fmt = get("Fmt").value,
      a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([AveLinks.serialize(visible, fmt)], {
        type: "application/octet-stream",
      }),
    );
    a.download = "avelinks." + fmt.toLowerCase();
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  };
  refresh();
}
