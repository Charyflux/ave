(() => {
  const el = (id) => document.getElementById(id);
  const status = (message) => (el("exStatus").textContent = message);
  const node = (tag, text) => {
    const n = document.createElement(tag);
    n.textContent = text;
    return n;
  };
  const projects = [];
  let project,
    visible = [],
    page = 0;
  const fields = ["notes", "actions", "jsonA", "jsonB"];
  function selectProject(index) {
    project = projects[index];
    el("projects").selectedIndex = index;
    el("titleProject").value = project.title;
    for (const field of fields) el(field).value = project[field];
    el("diff").replaceChildren();
    refresh();
    status("Importação local · até 2 MiB e 5.000 endereços por projeto.");
  }
  function create() {
    const title = "Projeto " + (projects.length + 1);
    projects.push({
      title,
      notes: "",
      actions: "",
      jsonA: "",
      jsonB: "",
      urls: new Set(),
    });
    el("projects").add(new Option(title));
    selectProject(projects.length - 1);
  }
  el("newProject").onclick = () => {
    create();
    el("titleProject").select();
  };
  el("titleProject").oninput = (e) => {
    const option = el("projects").selectedOptions[0];
    option.text = project.title = e.target.value.trim() || "Sem título";
  };
  el("projects").onchange = (e) => selectProject(e.target.selectedIndex);
  for (const field of fields)
    el(field).oninput = (e) => {
      project[field] = e.target.value;
      if (field.startsWith("json")) el("diff").replaceChildren();
    };
  el("exClose").onclick = () => el("explorer").close();
  function pane(id) {
    for (const b of document.querySelectorAll("[data-pane]")) {
      const active = id === b.dataset.pane;
      el(b.dataset.pane).hidden = !active;
      b.setAttribute("aria-pressed", String(active));
      b.onclick = () => pane(b.dataset.pane);
    }
  }
  function parse(text, xml) {
    if (!xml) return text.split(/\r?\n/);
    if (/<!DOCTYPE|<!ENTITY/i.test(text))
      throw Error("XML com declarações externas não aceito.");
    const doc = new DOMParser().parseFromString(text, "application/xml");
    if (
      doc.querySelector("parsererror") ||
      !["urlset", "sitemapindex"].includes(doc.documentElement.localName)
    )
      throw Error("Selecione um sitemap XML válido.");
    return Array.from(doc.getElementsByTagNameNS("*", "loc"))
      .filter((n) => ["url", "sitemap"].includes(n.parentElement.localName))
      .map((n) => n.textContent);
  }
  function merge(lines) {
    const next = new Set(project.urls);
    let skipped = 0;
    for (const line of lines) {
      try {
        const u = new URL(line.trim());
        if (
          !["https:", "http:"].includes(u.protocol) ||
          u.username ||
          u.password ||
          u.pathname.length > 2048
        )
          throw Error();
        next.add(u.origin + u.pathname);
      } catch {
        skipped++;
      }
      if (next.size > 5000)
        throw Error("Limite de 5.000 endereços. Lista anterior mantida.");
    }
    status(
      next.size -
        project.urls.size +
        " novos · " +
        skipped +
        " linhas ignoradas · parâmetros e fragmentos removidos.",
    );
    project.urls = next;
    refresh();
  }
  el("readMap").onclick = () => el("mapFile").click();
  el("mapFile").onchange = async (e) => {
    const file = e.target.files[0],
      owner = project;
    e.target.value = "";
    if (!file) return;
    try {
      if (file.size > 2097152) throw Error("Limite de 2 MiB.");
      const content = await file.text();
      if (project === owner) merge(parse(content, /\.xml$/i.test(file.name)));
    } catch (err) {
      status(err.message);
    }
  };
  el("loadDemo").onclick = () =>
    merge([
      "https://example.org/",
      "https://example.org/manual/inicio.html",
      "https://example.org/manual/guia.pdf",
      "https://docs.example.org/ajuda",
    ]);
  let entries = [];
  function refresh() {
    entries = [...project.urls].sort().map((url) => {
      const u = new URL(url);
      return {
        url,
        host: u.host,
        origin: u.origin,
        path: u.pathname,
        ext:
          u.pathname.match(/\.[a-z0-9]{1,12}$/i)?.[0].toLowerCase() ||
          "Sem extensão",
      };
    });
    for (const [key, label] of [
      ["host", "Domínios"],
      ["ext", "Extensões"],
    ]) {
      const options = [...new Set(entries.map((r) => r[key]))].sort();
      el(key + "Filter").replaceChildren(
        new Option(label, ""),
        ...options.map((s) => new Option(s, s)),
      );
    }
    for (const key of ["path", "host", "ext"])
      el(key + "Filter").value = project.filters?.[key] || "";
    filter();
  }
  function filter() {
    page = 0;
    const q = el("pathFilter").value.toLowerCase(),
      host = el("hostFilter").value,
      ext = el("extFilter").value;
    project.filters = { path: el("pathFilter").value, host, ext };
    visible = entries.filter(
      (r) =>
        r.path.toLowerCase().includes(q) &&
        (!host || r.host === host) &&
        (!ext || r.ext === ext),
    );
    draw();
  }
  for (const key of ["path", "host", "ext"])
    el(key + "Filter").oninput = filter;
  function draw() {
    el("stats").textContent =
      visible.length +
      " de " +
      entries.length +
      " endereços · " +
      new Set(visible.map((r) => r.host)).size +
      " hosts · " +
      new Set(visible.map((r) => r.ext)).size +
      " tipos de caminho";
    const root = el("tree"),
      groups = new Map();
    root.replaceChildren();
    if (!visible.length)
      root.textContent = entries.length
        ? "Nenhum resultado."
        : "Importe um sitemap ou use o exemplo.";
    for (const r of visible.slice(page * 50, page * 50 + 50)) {
      let parent = root,
        key = "";
      const parts = r.path.slice(1).split("/");
      const folders = [
        r.origin,
        ...parts.splice(0, Math.min(10, parts.length - 1)),
      ];
      for (const part of folders) {
        key += "/" + part;
        if (!groups.has(key)) {
          const branch = document.createElement("details");
          branch.open = true;
          branch.append(node("summary", part + "/"));
          parent.append(branch);
          groups.set(key, branch);
        }
        parent = groups.get(key);
      }
      const leaf = node("div", "　" + (parts.join("/") || "/"));
      leaf.title = r.url;
      parent.append(leaf);
    }
    root.scrollTop = 0;
    el("mapPage").textContent =
      page + 1 + " / " + Math.max(1, Math.ceil(visible.length / 50));
    el("prevMap").disabled = !page;
    el("nextMap").disabled = (page + 1) * 50 >= visible.length;
  }
  el("prevMap").onclick = () => {
    page--;
    draw();
  };
  el("nextMap").onclick = () => {
    page++;
    draw();
  };
  el("compare").onclick = () => {
    const output = el("diff");
    output.replaceChildren();
    let changes = 0;
    function line(path, data, removed) {
      const text =
        (removed ? "− " : "+ ") + (path || "/") + "  " + JSON.stringify(data);
      const row = node("div", text);
      row.className = removed ? "removed" : "added";
      output.append(row);
    }
    function walk(a, b, path = "", depth = 0) {
      if (a === b || changes >= 500) return;
      if (depth > 100) throw Error();
      if (
        a &&
        b &&
        typeof a === "object" &&
        typeof b === "object" &&
        Array.isArray(a) === Array.isArray(b)
      ) {
        for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
          walk(
            Object.hasOwn(a, k) ? a[k] : undefined,
            Object.hasOwn(b, k) ? b[k] : undefined,
            path + "/" + k.replaceAll("~", "~0").replaceAll("/", "~1"),
            depth + 1,
          );
        }
      } else {
        changes++;
        if (a !== undefined) line(path, a, true);
        if (b !== undefined) line(path, b, false);
      }
    }
    try {
      walk(JSON.parse(project.jsonA), JSON.parse(project.jsonB));
      if (!changes) output.textContent = "Valores iguais.";
      if (changes >= 500) output.append("Limite de 500 diferenças atingido.");
    } catch {
      output.textContent =
        "Verifique a sintaxe e a profundidade dos dois JSONs.";
    }
  };
  el("exportMap").onclick = () => {
    const fmt = el("exFormat").value,
      urls = visible.map((r) => r.url);
    const { title, notes, actions } = project;
    const block = (s) =>
      s
        .split("\n")
        .map((v) => "    " + v)
        .join("\n");
    let content, ext;
    if (fmt === "JSON") {
      ext = "json";
      content = JSON.stringify({ title, notes, actions, urls }, null, 2);
    } else if (fmt === "CSV") {
      ext = "csv";
      content = [
        "url",
        ...urls.map((s) => '"' + s.replaceAll('"', '""') + '"'),
      ].join("\r\n");
    } else {
      ext = "md";
      content = [
        "# Relatório",
        block(title),
        "## Observações",
        block(notes),
        "## Próximos passos",
        block(actions),
        "## Endereços (" + urls.length + ")",
        block(urls.join("\n")),
      ].join("\n\n");
    }
    const link = document.createElement("a");
    link.href = URL.createObjectURL(
      new Blob([content], { type: "application/octet-stream" }),
    );
    link.download = "projeto." + ext;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  };
  el("snap").onclick = async () => {
    status(await window.catalog.snapshot());
  };
  pane("mapView");
  create();
})();
