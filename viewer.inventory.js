const inventory = (() => {
  const kinds =
    /^(A|AAAA|CNAME|MX|TXT|SRV|NS|CAA|SOA|PTR|DS|DNSKEY|HTTPS|SVCB|TLSA|SSHFP|NAPTR|DNAME)$/i;
  function normalize(value) {
    if (typeof value !== "string") return "";
    const name = value.trim().toLowerCase().replace(/\.$/, "");
    if (
      name.length > 253 ||
      !name.includes(".") ||
      !/[a-z]/.test(name.split(".").at(-1))
    )
      return "";
    return name
      .split(".")
      .every(
        (label, i) =>
          (i === 0 && label === "*") ||
          /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(label),
      )
      ? name
      : "";
  }
  function parse(raw, ext, existing = new Map()) {
    const map = new Map([...existing].map(([key, v]) => [key, new Set(v)]));
    let rejected = 0,
      duplicates = 0;
    function add(value, kind) {
      const key = normalize(value);
      if (!key) {
        rejected++;
        return;
      }
      const set = map.get(key) || new Set();
      const type =
        typeof kind === "string" && kinds.test(kind) ? kind.toUpperCase() : "";
      if (map.has(key) && (!type || set.has(type))) duplicates++;
      if (type) set.add(type);
      map.set(key, set);
      if (map.size > 10000) throw Error("Limite de 10 mil nomes");
    }
    raw = raw.replace(/^\uFEFF/, "");
    if (ext === "json") {
      const data = JSON.parse(raw);
      const rows = Array.isArray(data) ? data : data?.result;
      if (!Array.isArray(rows)) throw Error("Use uma lista JSON");
      for (const row of rows) {
        if (typeof row === "string") add(row);
        else if (Array.isArray(row?.types) && row.types.length)
          for (const type of row.types) add(row.name, type);
        else add(row?.name ?? row?.domain, row?.type);
      }
    } else {
      let origin = "",
        nameCol = 0,
        typeCol = 1,
        first = true,
        continuation = false;
      for (const line of raw.split(/\r?\n/)) {
        if (!line.trim() || /^\s*[;#]/.test(line)) continue;
        if (ext === "csv") {
          const cells = line
            .split(/[,;]/)
            .map((v) => v.trim().replace(/^"|"$/g, ""));
          if (first) {
            first = false;
            const col = cells.findIndex((v) =>
              /^(domain|domínio|dominio|name|nome|host)$/i.test(v),
            );
            if (col >= 0) {
              nameCol = col;
              typeCol = cells.findIndex((v) => /^(type|tipo)$/i.test(v));
              continue;
            }
          }
          add(cells[nameCol], cells[typeCol]);
          continue;
        }
        const row = line.split(";")[0].trim();
        if (continuation) {
          if (row.includes(")")) continuation = false;
          continue;
        }
        if (row.includes("(") && !row.includes(")") && !row.includes('"'))
          continuation = true;
        const parts = row.split(/\s+/);
        if (parts[0].toUpperCase() === "$ORIGIN") {
          origin = normalize(parts[1]);
          continue;
        }
        if (parts[0].startsWith("$")) continue;
        let owner = parts.shift();
        if (parts.length) {
          while (parts.length && /^(IN|[0-9]+[smhdw]?)$/i.test(parts[0]))
            parts.shift();
          if (!parts.length || !kinds.test(parts[0])) {
            rejected++;
            continue;
          }
          if (owner === "@") owner = origin;
          else if (origin && !owner.endsWith(".")) owner += "." + origin;
        }
        add(owner, parts[0]);
      }
    }
    return { map, duplicates, rejected };
  }
  function rows(map) {
    return [...map]
      .map(([name, types]) => {
        const labels = name.split(".");
        let depth = 0;
        for (let i = 1; i < labels.length - 1; i++)
          if (map.has(labels.slice(i).join("."))) depth++;
        return {
          name,
          types: [...types].sort(),
          depth,
          key: labels.reverse().join("/"),
        };
      })
      .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  }
  function output(list, format) {
    if (format === "JSON")
      return JSON.stringify(
        list.map(({ name, types }) => ({ name, types })),
        null,
        2,
      );
    if (format === "TXT") return list.map((r) => r.name).join("\n");
    return [
      "name,type",
      ...list.flatMap((r) =>
        (r.types.length ? r.types : [""]).map((t) => r.name + "," + t),
      ),
    ].join("\r\n");
  }
  return { parse, rows, output };
})();
if (typeof module !== "undefined") module.exports = inventory;
else initInventory();
function initInventory() {
  const el = (id) => document.getElementById(id);
  let records = new Map(),
    rows = [],
    visible = [],
    page = 0,
    revision = 0;
  const drawer = el("domains"),
    kind = el("kind"),
    filter = el("filter");
  el("manager").onclick = () => drawer.showModal();
  el("closeDomains").onclick = () => drawer.close();
  function draw() {
    const start = page * 100;
    el("results").replaceChildren();
    for (const item of visible.slice(start, start + 100)) {
      const li = document.createElement("li"),
        badge = document.createElement("span");
      li.textContent =
        "　".repeat(Math.min(item.depth, 4)) +
        (item.depth ? "↳ " : "") +
        item.name;
      badge.textContent = item.types.join(" · ") || "—";
      li.append(badge);
      el("results").append(li);
    }
    if (!visible.length)
      el("results").textContent = rows.length
        ? "Nenhum resultado."
        : "Importe uma lista ou use o exemplo.";
    el("results").scrollTop = 0;
    el("total").textContent = visible.length + " de " + rows.length;
    el("page").textContent =
      page + 1 + " / " + Math.max(1, Math.ceil(visible.length / 100));
    el("save").disabled = !visible.length;
    el("before").disabled = !page;
    el("after").disabled = start + 100 >= visible.length;
  }
  function apply() {
    page = 0;
    visible = rows.filter(
      (r) =>
        r.name.includes(filter.value.trim().toLowerCase()) &&
        (!kind.value || r.types.includes(kind.value)),
    );
    draw();
  }
  function refresh() {
    rows = inventory.rows(records);
    kind.replaceChildren(
      new Option("Todos os tipos", ""),
      ...[...new Set(rows.flatMap((r) => r.types))]
        .sort()
        .map((t) => new Option(t, t)),
    );
    filter.value = "";
    apply();
  }
  function load(text, ext) {
    try {
      const { map, rejected, duplicates } = inventory.parse(text, ext, records);
      el("feedback").textContent =
        map.size -
        records.size +
        " novos nomes · " +
        duplicates +
        " repetições · " +
        rejected +
        " ignorados";
      records = map;
      refresh();
    } catch {
      el("feedback").textContent =
        "Verifique o formato e o limite de 10 mil nomes. Lista preservada.";
    }
  }
  el("import").onclick = () => el("sourceFile").click();
  el("sourceFile").onchange = async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    const token = ++revision;
    if (file.size > 2097152) {
      el("feedback").textContent = "Selecione um arquivo de até 2 MiB.";
      return;
    }
    try {
      const content = await file.text();
      if (token === revision)
        load(content, file.name.split(".").pop().toLowerCase());
    } catch {
      el("feedback").textContent = "Falha ao ler o arquivo.";
    }
  };
  el("sample").onclick = () => {
    revision++;
    load(
      "example.org. IN A 192.0.2.1\nwww.example.org. IN CNAME example.org.\nloja.example.org. IN AAAA 2001:db8::1\ncdn.loja.example.org. IN A 192.0.2.2",
      "zone",
    );
  };
  el("erase").onclick = () => {
    revision++;
    records.clear();
    refresh();
    el("feedback").textContent = "Lista limpa.";
  };
  el("before").onclick = () => {
    page--;
    draw();
  };
  el("after").onclick = () => {
    page++;
    draw();
  };
  filter.oninput = kind.onchange = apply;
  el("save").onclick = () => {
    const fmt = el("output").value,
      a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([inventory.output(visible, fmt)], {
        type: "application/octet-stream",
      }),
    );
    a.download = "dominios." + fmt.toLowerCase();
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  };
  refresh();
}
