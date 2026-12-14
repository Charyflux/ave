const $ = (s) => document.querySelector(s),
  section = $("section"),
  out = $("output"),
  call = desk.call;
const tools = [
  ["✎", "Notes", "Guarde notas com a origem da página e o horário."],
  [
    "▣",
    "Capture",
    "Capture uma página aberta. Arraste sobre a imagem para marcar, ocultar ou recortar.",
  ],
  [
    "▤",
    "Report",
    "Preencha seu relatório. As exportações em PDF e Markdown não são criptografadas.",
  ],
  [
    "⌕",
    "Search",
    "Pesquise documentos públicos ou notícias. Ao confirmar, o Google recebe os termos.",
  ],
  [
    "{}",
    "JSON",
    "Formate e compare dois documentos JSON locais. A ordem das propriedades é ignorada.",
  ],
  [
    "#",
    "Hash",
    "Calcule o SHA-256 localmente e compare com um valor de referência.",
  ],
  [
    "◷",
    "Timeline",
    "Consulte os eventos registrados no projeto, do mais recente ao mais antigo.",
  ],
  [
    "文",
    "Translate",
    "Cole o trecho selecionado. Ao confirmar, o Google Tradutor receberá o texto. Evite dados pessoais.",
  ],
  [
    "◇",
    "Metadata",
    "Confira dados básicos de uma imagem e gere uma cópia PNG sem os metadados originais.",
  ],
  ["☆", "Library", "Organize referências e links do projeto."],
  ["⌘", "Mind", "Crie um mapa de ideias com ramificações."],
  [
    "◎",
    "Scope",
    "Compare o domínio atual com listas manuais. O indicador não concede autorização nem bloqueia navegação.",
  ],
  [
    "＋",
    "Workspace",
    "Projetos ficam em memória até renovar a sessão ou sair. A cópia .ave inclui os registros e relatórios. Imagens e arquivos de trabalho são salvos separadamente.",
  ],
];
let projects = [{ name: "Meu projeto", log: [], nodes: [], links: [] }],
  p = projects[0],
  active = 0,
  epoch = 0;
function element(tag, text, parent = section) {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  parent.append(n);
  return n;
}
function run(fn) {
  return async () => {
    const id = epoch;
    out.textContent = "";
    try {
      await fn();
    } catch {
      if (id === epoch)
        out.textContent =
          "Não foi possível concluir. Confira a página, os campos, o tamanho do arquivo ou a senha.";
    }
  };
}
function button(label, fn, parent = section, cls = "") {
  const b = element("button", label, parent);
  b.className = cls;
  b.onclick = run(fn);
  return b;
}
function row() {
  const r = element("div");
  r.className = "row";
  return r;
}
function card(text) {
  const c = element("div", text);
  c.className = "card";
  return c;
}
function field(label, key = "", kind = "text", max = 30000) {
  const n = element(
    kind === "area" ? "textarea" : "input",
    undefined,
    element("label", label),
  );
  if (kind !== "area") n.type = kind;
  n.maxLength = max;
  n.autocomplete = "off";
  n.spellcheck = false;
  if (key) {
    n.value = p[key] || "";
    n.oninput = () => (p[key] = n.value);
  }
  return n;
}
function select(label, values) {
  const n = element("select", undefined, element("label", label));
  values.forEach((v) => element("option", v, n));
  return n;
}
function log(text) {
  p.log.unshift(new Date().toLocaleString("pt-BR") + " · " + text);
}
function refresh() {
  const menu = $("#projects");
  menu.replaceChildren();
  projects.forEach((x) => element("option", x.name, menu));
  menu.selectedIndex = projects.indexOf(p);
}
function rules() {
  return call("rules", { allow: p.allow || "", deny: p.deny || "" });
}
function switchTo(next) {
  p = next;
  refresh();
  rules();
  show(0);
}
$("#projects").onchange = (e) => switchTo(projects[e.target.selectedIndex]);
$("#manage").onclick = () => show(12);
$("#back").onclick = () => window.close();
document.onkeydown = (e) => {
  if (e.key === "Escape") window.close();
};
tools.slice(0, 12).forEach(([icon, name], i) => {
  const b = button("", () => show(i), $("nav"));
  element("b", icon, b);
  b.append("Ave" + name);
});
function show(i) {
  active = i;
  epoch++;
  out.textContent = "";
  section.replaceChildren();
  $("#paper").textContent = "";
  [...$("nav").children].forEach((b, j) =>
    b.classList.toggle("active", i === j),
  );
  $("h1").textContent = "Ave" + tools[i][1];
  $("#intro").textContent = tools[i][2];
  window.scrollTo(0, 0);
  [
    notes,
    capture,
    report,
    search,
    json,
    hash,
    timeline,
    translate,
    metadata,
    library,
    mind,
    scope,
    manage,
  ][i]();
}
async function save(ext, bytes) {
  const project = p,
    id = epoch;
  const ok = await call("save", { ext, bytes });
  if (id !== epoch || p !== project) return;
  out.textContent = ok ? "Arquivo salvo." : "Operação cancelada.";
  if (ok) log("Exportação " + ext.toUpperCase());
}
const encode = (s) => new TextEncoder().encode(s);
async function digest(bytes) {
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (x) => x.toString(16).padStart(2, "0"),
  ).join("");
}
function notes() {
  const note = field("Nova nota", "draft", "area");
  note.rows = 5;
  button(
    "Registrar nota",
    async () => {
      if (!note.value.trim()) throw Error();
      const page = await call("page");
      if (!note.isConnected) return;
      log("Nota · " + page.origin + "\n" + note.value.trim());
      p.draft = "";
      show(0);
    },
    section,
    "primary",
  );
  p.log.filter((x) => x.includes(" · Nota · ")).forEach((x) => card(x));
}
function timeline() {
  const t = field("Novo evento");
  button("Adicionar evento", () => {
    if (!t.value.trim()) throw Error();
    log(t.value);
    show(6);
  });
  if (!p.log.length) card("Nenhum evento registrado.");
  p.log.forEach((x) => card(x));
}
const headings = [
  "Título",
  "Descrição",
  "Impacto",
  "Evidências",
  "Recomendações",
  "Referências",
];
function report() {
  headings.forEach((v, i) => field(v, "report" + i, i ? "area" : "text"));
  const r = row();
  function body() {
    return headings
      .map((v, i) => (i ? "## " + v + "\n\n" : "# ") + (p["report" + i] || "—"))
      .join("\n\n");
  }
  button("Exportar Markdown", () => save("md", encode(body())), r);
  button(
    "Exportar PDF",
    async () => {
      const paper = $("#paper");
      paper.replaceChildren();
      element("small", "AVEBROWSER    /    " + p.name, paper);
      element("h1", p.report0 || "Relatório", paper);
      headings.slice(1).forEach((heading, i) => {
        element("h2", heading, paper);
        element("div", p["report" + (i + 1)] || "—", paper);
      });
      try {
        await save("pdf");
      } finally {
        $("#paper").textContent = "";
      }
    },
    r,
    "primary",
  );
}
function search() {
  const term = field("Assunto ou título", "", "text", 250),
    type = select("Fonte", ["Web", "Documentos PDF", "Notícias"]),
    since = field("A partir de", "", "date");
  button(
    "Pesquisar no Google",
    () => {
      const q = term.value.trim();
      if (!q) throw Error();
      const url = new URL("https://www.google.com/search");
      url.searchParams.set(
        "q",
        q +
          (type.selectedIndex === 1 ? " filetype:pdf" : "") +
          (since.value ? " after:" + since.value : ""),
      );
      if (type.selectedIndex === 2) url.searchParams.set("tbm", "nws");
      return call("visit", url.href);
    },
    section,
    "primary",
  );
}
function translate() {
  const txt = field("Trecho a traduzir", "", "area", 1200),
    lang = select("Idioma", [
      "Português",
      "Inglês",
      "Espanhol",
      "Francês",
      "Alemão",
    ]);
  button(
    "Enviar ao Google Tradutor",
    () => {
      if (!txt.value.trim()) throw Error();
      return call(
        "visit",
        "https://translate.google.com/?" +
          new URLSearchParams({
            sl: "auto",
            tl: ["pt", "en", "es", "fr", "de"][lang.selectedIndex],
            text: txt.value,
            op: "translate",
          }),
      );
    },
    section,
    "primary",
  );
}
function json() {
  const a = field("JSON A", "", "area"),
    b = field("JSON B (opcional)", "", "area");
  a.rows = b.rows = 6;
  const r = row(),
    result = element("pre");
  const format = (s) =>
    JSON.stringify(
      JSON.parse(s),
      (k, v) =>
        v && typeof v === "object" && !Array.isArray(v)
          ? Object.fromEntries(
              Object.keys(v)
                .sort()
                .map((key) => [key, v[key]]),
            )
          : v,
      2,
    );
  button(
    "Formatar",
    () => {
      result.textContent = "";
      a.value = format(a.value);
      if (b.value.trim()) b.value = format(b.value);
    },
    r,
  );
  button(
    "Comparar",
    () => {
      result.textContent = "";
      const x = format(a.value).split("\n"),
        y = format(b.value).split("\n");
      result.textContent =
        Array.from({ length: Math.max(x.length, y.length) }, (_, i) =>
          x[i] === y[i]
            ? ""
            : "Linha " +
              (i + 1) +
              "\n− " +
              (x[i] ?? "") +
              "\n+ " +
              (y[i] ?? ""),
        )
          .filter(Boolean)
          .join("\n") || "Conteúdo equivalente.";
    },
    r,
    "primary",
  );
}
function fileOf(f, max = 32000000) {
  const x = f.files[0];
  if (!x || x.size > max) throw Error();
  return x;
}
function hash() {
  const f = field("Arquivo · até 128 MB", "", "file"),
    ref = field("SHA-256 esperado (opcional)");
  const ans = card("Selecione um arquivo.");
  button(
    "Calcular SHA-256",
    async () => {
      const file = fileOf(f, 128000000),
        h = await digest(await file.arrayBuffer());
      if (!ans.isConnected) return;
      ans.textContent =
        h +
        (ref.value.trim()
          ? ref.value.trim().toLowerCase() === h
            ? "\nConfere."
            : "\nValores diferentes."
          : "");
      log("SHA-256 · " + file.name + "\n" + h);
    },
    section,
    "primary",
  );
}
function library() {
  const title = field("Nome da referência"),
    url = field("Endereço HTTP ou HTTPS"),
    r = row();
  button(
    "Usar origem da aba",
    async () => (url.value = (await call("page")).origin),
    r,
  );
  button(
    "Guardar",
    () => {
      const u = new URL(url.value);
      if (
        !["http:", "https:"].includes(u.protocol) ||
        u.username ||
        u.password ||
        u.search ||
        u.hash
      )
        throw Error();
      p.links.push([title.value || u.hostname, u.href]);
      log("Referência · " + u.hostname);
      show(9);
    },
    r,
    "primary",
  );
  p.links.forEach(([t, u], i) => {
    const box = card(t + "\n" + u + "\n");
    button("Abrir", () => call("visit", u), box);
    button(
      "Excluir",
      () => {
        p.links.splice(i, 1);
        show(9);
      },
      box,
    );
  });
}
function mind() {
  const parent = select("Vincular a", [
      p.name,
      ...p.nodes.map(([i, v], n) => n + 1 + " · " + v),
    ]),
    idea = field("Ideia", "", "text", 120);
  button("Criar ramo", () => {
    if (!idea.value.trim() || p.nodes.length >= 150) throw Error();
    p.nodes.push([parent.selectedIndex, idea.value]);
    show(10);
  });
  const root = card("");
  element("strong", p.name, root);
  const items = [root];
  p.nodes.forEach(([i, t]) => {
    const box = element("div", undefined, items[i]);
    box.className = "tree";
    element("strong", t, box);
    items.push(box);
  });
  if (p.nodes.length)
    button("Desfazer último ramo", () => {
      p.nodes.pop();
      show(10);
    });
}
function scope() {
  const status = card("Consultando aba…");
  field("Programa", "program");
  field("Plataforma", "platform");
  const a = field(
      "Domínios incluídos · um nome exato por linha",
      "allow",
      "area",
      8000,
    ),
    b = field("Exclusões · têm prioridade", "deny", "area", 8000);
  field("Regras e restrições", "rules", "area");
  async function update() {
    const x = await rules();
    status.textContent = (x.origin || "Sem página") + " · " + x.status.tip;
  }
  a.addEventListener("input", run(update));
  b.addEventListener("input", run(update));
  button("Conferir aba atual", update);
  run(update)();
}
function canvasPNG(canvas) {
  return new Promise((resolve, reject) =>
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject())),
  );
}
async function paint(canvas, blob) {
  const img = await createImageBitmap(blob);
  try {
    if (img.width * img.height > 24000000) throw Error();
    canvas.width = img.width;
    canvas.height = img.height;
    canvas.getContext("2d").drawImage(img, 0, 0);
  } finally {
    img.close();
  }
}
async function exportImage(c, info) {
  if (!c.width) throw Error();
  const bytes = new Uint8Array(await (await canvasPNG(c)).arrayBuffer());
  const h = await digest(bytes);
  if (!info.isConnected) return;
  info.textContent = "SHA-256 · " + h;
  await save("png", bytes);
}
function metadata() {
  const f = field("JPEG, PNG ou WebP · até 32 MB", "", "file");
  f.accept = "image/png,image/jpeg,image/webp";
  const info = card(
      "Selecione uma imagem para ver tamanho, tipo, dimensões e data de modificação.",
    ),
    c = element("canvas");
  c.width = 0;
  f.onchange = run(async () => {
    c.width = 0;
    const file = fileOf(f);
    if (!["image/jpeg", "image/png", "image/webp"].includes(file.type))
      throw Error();
    await paint(c, file);
    info.textContent = [
      file.name,
      file.type,
      file.size + " bytes",
      c.width + " × " + c.height,
      new Date(file.lastModified).toLocaleString("pt-BR"),
    ].join(" · ");
  });
  const result = element("pre");
  button("Salvar PNG reprocessado", () => exportImage(c, result));
}
function capture() {
  const r = row(),
    info = card("Abra uma página no navegador e selecione o modo de captura.");
  const mode = select("Ferramenta", [
      "Ocultar",
      "Recortar",
      "Círculo",
      "Seta",
      "Comentário",
    ]),
    caption = field("Comentário para inserir na imagem", "", "text", 160);
  const c = element("canvas"),
    ctx = c.getContext("2d");
  c.width = 0;
  let start, undo;
  for (const [name, value] of [
    ["Área visível", "visible"],
    ["Página inteira", "full"],
  ])
    button(
      name,
      async () => {
        const bytes = await call("capture", value);
        if (!c.isConnected) return;
        await paint(c, new Blob([bytes], { type: "image/png" }));
        if (!c.isConnected) return;
        undo = null;
        info.textContent =
          "Captura · " +
          new Date().toLocaleString("pt-BR") +
          " · " +
          c.width +
          " × " +
          c.height;
        log(info.textContent);
      },
      r,
      "primary",
    );
  function point(e) {
    const rect = c.getBoundingClientRect();
    return [
      Math.round(
        Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width)) *
          c.width,
      ),
      Math.round(
        Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height)) *
          c.height,
      ),
    ];
  }
  c.onpointerdown = (e) => {
    if (c.width) {
      start = point(e);
      c.setPointerCapture(e.pointerId);
    }
  };
  c.onpointercancel = () => (start = null);
  c.onpointerup = (e) => {
    if (!start) return;
    const [x, y] = start,
      [a, b] = point(e),
      w = Math.abs(a - x),
      h = Math.abs(b - y),
      l = Math.min(a, x),
      t = Math.min(b, y);
    start = null;
    if (mode.selectedIndex < 2 && (!w || !h)) return;
    undo = ctx.getImageData(0, 0, c.width, c.height);
    ctx.fillStyle = "#090913";
    ctx.strokeStyle = "#ff345e";
    ctx.lineWidth = 5;
    ctx.beginPath();
    switch (mode.selectedIndex) {
      case 0:
        ctx.fillRect(l, t, w, h);
        break;
      case 1: {
        const part = ctx.getImageData(l, t, w, h);
        c.width = w;
        c.height = h;
        ctx.putImageData(part, 0, 0);
        break;
      }
      case 2:
        ctx.ellipse(l + w / 2, t + h / 2, w / 2, h / 2, 0, 0, 2 * Math.PI);
        ctx.stroke();
        break;
      case 3: {
        const angle = Math.atan2(b - y, a - x);
        ctx.moveTo(x, y);
        ctx.lineTo(a, b);
        for (const off of [-0.5, 0.5]) {
          ctx.moveTo(a, b);
          ctx.lineTo(
            a - 22 * Math.cos(angle + off),
            b - 22 * Math.sin(angle + off),
          );
        }
        ctx.stroke();
        break;
      }
      case 4:
        ctx.font = "bold 23px sans-serif";
        ctx.fillRect(x, y - 26, ctx.measureText(caption.value).width + 14, 34);
        ctx.fillStyle = "white";
        ctx.fillText(caption.value, x + 6, y);
    }
    info.textContent =
      "Imagem editada. Confira os dados visíveis antes de salvar.";
  };
  button(
    "Desfazer",
    () => {
      if (undo) {
        c.width = undo.width;
        c.height = undo.height;
        ctx.putImageData(undo, 0, 0);
        undo = null;
        info.textContent = "Edição desfeita.";
      }
    },
    r,
  );
  button("Salvar PNG", () => exportImage(c, info), r);
}
async function derive(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
    key,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
function validate(obj) {
  if (
    !obj ||
    typeof obj.name !== "string" ||
    !obj.name.trim() ||
    !Array.isArray(obj.log) ||
    !obj.log.every((x) => typeof x === "string") ||
    !Array.isArray(obj.nodes) ||
    obj.nodes.length > 150 ||
    !obj.nodes.every(
      (x, i) =>
        Array.isArray(x) &&
        Number.isInteger(x[0]) &&
        x[0] >= 0 &&
        x[0] <= i &&
        typeof x[1] === "string",
    ) ||
    !Array.isArray(obj.links) ||
    !obj.links.every(
      (x) =>
        Array.isArray(x) &&
        x.length === 2 &&
        x.every((y) => typeof y === "string"),
    )
  )
    throw Error();
  for (const [k, v] of Object.entries(obj))
    if (!["log", "nodes", "links"].includes(k) && typeof v !== "string")
      throw Error();
  return obj;
}
function manage() {
  const name = field("Nome do novo projeto", "", "text", 70);
  button(
    "Criar projeto",
    () => {
      if (!name.value.trim()) throw Error();
      const x = { name: name.value.trim(), nodes: [], links: [], log: [] };
      projects.push(x);
      switchTo(x);
    },
    section,
    "primary",
  );
  card(
    "Projeto ativo · " +
      p.name +
      "\nAES-256-GCM · A senha não pode ser recuperada. Para importar, escolha o arquivo e informe a senha.",
  );
  const pass = field("Senha · mínimo de 12 caracteres", "", "password", 256),
    f = field("Arquivo .ave para importar", "", "file");
  f.accept = ".ave";
  const r = row();
  button(
    "Exportar projeto",
    async () => {
      if (pass.value.length < 12) throw Error();
      const salt = crypto.getRandomValues(new Uint8Array(16)),
        iv = crypto.getRandomValues(new Uint8Array(12)),
        data = encode(JSON.stringify(p));
      if (data.length > 8000000) throw Error();
      const key = await derive(pass.value, salt);
      pass.value = "";
      const bytes = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        data,
      );
      if (pass.isConnected)
        await save(
          "ave",
          new Uint8Array(
            await new Blob(["AVE1", salt, iv, bytes]).arrayBuffer(),
          ),
        );
    },
    r,
    "primary",
  );
  button(
    "Importar como novo projeto",
    async () => {
      const bytes = new Uint8Array(await fileOf(f, 8000100).arrayBuffer());
      if (new TextDecoder().decode(bytes.slice(0, 4)) !== "AVE1") throw Error();
      const key = await derive(pass.value, bytes.slice(4, 20));
      pass.value = "";
      const clear = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: bytes.slice(20, 32) },
        key,
        bytes.slice(32),
      );
      const x = validate(JSON.parse(new TextDecoder().decode(clear)));
      if (!pass.isConnected) return;
      projects.push(x);
      switchTo(x);
    },
    r,
  );
}
refresh();
show(0);
