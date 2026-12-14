const $ = (id) => document.getElementById(id);
const statusText = (text) => ($("status").textContent = text);
const editor = CodeMirror.fromTextArea($("code"), {
  mode: "application/json",
  lineNumbers: true,
  foldGutter: true,
  gutters: ["CodeMirror-linenumbers", "CodeMirror-foldgutter"],
  dragDrop: false,
  placeholder: "Cole JSON ou JavaScript aqui…",
  indentUnit: 2,
});
let source = "",
  job,
  timer,
  revision = 0;
function stop() {
  revision++;
  clearTimeout(timer);
  job?.terminate();
  job = null;
}
function replace(text) {
  editor.setValue(text);
  editor.clearHistory();
  editor.scrollTo(0, 0);
}
editor.on("change", (_, change) => {
  stop();
  if (change.origin !== "setValue") {
    source = editor.getValue();
    statusText("Edição local · o arquivo em disco permanece intacto");
  }
});
editor.on("cursorActivity", () => {
  const c = editor.getCursor();
  $("pos").textContent = "Ln " + (c.line + 1) + "  ·  Col " + (c.ch + 1);
});
function mode() {
  stop();
  editor.setOption(
    "mode",
    $("type").value === "json" ? "application/json" : "javascript",
  );
}
$("type").onchange = mode;
function format() {
  stop();
  const text = editor.getValue();
  if (!text.trim()) return statusText("Abra ou cole um arquivo primeiro.");
  if (text.length > 2097152)
    return statusText("Texto muito grande para formatar.");
  statusText("Formatando…");
  const worker = (job = new Worker("format-worker.js"));
  function fail(reason) {
    if (worker === job) {
      stop();
      statusText(reason);
    }
  }
  timer = setTimeout(
    () => fail("Tempo excedido. O texto foi preservado."),
    10000,
  );
  worker.onerror = () => fail("Falha ao carregar o formatador.");
  worker.onmessage = ({ data }) => {
    if (worker !== job) return;
    if (data.error) return fail("Revise a sintaxe · " + data.error);
    if (data.result.length > 4194304)
      return fail("Resultado muito grande. Original preservado.");
    stop();
    replace(data.result);
    statusText("Formatado · " + editor.lineCount() + " linhas");
  };
  worker.postMessage({ source: text, type: $("type").value });
}
$("format").onclick = format;
$("open").onclick = () => $("file").click();
$("file").onchange = async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  stop();
  const token = revision;
  if (!/\.(json|[mc]?js)$/i.test(file.name) || file.size > 2097152)
    return statusText("Selecione JSON ou JavaScript de até 2 MiB.");
  try {
    const text = await file.text();
    if (token !== revision) return;
    $("name").textContent = file.name;
    $("type").value = /\.json$/i.test(file.name) ? "json" : "babel";
    mode();
    source = text;
    replace(text);
    format();
  } catch {
    statusText("Não foi possível ler o arquivo.");
  }
};
$("original").onclick = () => {
  stop();
  replace(source);
  statusText("Texto anterior à formatação");
};
$("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(editor.getValue());
    statusText("Copiado para a área de transferência do sistema.");
  } catch {
    statusText("Não foi possível copiar.");
  }
};
$("clear").onclick = () => {
  stop();
  source = "";
  replace("");
  $("name").textContent = "Sem arquivo";
  $("query").value = $("cve").value = "";
  statusText("Visualizador limpo.");
  editor.focus();
};
$("fold").onclick = () => editor.execCommand("foldAll");
$("expand").onclick = () => editor.execCommand("unfoldAll");
function find(back) {
  const q = $("query").value;
  if (!q) return;
  editor.execCommand("unfoldAll");
  let cursor = editor.getSearchCursor(
    q,
    editor.getCursor(back ? "from" : "to"),
    true,
  );
  if (!cursor.find(back)) {
    cursor = editor.getSearchCursor(
      q,
      back ? { line: editor.lineCount(), ch: 0 } : { line: 0, ch: 0 },
      true,
    );
    if (!cursor.find(back)) return statusText("Nenhuma ocorrência.");
  }
  editor.setSelection(cursor.from(), cursor.to());
  editor.scrollIntoView(cursor.from(), 70);
  statusText("Resultado na linha " + (cursor.from().line + 1));
}
$("search").onsubmit = (e) => {
  e.preventDefault();
  find(false);
};
$("prev").onclick = () => find(true);
$("catalogForm").onsubmit = (e) => {
  e.preventDefault();
  const id = $("cve").value.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,19}$/.test(id))
    return statusText("Use o formato CVE-AAAA-0000.");
  window.catalog.lookup(id);
};
document.addEventListener(
  "keydown",
  (e) => {
    if (document.querySelector("dialog[open]")) return;
    if (!(e.ctrlKey || e.meta)) return;
    switch (e.key.toLowerCase()) {
      case "f":
        e.preventDefault();
        $("query").focus();
        $("query").select();
        break;
      case "o":
        e.preventDefault();
        $("file").click();
        break;
    }
  },
  true,
);
editor.focus();

window.catalog.onTool((tool) => {
  const dialog = document.querySelector("dialog[open]");
  if (dialog?.id === tool) return;
  dialog?.close();
  if (tool === "explorer" || tool === "links") {
    $(tool).showModal();
    return;
  }
  if (tool === "domains") $("manager").click();
  else if (tool === "mail") $("phishing").click();
  else if (tool === "cve") $("cve").focus();
  else editor.focus();
});
