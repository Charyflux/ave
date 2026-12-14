const field = document.querySelector("#draft"),
  preview = document.querySelector("#preview"),
  feedback = document.querySelector("#feedback"),
  lang = document.querySelector("#lang"),
  fileInput = document.querySelector("#localDoc"),
  copyPreview = document.querySelector("#safeCopy");
let worker,
  delay,
  timeout,
  revision = 0,
  output = "",
  confirmed = false;
function resetPreview(message = "") {
  revision++;
  worker?.terminate();
  clearTimeout(delay);
  clearTimeout(timeout);
  preview.replaceChildren();
  output = "";
  feedback.textContent = message;
  copyPreview.disabled = true;
  confirmed = false;
  copyPreview.textContent = "Copiar prévia";
}
function clearGuard() {
  resetPreview();
  field.value = "";
  fileInput.value = "";
  lang.value = "txt";
}
function display(text, type) {
  const fragment = document.createDocumentFragment();
  let line;
  function next() {
    line = document.createElement("div");
    fragment.append(line);
  }
  next();
  const mode = { js: "javascript", css: "css", json: "application/json" }[type];
  if (!mode || text.length > 32000) {
    for (const [i, s] of text.split("\n").entries()) {
      if (i) next();
      line.textContent = s;
    }
  } else
    CodeMirror.runMode(text, mode, (token, style) => {
      if (token === "\n") return next();
      if (!style) return line.append(token);
      const node = document.createElement("span");
      node.className = "cm-" + style.split(" ")[0];
      node.textContent = token;
      line.append(node);
    });
  preview.replaceChildren(fragment);
}
function processDraft() {
  resetPreview();
  const source = field.value,
    type = lang.value,
    id = revision;
  if (!source) return;
  if (new Blob([source]).size > 65536)
    return resetPreview("Limite de 64 KiB. Reduza o texto.");
  feedback.textContent = "Preparando prévia local…";
  delay = setTimeout(() => {
    worker = new Worker("guard.worker.js");
    const fail = () => {
      if (id === revision)
        resetPreview(
          "Não foi possível gerar a prévia. Reduza o texto ou escolha Texto.",
        );
    };
    timeout = setTimeout(fail, 6000);
    worker.onerror = fail;
    worker.onmessage = ({ data }) => {
      if (id !== revision) return;
      if (data.error) return fail();
      worker.terminate();
      clearTimeout(timeout);
      output = data.text;
      display(output, type);
      feedback.textContent =
        (data.failed ? "Formato inválido. Exibindo texto. " : "") +
        (data.count
          ? "Linhas ocultadas por precaução: " + data.count + "."
          : "Nenhuma linha marcada. Confira o conteúdo.") +
        (output.length > 32000
          ? " Destaque de cores desativado para texto longo."
          : "");
      copyPreview.disabled = !output;
    };
    worker.postMessage({ source, type });
  }, 300);
}
field.oninput = lang.onchange = processDraft;
document.querySelector("#erase").onclick = clearGuard;
document.querySelector("#choose").onclick = () => fileInput.click();
fileInput.onchange = async () => {
  const file = fileInput.files[0];
  if (!file) return;
  clearGuard();
  const id = revision;
  if (file.size > 65536)
    return resetPreview("Escolha um arquivo de até 64 KiB.");
  try {
    const text = await file.text();
    if (id !== revision) return;
    const ext = file.name.split(".").pop().toLowerCase();
    lang.value = ["js", "json", "css"].includes(ext) ? ext : "txt";
    field.value = text;
    processDraft();
  } catch {
    if (id === revision) resetPreview("Falha ao ler arquivo.");
  }
};
copyPreview.onclick = async () => {
  if (!confirmed) {
    confirmed = true;
    copyPreview.textContent = "Revisei a prévia · copiar agora";
    feedback.textContent =
      "Confira se ainda há dados pessoais ou confidenciais na prévia.";
    return;
  }
  const id = revision;
  confirmed = false;
  copyPreview.textContent = "Copiar prévia";
  try {
    await navigator.clipboard.writeText(output);
    if (id === revision) feedback.textContent = "Prévia copiada.";
  } catch {
    if (id === revision)
      feedback.textContent =
        "Cópia indisponível. Selecione a prévia manualmente.";
  }
};
