const $ = (s) => document.querySelector(s);
const input = $("input");
let last = "",
  active,
  tabKey;
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-a]");
  if (b) ave.send(b.dataset.a, b.dataset.id ? Number(b.dataset.id) : undefined);
});
$("form").onsubmit = (e) => {
  e.preventDefault();
  if (input.value.trim()) {
    ave.send("go", input.value);
    input.blur();
  }
};
input.onkeydown = (e) => {
  if (e.key === "Escape") {
    input.value = last;
    input.select();
  }
};
const panel = $("dialog"),
  warning = $("#warning"),
  renew = $("#renew");
panel.oncancel = (e) => {
  e.preventDefault();
  ave.send("dismiss");
};
renew.onclick = () => {
  if (warning.hidden) {
    warning.hidden = false;
    renew.textContent = "Fechar abas e limpar";
    $("#done").textContent = "Cancelar";
    $("#done").focus();
  } else ave.send("renew");
};
const permission = $("#permission");
permission.onclick = () => ave.send("permission", permission.dataset.origin);
$("#idle").onchange = (e) =>
  ave.send("settings", { minutes: Number(e.target.value) });
$("#keep").onchange = (e) =>
  ave.send("settings", { history: e.target.checked });
$("#clean").onchange = (e) => ave.send("settings", { clean: e.target.checked });
function listRows(id, data, empty, action) {
  const el = $(id),
    key = JSON.stringify(data);
  if (el.dataset.key === key) return;
  el.dataset.key = key;
  el.replaceChildren();
  if (!data.length) el.textContent = empty;
  for (const [name, value] of data) {
    const row = document.createElement("div"),
      label = document.createElement("span"),
      end = document.createElement(action ? "button" : "strong");
    label.textContent = name;
    end.textContent = value;
    if (action) end.onclick = () => ave.send(action, name);
    row.append(label, end);
    el.append(row);
  }
}
panel.addEventListener("close", () => {
  for (const id of ["#rules", "#sites"]) {
    $(id).replaceChildren();
    delete $(id).dataset.key;
  }
  $("#origin").textContent = "";
  delete permission.dataset.origin;
});
ave.listen((s) => {
  const labels = {
    gray: "Sem análise",
    green: "Nenhum sinal detectado",
    yellow: "Atenção",
    red: "Risco elevado",
  };
  const icon = $("[data-a=risk]");
  icon.dataset.level = s.risk.level;
  icon.title = "Proteção · " + labels[s.risk.level];
  icon.setAttribute("aria-label", icon.title);
  $("#status").textContent = labels[s.risk.level];
  $("#hostname").textContent = s.risk.host;
  $("#reasons").textContent =
    s.risk.flags.join(" ") || "As verificações locais são limitadas.";
  $("#rep").disabled = !s.risk.host;
  $("#rep").onclick = () => ave.send("reputation", s.risk.host);
  if (s.panel === "lens") {
    const { host, level, flags } = s.risk;
    $("#lensHost").textContent =
      host ||
      (s.error
        ? "Página indisponível"
        : s.url
          ? "Aguardando a página"
          : "Nova aba");
    $("#lensProtocol").textContent = !host
      ? "Conexão não avaliada"
      : s.url.startsWith("https:")
        ? "HTTPS · Conexão criptografada"
        : "HTTP · Sem criptografia";
    $("#lensLevel").dataset.level = level;
    $("#lensLevel").textContent = labels[level];
    $("#lensNotes").textContent = s.error
      ? "Não foi possível concluir a navegação."
      : flags.join(" ") ||
        "Nenhum alerta nas verificações locais de endereço e formulários.";
    $("#lensNet").textContent = s.tor
      ? "Proxy local solicitado"
      : "Rede do sistema";
    $("#lensBlocks").textContent = s.count;
    blocks = s.blocks;
    if (!$("#blockList").hidden) drawBlocks();
    $("#lensDenied").textContent = s.denied;
    $("#lensHistory").textContent = s.settings.history
      ? "Ativado"
      : "Desativado";
  }
  for (const id of ["risk", "info", "lens", "guard"]) {
    const d = $("#" + id);
    if (s.panel === id && !d.open) {
      d.oncancel = panel.oncancel;
      d.showModal();
      d.scrollTop = 0;
    }
    if (s.panel !== id && d.open) {
      if (id === "guard") clearGuard();
      if (id === "lens") {
        showBlocks(false);
        $("#scope").value = "all";
        blocks = [];
        $("#entries").replaceChildren();
      }
      d.close();
      for (const section of d.querySelectorAll("details")) section.open = false;
    }
  }
  const notice = s.idleError
    ? "Temporizador indisponível"
    : s.warningSeconds
      ? "Limpeza em " + s.warningSeconds + " s · mova o mouse para adiar"
      : "";
  $("#timerNotice").textContent =
    notice ||
    (s.settings.minutes
      ? "Limpeza automática após " + s.settings.minutes + " min de inatividade."
      : "");
  $("#mode").classList.toggle("attention", !!notice);
  if (s.panel === "privacy") {
    $("#idle").value = String(s.settings.minutes);
    $("#keep").checked = s.settings.history;
    $("#clean").checked = s.settings.clean;
    listRows("#rules", s.report, "Nenhuma requisição bloqueada nesta sessão.");
    listRows(
      "#sites",
      s.exceptions.map((key) => [key, "Bloquear"]),
      "Nenhuma exceção nesta sessão.",
      "revoke",
    );
  }

  if (s.panel === "privacy") {
    $("#blocked").textContent = s.count;
    for (const key of ["denied", "visits", "saved", "filtered", "cleaned"])
      $("#" + key).textContent = s[key];
    permission.dataset.origin = s.site;
    permission.disabled = s.busy || !s.site.startsWith("https://");
    $("#origin").textContent = permission.disabled
      ? "Abra uma página HTTPS para configurar."
      : s.site;
    permission.textContent = s.asking
      ? "Perguntar · mudar para bloquear"
      : "Bloqueado · mudar para perguntar";
    $("#route").textContent = s.tor
      ? "Proxy local solicitado · Tor não verificado"
      : "Rede do sistema · IP externo não consultado";
    if (!panel.open) {
      for (const d of panel.querySelectorAll("details")) d.open = false;
      warning.hidden = true;
      renew.textContent = "Nova sessão";
      $("#done").textContent = "Voltar";
      panel.showModal();
    }
    renew.disabled = $("#done").disabled = s.busy;
  } else if (panel.open) panel.close();
  const key = JSON.stringify([s.id, s.tabs]);
  if (key !== tabKey) {
    tabKey = key;
    $("#tabs").replaceChildren(
      ...s.tabs.map((t) => {
        const el = document.createElement("article");
        if (t.id === s.id) el.className = "active";
        for (const a of ["select", "close"]) {
          const b = document.createElement("button");
          b.textContent = a === "close" ? "×" : t.title;
          b.title = a === "close" ? "Fechar aba" : t.title;
          b.dataset.a = a;
          b.dataset.id = t.id;
          el.append(b);
        }
        return el;
      }),
    );
    $("article.active")?.scrollIntoView({
      block: "nearest",
      inline: "nearest",
    });
  }
  if (
    last !== s.url ||
    active !== s.id ||
    s.focus ||
    document.activeElement !== input
  )
    input.value = s.url;
  active = s.id;
  last = s.url;
  if (s.focus) {
    input.focus();
    input.select();
  }
  for (const a of ["back", "forward"]) $("[data-a=" + a + "]").disabled = !s[a];
  $("[data-a=star]").textContent = s.star ? "★" : "☆";
  $("#mode").textContent =
    notice ||
    (s.tor ? "Privado · Proxy local 9050" : "Privado · Rede do sistema");
  $("#shield").textContent = "Privacidade · " + s.count + " bloqueios";
  $("main").hidden = Boolean(s.url && !s.error);
  const message = s.error || "O anonimato começa no que você escolhe revelar.";
  if ($("#message").textContent !== message)
    $("#message").textContent = message;
});
let blocks = [];
function drawBlocks() {
  const local = $("#scope").value === "active";
  const entries = $("#entries");
  entries.replaceChildren();
  const rows = blocks
    .map((b) => ({ rule: b.rule, ...(local ? b.active : b) }))
    .filter((b) => b.total)
    .sort((a, b) => b.time - a.time);
  if (!rows.length)
    entries.textContent = "Nenhum bloqueio registrado neste filtro.";
  for (const { rule, time, total } of rows) {
    const category =
      /analytics|hotjar|clarity|mouseflow|fullstory|segment|quantserve|scorecardresearch/.test(
        rule,
      )
        ? "Análise de uso"
        : /ads|doubleclick|taboola|pubmatic|criteo|outbrain|adnxs|googlesyndication/.test(
              rule,
            )
          ? "Publicidade"
          : "Rastreamento";
    const title = document.createElement("strong"),
      detail = document.createElement("div");
    title.textContent = rule + " × " + total;
    detail.textContent =
      category + " · " + new Date(time).toLocaleString("pt-BR");
    entries.append(title, detail);
  }
}
function showBlocks(open) {
  $("#blockList").hidden = !open;
  $("#expandBlocks").setAttribute("aria-expanded", String(open));
  if (open) {
    drawBlocks();
    $("#scope").focus();
    $("#blockList").scrollIntoView({ block: "nearest" });
  }
}
$("#scope").onchange = drawBlocks;
$("#lensBlocks").onclick = $("#expandBlocks").onclick = () =>
  showBlocks($("#blockList").hidden);
