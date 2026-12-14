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
ave.listen((s) => {
  if (s.panel) {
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
      : "Rede do sistema · IP não ocultado pelo Lite";
    if (!panel.open) {
      $("#permissions").open = false;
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
  $("#mode").textContent = s.tor
    ? "Privado · Proxy local 9050"
    : "Privado · Rede do sistema";
  $("#shield").textContent = "Privacidade · " + s.count + " bloqueios";
  $("main").hidden = Boolean(s.url && !s.error);
  const message = s.error || "O anonimato começa no que você escolhe revelar.";
  if ($("#message").textContent !== message)
    $("#message").textContent = message;
});
