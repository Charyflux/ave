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
const panel = $("dialog");
panel.oncancel = (e) => {
  e.preventDefault();
  ave.send("dismiss");
};
ave.listen((s) => {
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
  const state =
    {
      present: "Interface detectada",
      absent: "Interface não detectada",
      unknown: "Verificação indisponível",
    }[s.vpn] || "Verificando";
  const label = "AveVPN · " + state;
  if ($("#mode").textContent !== label) {
    $("#mode").textContent = label;
    $("#observation").textContent = state;
  }
  $("#route").textContent = s.tor
    ? "Proxy local solicitado na porta 9050. Circuito Tor não verificado."
    : "O navegador segue a rede do sistema.";
  $("#blocked").textContent =
    "Requisições bloqueadas nesta sessão · " + s.count;
  if (s.panel && !panel.open) panel.showModal();
  if (!s.panel && panel.open) panel.close();
  $("#shield").textContent = "Privacidade · " + s.count + " bloqueios";
  $("main").hidden = Boolean(s.url && !s.error);
  const message = s.error || "O anonimato começa no que você escolhe revelar.";
  if ($("#message").textContent !== message)
    $("#message").textContent = message;
});
