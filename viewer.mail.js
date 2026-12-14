(() => {
  const get = (id) => document.getElementById(id);
  const modal = get("mail"),
    text = get("messageText"),
    out = get("assessment");
  get("phishing").onclick = () => {
    modal.showModal();
    text.focus();
  };
  get("finishMail").onclick = () => modal.close();
  modal.onclose = () => {
    text.value = "";
    out.replaceChildren();
  };
  text.oninput = () => out.replaceChildren();
  function analyze() {
    out.replaceChildren();
    if (!text.value.trim()) {
      out.textContent = "Cole um texto para analisar.";
      return;
    }
    const { alerts, hosts } = AveSafety.review(text.value);
    const title = document.createElement("h3");
    title.textContent = alerts.length
      ? "Sinais de atenção"
      : "Nenhum sinal nas regras locais. Ainda pode haver fraude.";
    out.append(title);
    for (const msg of alerts) {
      const p = document.createElement("p");
      p.textContent = "• " + msg;
      out.append(p);
    }
    const p = document.createElement("p");
    p.textContent = hosts.length
      ? "Destinos visíveis · " +
        hosts.slice(0, 20).join(", ") +
        (hosts.length > 20 ? " (primeiros 20)" : "")
      : "Nenhum link explícito identificado.";
    out.append(p);
  }
  get("analyze").onclick = analyze;
  get("exampleMail").onclick = () => {
    text.value =
      "Exemplo fictício. Aviso urgente de bloqueio. Referência a pagamento em https://192.0.2.1/";
    analyze();
  };
})();
