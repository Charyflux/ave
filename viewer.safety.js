// Regras locais compartilhadas entre a navegação e a leitura manual de mensagens.
const AveSafety = (() => {
  const trustedNames = [
    "google.com",
    "microsoft.com",
    "apple.com",
    "paypal.com",
    "gov.br",
    "caixa.gov.br",
    "itau.com.br",
    "nubank.com.br",
    "bancodobrasil.com.br",
    "bb.com.br",
    "mercadolivre.com.br",
    "amazon.com.br",
    "github.com",
    "outlook.com",
  ];
  const shorteners = new Set([
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "is.gd",
    "rb.gy",
  ]);
  function inspect(value) {
    let u;
    try {
      u = new URL(value);
    } catch {
      return null;
    }
    if (!["https:", "http:"].includes(u.protocol)) return null;
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    const flags = [];
    if (u.username || u.password)
      flags.push("Há dados antes de @ que podem disfarçar o destino.");
    for (const domain of trustedNames) {
      const brand = domain.split(".")[0];
      if (brand.length < 5 || host === domain || host.endsWith("." + domain))
        continue;
      if (
        host
          .split(".")
          .some(
            (label) =>
              label !== brand &&
              label
                .replaceAll("0", "o")
                .replaceAll("1", "l")
                .replaceAll("3", "e")
                .replaceAll("5", "s")
                .replaceAll("i", "l") === brand.replaceAll("i", "l"),
          )
      ) {
        flags.push(
          "Grafia parecida com " +
            domain +
            ". Confira cada letra antes de prosseguir.",
        );
        break;
      }
    }
    const padded = "." + host + ".";
    for (const domain of trustedNames) {
      if (
        padded.includes("." + domain + ".") &&
        !host.endsWith("." + domain) &&
        host !== domain
      ) {
        flags.push("O nome " + domain + " aparece dentro de outro domínio.");
        break;
      }
    }
    if (host.split(".").some((part) => part.startsWith("xn--")))
      flags.push(
        "Nome internacionalizado. Confira se as letras correspondem ao site esperado.",
      );
    const ip = /^(?:\d+\.){3}\d+$|^\[/.test(host);
    if (
      ip &&
      !/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\])/.test(host)
    )
      flags.push("O destino usa um endereço IP em vez de um nome de domínio.");
    if (shorteners.has(host))
      flags.push("Link encurtado. O destino final não está visível.");
    return { host, flags };
  }
  function review(text) {
    const alerts = new Set(),
      hosts = new Set();
    const normalized = text
      .normalize("NFD")
      .replace(/\p{M}/gu, "")
      .toLowerCase();
    if (
      /\b(urgente|imediatamente|ultima chance|em ate \d+ horas?|suspensao|bloquead[ao]|urgent|immediately|suspended)\b/.test(
        normalized,
      )
    )
      alerts.add("A mensagem usa urgência ou ameaça de bloqueio.");
    if (
      /\b(senha|password|token|pin|codigo de (acesso|verificacao|seguranca)|seed phrase|one.time code)\b/.test(
        normalized,
      )
    )
      alerts.add(
        "Há menção a senha ou código de acesso. Não compartilhe esses dados.",
      );
    if (
      /\b(pix|boleto|transferencia|gift card|pagamento|payment)\b/.test(
        normalized,
      )
    )
      alerts.add(
        "Há referência a pagamento. Confirme o destinatário por outro canal.",
      );
    if (/[\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(text))
      alerts.add(
        "Há caracteres invisíveis ou de controle de direção no texto.",
      );
    for (const match of text.matchAll(/(?:https?:\/\/|www\.)[^\s<>"']+/gi)) {
      const raw = match[0].replace(/[.,;:!?)]+$/, "");
      const item = inspect(/^www\./i.test(raw) ? "https://" + raw : raw);
      if (!item) {
        alerts.add("Um dos links não pôde ser interpretado.");
        continue;
      }
      hosts.add(item.host);
      for (const flag of item.flags) alerts.add(flag);
    }
    return { alerts: [...alerts], hosts: [...hosts] };
  }
  return { inspect, review };
})();
if (typeof module !== "undefined") module.exports = AveSafety;
