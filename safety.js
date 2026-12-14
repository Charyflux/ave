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
  return { inspect };
})();
if (typeof module !== "undefined") module.exports = AveSafety;
