function protectText(text) {
  let count = 0;
  const lines = text.split(/\r\n?|\n/).map((line) => {
    if (
      /@|\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b|(?:\d[ -]?){13,19}|senha|password|segredo|secret|token|api[_ -]?key|authorization|cookie|chave[_ -]?privada|private key/i.test(
        line,
      )
    ) {
      count++;
      return "••• linha ocultada •••";
    }
    return line;
  });
  return { text: lines.join("\n"), count };
}
if (typeof module !== "undefined") module.exports = protectText;
