function scopeStatus(host, allowed, excluded) {
  const list = (s) =>
    s
      .toLowerCase()
      .split(/[\s,;]+/)
      .filter(Boolean);
  const a = list(allowed),
    b = list(excluded);
  if (!a.length && !b.length)
    return { level: "gray", label: "Workspace", tip: "Sem escopo definido" };
  if (host && b.includes(host))
    return { level: "red", label: "Fora", tip: "Domínio excluído" };
  if (host && a.includes(host))
    return {
      level: "green",
      label: "Incluído",
      tip: "Na lista do projeto. Confira as regras oficiais.",
    };
  return {
    level: "yellow",
    label: "Incerto",
    tip: "Domínio sem classificação",
  };
}
module.exports = scopeStatus;
