"use strict";

// Keep the browser menu independent of page content. All callbacks return
// to the same guarded command/navigation handlers used by the toolbar.
function applicationMenu({hardened, canExtensions, historyEnabled, favorites, history, action, visit}) {
  const pageItems = (urls, source) => {
    const valid = urls.filter(url => typeof url === "string" && /^https?:\/\//i.test(url)).slice(0, 40);
    return valid.length ? valid.map((url, i) => ({
      id: source + "-" + i,
      label: url.slice(0, 100).replaceAll("&", "&&"),
      click: () => visit(source, url),
    })) : [{ label: "Nenhuma página nesta sessão", enabled: false }];
  };
  return [
    { id: "settings", label: "Configurações e privacidade", click: () => action("privacy") },
    { id: "extensions", label: "Extensões", enabled: canExtensions, click: () => action("extensions") },
    { type: "separator" },
    { id: "favorites", label: "Favoritos", enabled: !hardened, submenu: pageItems(hardened ? [] : favorites, "favorites") },
    { id: "history", label: "Histórico", enabled: historyEnabled && !hardened, submenu: pageItems(historyEnabled && !hardened ? history : [], "history") },
    { type: "separator" },
    { id: "info", label: "Sobre o AveBrowser", click: () => action("info") },
    { id: "exit", label: "Limpar e sair", click: () => action("exit") },
  ];
}
module.exports = {applicationMenu};
