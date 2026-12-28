const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("ave", {
  extensions: (op, id) => ipcRenderer.invoke("extensions", op, id),
  scraper: (op, payload) => ipcRenderer.invoke("scraper-action", op, payload),
  onScraper: fn => ipcRenderer.on("scraper-state", (_, state) => fn(state)),
  privacy: (op, password) => ipcRenderer.invoke("privacy-action", op, password),
  send: (action, value) => ipcRenderer.send("command", action, value),
  listen: (fn) => ipcRenderer.on("state", (_, state) => fn(state)),
  onCveAlert: (fn) => ipcRenderer.on("cve-alert", (_, payload) => fn(payload)),
  onVulnAlert: (fn) => ipcRenderer.on("vuln-alert", (_, payload) => fn(payload)),
});
