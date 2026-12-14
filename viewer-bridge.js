const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("catalog", {
  lookup: (id) => ipcRenderer.send("manual-cve", id),
});
