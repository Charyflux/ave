const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("catalog", {
  onTool: (fn) => {
    ipcRenderer.on("open-tool", (_, tool) => fn(tool));
  },
  lookup: (id) => ipcRenderer.send("manual-cve", id),
});
