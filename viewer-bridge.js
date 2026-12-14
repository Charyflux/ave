const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("catalog", {
  onTool: (fn) => {
    ipcRenderer.on("open-tool", (_, tool) => fn(tool));
  },
  snapshot: () => ipcRenderer.invoke("snapshot"),
  lookup: (id) => ipcRenderer.send("manual-cve", id),
});
