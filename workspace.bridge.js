const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("desk", {
  call: (op, arg) => ipcRenderer.invoke("workspace", op, arg),
});
