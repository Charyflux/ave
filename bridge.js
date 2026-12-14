const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("ave", {
  send: (action, value) => ipcRenderer.send("command", action, value),
  listen: (fn) => ipcRenderer.on("state", (_, state) => fn(state)),
});
