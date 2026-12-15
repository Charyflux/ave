const { BrowserWindow, ipcMain, dialog } = require("electron"),
  path = require("node:path"),
  fs = require("node:fs/promises"),
  scope = require("./workspace.core"),
  { web } = require("./policy");
module.exports = ({ win, getTab, available, render, visit, context, allowService }) => {
  let child,
    allow = "",
    deny = "",
    capturing = false;
  function page() {
    const tab = getTab(),
      wc = tab?.view.webContents;
    if (
      !tab ||
      tab.error ||
      !web(tab.url) ||
      wc.isDestroyed() ||
      wc.isLoadingMainFrame() ||
      wc.getURL() !== tab.url
    )
      return null;
    return new URL(tab.url);
  }
  const status = () => scope(page()?.hostname, allow, deny);
  function reset() {
    allow = deny = "";
    child?.destroy();
    child = null;
  }
  function open() {
    if (child) {
      child.show();
      child.focus();
      return;
    }
    child = new BrowserWindow({
      width: 1140,
      height: 800,
      minWidth: 800,
      minHeight: 520,
      autoHideMenuBar: true,
      backgroundColor: "#100f19",
      webPreferences: {
        partition: "workspace-" + Date.now(),
        preload: path.join(__dirname, "workspace.bridge.js"),
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
      },
    });
    const w = child,
      wc = w.webContents;
    wc.setWindowOpenHandler(() => ({ action: "deny" }));
    wc.on("will-navigate", (e) => e.preventDefault());
    wc.session.setPermissionRequestHandler((a, b, cb) => cb(false));
    context(w, wc);
    w.on("close", (e) => {
      e.preventDefault();
      w.hide();
    });
    w.on("closed", () => {
      if (child === w) child = null;
    });
    w.loadFile("workspace.html");
  }
  ipcMain.handle("workspace", async (e, op, arg) => {
    const w = child;
    const valid = () => w && w === child && !w.isDestroyed() && available();
    if (
      !valid() ||
      e.sender !== w.webContents ||
      e.senderFrame !== e.sender.mainFrame
    )
      throw Error("Indisponível");
    if (op === "rules") {
      allow = String(arg.allow).slice(0, 8000);
      deny = String(arg.deny).slice(0, 8000);
      render();
    }
    if (op === "rules" || op === "page")
      return { origin: page()?.origin || "", status: status() };
    if (
      op === "visit" &&
      typeof arg === "string" &&
      arg.length <= 8000 &&
      web(arg)
    ) {
      if (!allowService(w, new URL(arg).hostname) || !valid()) return false;
      w.hide();
      win.show();
      visit(arg);
      return true;
    }
    if (op === "capture" && page() && !capturing) {
      capturing = true;
      const tab = getTab(),
        view = tab.view,
        wc = view.webContents,
        url = wc.getURL(),
        bounds = view.getBounds();
      try {
        if (arg === "full") {
          const height = await wc.executeJavaScriptInIsolatedWorld(1002, [
            { code: "document.documentElement.scrollHeight" },
          ]);
          if (
            !Number.isInteger(height) ||
            height > 12000 ||
            height * bounds.width > 18000000
          )
            throw Error("Página longa");
          view.setBounds({
            ...bounds,
            height: Math.max(height, bounds.height),
          });
          await new Promise((resolve) => setTimeout(resolve, 300));
        }
        const image = await wc.capturePage();
        if (
          !valid() ||
          getTab() !== tab ||
          wc.getURL() !== url ||
          image.isEmpty()
        )
          throw Error("Página mudou");
        return image.toPNG();
      } finally {
        capturing = false;
        if (!wc.isDestroyed()) view.setBounds(bounds);
      }
    }
    if (op === "save" && ["md", "pdf", "png", "ave"].includes(arg.ext)) {
      const data =
        arg.ext === "pdf"
          ? await w.webContents.printToPDF({
              pageSize: "A4",
              printBackground: false,
            })
          : Buffer.from(arg.bytes);
      if (!valid() || data.length > 64000000) throw Error("Arquivo inválido");
      const { filePath, canceled } = await dialog.showSaveDialog(w, {
        defaultPath: "AveWorkspace." + arg.ext,
        filters: [{ name: arg.ext, extensions: [arg.ext] }],
      });
      if (canceled || !filePath || !valid()) return false;
      await fs.writeFile(filePath, data, { mode: 0o600 });
      return true;
    }
    throw Error("Ação indisponível");
  });
  return { open, reset, status };
};
