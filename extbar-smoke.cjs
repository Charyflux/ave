"use strict";
// CI-only smoke test: confirms bundled extensions auto-enable on startup
// (standard profile, no flags) without any manual dev-mode toggle, and that
// the toolbar carries icons. Not included in installers.
const { app, BrowserWindow } = require("electron");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ave-extbar-smoke-"));
app.setPath("userData", tmp);
app.commandLine.appendSwitch("disable-gpu");
app.commandLine.appendSwitch("no-sandbox");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, timeout = 20000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try {
      const result = await fn();
      if (result) return result;
    } catch {}
    await sleep(150);
  }
  throw Error("Timeout aguardando estado do app.");
}
const watchdog = setTimeout(() => {
  console.error("Smoke test timeout");
  app.exit(1);
}, 60000);
require("./main.js");
app.whenReady().then(async () => {
  try {
    const win = await until(() =>
      BrowserWindow.getAllWindows().find((w) => w.webContents.getURL().endsWith("ui.html")),
    );
    const ui = win.webContents;
    const state = () => ui.executeJavaScript("window.__lastState");
    const s = await until(async () => {
      const st = await state();
      return st?.extensionsBar?.length === 8 ? st : null;
    }, 30000);
    assert.equal(s.settings.profile, "standard");
    assert.equal(s.tor, false);
    assert.ok(Array.isArray(s.extensionsBar), "extensionsBar deve ser um array");
    assert.equal(s.extensionsBar.length, 8, "as 8 extensões devem carregar sozinhas");
    const withIcon = s.extensionsBar.filter((e) => e.icon);
    assert.ok(withIcon.length >= 6, "a maioria deve ter ícone lido do manifesto");
    const withPopup = s.extensionsBar.filter((e) => e.popup);
    assert.equal(withPopup.length, 7, "7 das 8 declaram popup próprio");
    console.log(
      "Extensões auto-ativadas sem ação manual:",
      s.extensionsBar.map((e) => e.name).join(" | "),
    );
    console.log("Ext bar smoke: auto-enable, ícones e popups OK");
    app.exit(0);
  } catch (error) {
    console.error("Falhou:", error);
    app.exit(1);
  } finally {
    clearTimeout(watchdog);
  }
});
