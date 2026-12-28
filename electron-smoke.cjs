"use strict";
// CI-only smoke test of the actual Electron app. Not included in installers.
const { app, BrowserWindow, session } = require("electron");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const Privacy = require("./privacy");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ave-smoke-"));
app.setPath("userData", tmp);
app.commandLine.appendSwitch("disable-gpu");
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, timeout = 15000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try { const result = await fn(); if (result) return result; } catch {}
    await sleep(100);
  }
  throw Error("Timeout aguardando estado do app.");
}
const watchdog = setTimeout(() => { console.error("Smoke test timeout"); app.exit(1); }, 60000);
require("./main.js");
app.whenReady().then(async () => {
  let server;
  try {
    const win = await until(() => BrowserWindow.getAllWindows().find(w => w.webContents.getURL().endsWith("ui.html")));
    const ui = win.webContents;
    ui.on("console-message", (event, level, message) => console.log("UI:", typeof message === "string" ? message : event?.message));
    const state = () => ui.executeJavaScript("window.__lastState");
    let initial;
    try { initial = await until(async () => { const s = await state(); return s?.privacy?.ready && s; }); }
    catch (error) { console.error("Initial UI diagnostic:", await ui.executeJavaScript("({ bridge: typeof window.ave, state: window.__lastState?.privacy, body: document.body?.innerText.slice(0,500) })")); throw error; }
    console.log("Initial Electron state ready");
    assert.equal(initial.settings.profile, "amnesic");
    assert.equal(initial.scraperEnabled, false);
    assert.equal(await ui.executeJavaScript('document.querySelector("#scraperBtn").disabled'), true);
    assert.equal(initial.privacy.isolated, true);
    assert.equal(initial.privacy.onlineCves, false);
    await ui.executeJavaScript('ave.send("privacy")');
    await until(() => ui.executeJavaScript('document.querySelector("dialog").open'));
    assert.equal(await ui.executeJavaScript('document.querySelector("#privacyIsolation").textContent'), "Por aba");
    console.log("Privacy Center opened");
    await ui.executeJavaScript('ave.send("dismiss")');
    await until(async () => !(await state()).panel);
    server = http.createServer((req, res) => {
      res.writeHead(200, {"Content-Type":"text/html; charset=utf-8"});
      res.end('<title>Teste local</title><script>document.title="JS executado";</script><p>Ave</p>');
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const url = "http://127.0.0.1:" + server.address().port + "/";
    await ui.executeJavaScript("ave.send('go', " + JSON.stringify(url) + ")");
    const page = await until(() => win.contentView.children.find(v => v.webContents && v.webContents !== ui && v.webContents.getURL() === url));
    await until(() => !page.webContents.isLoading());
    assert.equal(page.webContents.getTitle(), "Teste local");
    console.log("Local navigation with page JavaScript disabled");
    assert.equal(page.webContents.getWebRTCIPHandlingPolicy(), "disable_non_proxied_udp");
    const old = page.webContents.session;
    assert.equal(old.isPersistent(), false);
    await old.cookies.set({url, name:"isolamento", value:"teste"});
    await ui.executeJavaScript('ave.send("new")');
    await until(async () => (await state()).tabs.length === 2);
    const second = await until(() => win.contentView.children.find(v => v.webContents && v.webContents !== ui && v.webContents.session !== old));
    assert.equal(second.webContents.session.isPersistent(), false);
    assert.equal((await second.webContents.session.cookies.get({url, name:"isolamento"})).length, 0);
    // Verify actual Chromium proxy resolution, not only mocked policy.
    const probe = session.fromPartition("ave-smoke-proxy", {cache:false});
    await probe.setProxy(Privacy.proxyConfig(true));
    assert.equal(await Privacy.routeAllowed(probe, true, "https://example.org/"), true);
    assert.equal(await Privacy.routeAllowed(probe, true, "http://127.0.0.1/"), true);
    await ui.executeJavaScript('ave.send("privacy")');
    await until(async () => (await state()).panel === "privacy");
    await ui.executeJavaScript('ave.send("renew")');
    await until(async () => { const s = await state(); return !s.busy && !s.panel && s.tabs.length === 1; });
    assert.equal((await old.cookies.get({url, name:"isolamento"})).length, 0);
    console.log("Electron smoke: inicialização, dashboard, JavaScript desligado, isolamento, configuração do proxy e renovação OK");
    clearTimeout(watchdog);
    server.close();
    app.exit(0);
  } catch (error) {
    console.error(error);
    clearTimeout(watchdog);
    server?.close();
    app.exit(1);
  }
});
