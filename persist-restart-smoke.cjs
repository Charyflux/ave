"use strict";
// CI-only smoke test: proves the shared browsing session's persistent partition
// (needed so extensions can load) does NOT let cookies/localStorage survive a
// real OS-level restart of the app. Run twice with the SAME --user-data-dir:
// round 1 sets a cookie+localStorage on the active tab; round 2 checks it's gone.
const { app, BrowserWindow, webContents } = require("electron");
const assert = require("node:assert/strict");
const http = require("node:http");
const round = process.env.AVE_ROUND;
if (round !== "1" && round !== "2") throw Error("set AVE_ROUND=1 or 2");

app.commandLine.appendSwitch("disable-gpu");
app.commandLine.appendSwitch("no-sandbox");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, timeout = 30000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try {
      const result = await fn();
      if (result) return result;
    } catch {}
    await sleep(200);
  }
  throw Error("Timeout aguardando estado do app.");
}
const watchdog = setTimeout(() => {
  console.error("Smoke test timeout");
  app.exit(1);
}, 60000);

const html = `<!doctype html><html><body><script>
document.cookie = "avetest=leaked; path=/";
localStorage.setItem("avetest", "leaked");
document.title = "SET";
</script></body></html>`;
const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(html);
});

require("./main.js");
app.whenReady().then(async () => {
  try {
    await new Promise((resolve) => server.listen(18212, "127.0.0.1", resolve));
    const win = await until(() =>
      BrowserWindow.getAllWindows().find((w) => w.webContents.getURL().endsWith("ui.html")),
    );
    const ui = win.webContents;
    const state = () => ui.executeJavaScript("window.__lastState");
    await until(async () => {
      const st = await state();
      return st ? st : null;
    });
    // Acha a aba inicial (sessão persistente real) ANTES de navegar a qualquer
    // lugar, para checar o que já existe na sessão sem a própria página de
    // teste poder "recriar" o dado e mascarar um vazamento real.
    const initialTab = await until(() =>
      webContents.getAllWebContents().find((wc) => wc.session.getStoragePath()?.includes("ave-session")),
    );
    const preCookies = await initialTab.session.cookies.get({ url: "http://127.0.0.1:18212/" });
    console.log(`RODADA ${round}: cookies PRÉ-navegação =`, preCookies);
    if (round === "2") {
      assert.equal(preCookies.length, 0, "VAZAMENTO: cookie da execução anterior sobreviveu ao reinício real do app, antes mesmo de navegar!");
      console.log("Round 2 OK: nenhum cookie da execução anterior sobreviveu ao reinício real (checado antes de navegar).");
    }
    await ui.executeJavaScript(`ave.send("go", "http://127.0.0.1:18212/")`);
    await until(async () => {
      const st = await state();
      return st?.url?.includes("18212") ? st : null;
    });
    await sleep(500);
    const tab = await until(() =>
      webContents.getAllWebContents().find((wc) => wc.getURL().includes("18212")),
    );
    const cookie = await tab.executeJavaScript("document.cookie");
    const ls = await tab.executeJavaScript("localStorage.getItem('avetest')");
    console.log(`RODADA ${round}: pós-navegação cookie="${cookie}" localStorage="${ls}"`);
    if (round === "1") {
      assert.ok(cookie.includes("avetest=leaked"), "round 1 deveria conseguir setar o próprio cookie");
      assert.equal(ls, "leaked", "round 1 deveria conseguir setar o próprio localStorage");
      console.log("Round 1 OK: dado setado na sessão persistente desta execução real.");
    }
    app.exit(0);
  } catch (error) {
    console.error("Falhou:", error);
    app.exit(1);
  } finally {
    clearTimeout(watchdog);
    server.close();
  }
});
