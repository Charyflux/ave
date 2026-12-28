"use strict";
// CI-only smoke test: navigates the real app's first tab to a page with an
// exposed secret and confirms the auto-enabled bundled extensions actually
// scan the real page and surface an alert badge on the toolbar icon.
const { app, BrowserWindow } = require("electron");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ave-extalert-smoke-"));
app.setPath("userData", tmp);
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

const html = `<!doctype html><html><body>
<h1>Config exposta</h1>
<pre>AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJ1234KL</pre>
</body></html>`;
const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(html);
});

require("./main.js");
app.whenReady().then(async () => {
  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const win = await until(() =>
      BrowserWindow.getAllWindows().find((w) => w.webContents.getURL().endsWith("ui.html")),
    );
    const ui = win.webContents;
    const state = () => ui.executeJavaScript("window.__lastState");
    await until(async () => {
      const st = await state();
      return st?.extensionsBar?.length === 8 ? st : null;
    });
    console.log("8 extensões auto-ativadas, navegando para a página com segredo...");
    await ui.executeJavaScript(`ave.send("go", "http://127.0.0.1:${port}/")`);
    const s = await until(
      async () => {
        const st = await state();
        const sl = st?.extensionsBar?.find((e) => e.name.includes("SecretLens"));
        return sl?.alert ? st : null;
      },
      20000,
    );
    const items = s.extensionsBar;
    const byName = (n) => items.find((e) => e.name.includes(n));
    console.log("Alertas na barra:", items.map((e) => e.name + "=" + (e.alert ?? "-")).join(" | "));
    assert.equal(byName("SecretLens").alert, "1", "SecretLens deve indicar 1 segredo exposto");
    console.log("Ext alert smoke: scanner real + alerta no ícone OK");
    app.exit(0);
  } catch (error) {
    console.error("Falhou:", error);
    app.exit(1);
  } finally {
    clearTimeout(watchdog);
    server.close();
  }
});
