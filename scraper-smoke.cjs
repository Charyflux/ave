"use strict";
// Actual Electron integration test against a controlled local HTTP fixture.
const {app,BrowserWindow,dialog,clipboard} = require("electron");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(),"ave-scraper-smoke-"));
app.setPath("userData",tmp);
app.commandLine.appendSwitch("disable-gpu");
const sleep = ms => new Promise(r=>setTimeout(r,ms));
async function until(fn,label,timeout=15000) {
  const end=Date.now()+timeout;
  while(Date.now()<end){try{const result=await fn();if(result)return result;}catch{}await sleep(100);}
  throw Error("Timeout: "+label);
}
const watchdog=setTimeout(()=>{console.error("Scraper smoke watchdog");app.exit(1);},75000);
const originalSave=dialog.showSaveDialog,originalConfirm=dialog.showMessageBoxSync;
const originalWrite=clipboard.writeText.bind(clipboard);
let copiedPayload="", nativeClipboard=false;
clipboard.writeText=(value,...args)=>{copiedPayload=value;return originalWrite(value,...args);};
dialog.showSaveDialog=async(_win,opts)=>({canceled:false,filePath:path.join(tmp,opts.defaultPath)});
dialog.showMessageBoxSync=()=>1;
require("./main.js");
app.whenReady().then(async()=>{
  let server,ui, scrollPage;
  try {
    const win=await until(()=>BrowserWindow.getAllWindows().find(w=>w.webContents.getURL().endsWith("ui.html")),"UI");
    ui=win.webContents;
    // Some CI Windows sessions have no readable interactive clipboard. Probe it before testing the app.
    try{originalWrite("ave-clipboard-probe");nativeClipboard=clipboard.readText()==="ave-clipboard-probe";}catch{}
    console.log("Clipboard native roundtrip supported:",nativeClipboard);
    ui.on("console-message", (_event,details)=>{if(details?.level==="error")console.error("Renderer:",details.message);});
    const run=code=>ui.executeJavaScript(code);
    const state=()=>run("window.__lastState");
    const result=()=>run("window.__scraperState");
    await until(async()=>{const s=await state();return s?.privacy?.ready&&s.scraperEnabled;},"perfil padrão");
    server=http.createServer((req,res)=>{
      res.writeHead(200,{"Content-Type":"text/html; charset=utf-8"});
      if(req.url==="/one"||req.url==="/two"){
        const rows=req.url==="/one"?'<tr><td>A</td><td>10</td></tr><tr><td>B</td><td>20</td></tr>':'<tr><td>B</td><td>20</td></tr><tr><td>C</td><td>30</td></tr>';
        res.end('<!doctype html><title>Produtos</title><table><thead><tr><th>Produto</th><th>Preço</th></tr></thead><tbody>'+rows+'</tbody></table>'+(req.url==="/one"?'<a rel="next" href="/two">Próxima</a>':''));
      }else if(req.url==="/scroll"){
        res.end('<!doctype html><title>Lista</title><ul id="items" style="min-height:1800px"><li><a href="/a">A</a></li><li><a href="/b">B</a></li><li><a href="/c">C</a></li></ul><script>window.addEventListener("scroll",()=>{if(!document.querySelector("#d")&&window.scrollY>100){const li=document.createElement("li");li.id="d";li.innerHTML="<a href=/d>D</a>";document.querySelector("#items").append(li);}})</script>');
      }else res.end("<p>Local</p>");
    });
    await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
    const base="http://127.0.0.1:"+server.address().port;
    async function navigate(p){
      const url=base+p;
      await run("ave.send('go',"+JSON.stringify(url)+")");
      const child=await until(()=>win.contentView.children.find(v=>v.webContents&&v.webContents!==ui&&v.webContents.getURL()===url),"navegação "+p);
      await until(()=>!child.webContents.isLoading(),"carregamento");
      await until(async()=>{const s=await state();return s.url===url&&!s.error;},"estado URL");
      return child.webContents;
    }
    await navigate("/one");
    await run('document.querySelector("#scraperBtn").click()');
    let s=await until(async()=>{const r=await result();return r&&!r.busy&&r.count===2&&r;},"tabela inicial");
    assert.deepEqual(s.columns,["Produto","Preço"]);assert.equal(s.next[0].url,base+"/two");
    assert.equal(await run('document.querySelector("#scraper").open'),true);
    assert.equal(await run('document.querySelectorAll("#scraperTable tbody tr").length'),2);
    console.log("Scraper: ícone, modal, tabela, pré-visualização e próximo link OK");
    await run('document.querySelector("#scraperRounds").value=1;document.querySelector("#scraperDelay").value=1;document.querySelector("#scraperPaginate").click()');
    s=await until(async()=>{const r=await result();return r&&!r.busy&&r.count===3&&r;},"paginação");
    assert.equal(s.pages,2);assert.equal(s.lastAdded,1);
    await until(()=>run('!document.querySelector("#scraperCapture").disabled'),"botão recolher");
    await run('document.querySelector("#scraperCapture").click()');
    await until(async()=>{const r=await result();return r&&!r.busy&&r.lastAdded===0;},"deduplicação");
    console.log("Scraper: paginação, três linhas únicas em duas páginas OK");
    await until(()=>run('!document.querySelector("#scraperJson").disabled'),"exportação");
    await run('document.querySelectorAll("#scraperColumns input")[1].click()');
    assert.equal(await run('document.querySelectorAll("#scraperTable th").length'),1);
    for(const [id,ext] of [["scraperCsv","csv"],["scraperXlsx","xlsx"],["scraperJson","json"]]){
      await until(()=>run('!document.querySelector("#'+id+'").disabled'),"botão "+ext);
      await run('document.querySelector("#'+id+'").click()');
      await until(()=>fs.existsSync(path.join(tmp,"ave-dados."+ext)),"ficheiro "+ext);
      await until(async()=>{const r=await result();return r&&!r.busy&&r.status.includes("guardado");},"exportação "+ext);
    }
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(tmp,"ave-dados.json"),"utf8")),{columns:["Produto"],rows:[["A"],["B"],["C"]]});
    assert.ok(fs.readFileSync(path.join(tmp,"ave-dados.csv"),"utf8").includes('"Produto"\r\n"A"\r\n"B"\r\n"C"'));
    assert.equal(fs.readFileSync(path.join(tmp,"ave-dados.xlsx")).readUInt32LE(0),0x04034b50);
    await until(()=>run('!document.querySelector("#scraperCopy").disabled'),"botão copiar");await run('document.querySelector("#scraperCopy").click()');
    await until(async()=>{const r=await result();return r&&!r.busy&&r.status.includes("copiados");},"clipboard status");
    assert.ok(copiedPayload.includes('"Produto"\r\n"A"\r\n"B"\r\n"C"'));
    if(nativeClipboard){assert.ok(clipboard.readText().includes('"C"'),"native clipboard content");}
    else console.log("Clipboard OS roundtrip unavailable in CI; verified native API invocation and exact payload.");
    console.log("Scraper: seleção de coluna, CSV, XLSX, JSON e área de transferência OK");
    await run('document.querySelector("#scraper .scraper-close").click()');
    await until(async()=>!(await state()).panel&&await result()===null,"fechar e limpar");
    scrollPage=await navigate("/scroll");
    await run('document.querySelector("#scraperBtn").click()');
    await until(async()=>{const r=await result();return r&&!r.busy&&r.count===3;},"lista inicial");
    await run('document.querySelector("#scraperRounds").value=1;document.querySelector("#scraperDelay").value=2;document.querySelector("#scraperScroll").click()');
    s=await until(async()=>{const r=await result();return r&&!r.busy&&r.count===4&&r;},"scroll automático");
    assert.equal(s.pages,1);console.log("Scraper: lista repetida e scroll automático OK");
    await run('ave.send("dismiss")');
    await until(async()=>!(await state()).panel,"fechar");
    await run('ave.send("privacy")');await until(async()=>(await state()).panel==="privacy","privacidade");
    await run('ave.send("profile","private")');await until(async()=>{const s=await state();return !s.busy&&!s.panel&&s.settings.profile==="private";},"perfil privado");
    await navigate("/one");await run('document.querySelector("#scraperBtn").click()');
    s=await until(async()=>{const r=await result();return r&&!r.busy&&r.count===2&&r;},"leitura privada");
    assert.equal(s.automation,false);assert.equal(await run('document.querySelector("#scraperScroll").disabled'),true);
    assert.equal(await run('document.querySelector("#scraperPaginate").disabled'),true);
    console.log("Scraper: leitura manual e automação bloqueada no perfil Privado OK");
    clearTimeout(watchdog);server.close();dialog.showSaveDialog=originalSave;dialog.showMessageBoxSync=originalConfirm;app.exit(0);
  }catch(error){
    console.error(error);
    if(scrollPage&&!scrollPage.isDestroyed())try{console.error("Page diagnostic:",await scrollPage.executeJavaScript("({scrollY:window.scrollY, innerHeight, height:document.documentElement.scrollHeight, visibility:document.visibilityState, item:!!document.querySelector(' #d')})"));}catch{}
    if(ui&&!ui.isDestroyed())try{console.error("Diagnostic:",await ui.executeJavaScript("({status:window.__scraperState, app:window.__lastState?.panel, url:window.__lastState?.url, title:document.title})"));}catch{}
    clearTimeout(watchdog);server?.close();app.exit(1);
  }
});
