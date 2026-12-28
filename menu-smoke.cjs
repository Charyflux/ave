"use strict";
// Electron/Windows integration test. Capture the native menu object while
// still calling the real native popup; invoke menu items to verify routing.
const {app,BrowserWindow,Menu,dialog}=require("electron");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),http=require("node:http");
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"ave-menu-smoke-"));
app.setPath("userData",tmp);app.commandLine.appendSwitch("disable-gpu");
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function until(fn,label,timeout=15000){
  const end=Date.now()+timeout;
  while(Date.now()<end){try{const v=await fn();if(v)return v;}catch{}await sleep(100);}
  throw Error("Timeout: "+label);
}
let nativePopup=null, popupCount=0;
const originalPopup=Menu.prototype.popup;
Menu.prototype.popup=function(options){
  nativePopup=this;popupCount++;
  return originalPopup.call(this,options);
};
dialog.showMessageBoxSync=()=>1;
const watchdog=setTimeout(()=>{console.error("Menu smoke watchdog");app.exit(1);},60000);
require("./main");
app.whenReady().then(async()=>{
  let server,ui;
  try{
    const win=await until(()=>BrowserWindow.getAllWindows().find(w=>w.webContents.getURL().endsWith("ui.html")),"UI");
    ui=win.webContents;
    ui.on("console-message",(_event,detail)=>{if(detail?.level==="error")console.error("Renderer:",detail.message);});
    const run=code=>ui.executeJavaScript(code),state=()=>run("window.__lastState");
    await until(async()=>{const s=await state();return s?.privacy?.ready&&s;},"initial state");
    assert.equal(await run('!!document.querySelector("#appMenuBtn")'),true);
    assert.equal(await run('document.querySelectorAll("nav > button[data-a=extensions], nav > button[data-a=favorites], nav > button[data-a=history], nav > button[data-a=exit]").length'),0);
    assert.equal(await run('document.querySelector("#appMenuBtn").getBoundingClientRect().width>=32'),true);
    assert.equal(await run('document.querySelector("#scraperBtn")!==null'),true);
    server=http.createServer((req,res)=>{res.writeHead(200,{"Content-Type":"text/html; charset=utf-8"});res.end("<title>Menu test</title><p>Local "+(req.url==="/one"?"1":"2")+"</p>");});
    await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
    const base="http://127.0.0.1:"+server.address().port;
    async function waitPage(url){
      const child=await until(()=>win.contentView.children.find(v=>v.webContents&&v.webContents!==ui&&v.webContents.getURL()===url),"navigate "+url);
      await until(()=>!child.webContents.isLoading(),"page load");
      await until(async()=>{const s=await state();return s.url===url&&!s.error;},"state URL");
      return child;
    }
    await run("ave.send('go',"+JSON.stringify(base+"/one")+")");await waitPage(base+"/one");
    await run('document.querySelector("[data-a=star]").click()');
    await until(async()=>(await state()).saved===1,"favorite added");
    await run("ave.send('go',"+JSON.stringify(base+"/two")+")");await waitPage(base+"/two");
    async function openMenu(){
      nativePopup=null;
      const n=popupCount;
      await run('document.querySelector("#appMenuBtn").click()');
      const menu=await until(()=>popupCount>n&&nativePopup,"native popup");
      menu.closePopup(win);
      return menu;
    }
    let menu=await openMenu();
    assert.deepEqual(menu.items.filter(x=>x.type!=="separator").map(x=>x.id),["settings","extensions","favorites","history","info","exit"]);
    assert.equal(menu.getMenuItemById("favorites").submenu.items[0].label,base+"/one");
    assert.equal(menu.getMenuItemById("history").submenu.items[0].label,base+"/two");
    menu.getMenuItemById("favorites").submenu.items[0].click();await waitPage(base+"/one");
    menu=await openMenu();
    const history=menu.getMenuItemById("history").submenu.items.find(x=>x.label===base+"/two");
    assert.ok(history);history.click();await waitPage(base+"/two");
    console.log("Menu: botão único, popup nativo, favoritos e histórico em submenus funcionais");
    menu=await openMenu();menu.getMenuItemById("settings").click();
    await until(async()=>(await state()).panel==="privacy","settings");
    assert.equal(await run('document.querySelector("dialog").open'),true);
    assert.equal(await run('document.querySelector("#appMenuBtn").disabled'),true);
    await run('ave.send("dismiss")');await until(async()=>!(await state()).panel,"settings close");
    menu=await openMenu();menu.getMenuItemById("extensions").click();
    await until(async()=>(await state()).panel==="extensions","extensions");
    assert.equal(await run('document.querySelector("#extensions").open'),true);
    await run('ave.send("dismiss")');await until(async()=>!(await state()).panel,"extensions close");
    console.log("Menu: configurações e extensões abrem os painéis existentes");
    menu=await openMenu();menu.getMenuItemById("info").click();
    await until(async()=>(await state()).panel==="info","info");
    await run('ave.send("dismiss")');await until(async()=>!(await state()).panel,"info close");
    menu=await openMenu();menu.getMenuItemById("settings").click();await until(async()=>(await state()).panel==="privacy","privacy for profile");
    await run('ave.send("profile","private")');await until(async()=>{const s=await state();return !s.busy&&!s.panel&&s.settings.profile==="private";},"private");
    menu=await openMenu();assert.equal(menu.getMenuItemById("extensions").enabled,false);assert.equal(menu.getMenuItemById("history").enabled,false);
    console.log("Menu: restrições de extensões e histórico no perfil Privado preservadas");
    const exit=menu.getMenuItemById("exit");assert.equal(exit.enabled,true);
    clearTimeout(watchdog);server.close();
    win.once("close",()=>console.log("Menu: Limpar e sair acionou encerramento da sessão"));
    exit.click();
  }catch(error){console.error(error);if(ui&&!ui.isDestroyed())try{console.error("Diagnostic:",await ui.executeJavaScript("({state:window.__lastState?.panel,profile:window.__lastState?.settings?.profile, url:window.__lastState?.url})"));}catch{}
    clearTimeout(watchdog);server?.close();app.exit(1);}
});
