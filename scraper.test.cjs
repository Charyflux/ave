"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const S = require("./scraper");
const {createController} = require("./scraper-controller");
const first = "https://example.test/one", second = "https://example.test/two";
function raw(url=first, rows=[["A","10"],["B","20"]]) {
  return {url,candidates:[{key:"t:table:1",name:"Produtos",count:rows.length,type:"table"}],selected:"t:table:1",columns:["Produto","Preço"],rows,next:url===first?[{url:second,label:"Próxima",preferred:true}]:[]};
}
test("normaliza dados, limita campos e rejeita navegação externa",()=>{
  const r=raw();r.columns=["X","x",""];r.rows=[["a".repeat(2200),"-1","x"],["","",""]];r.next.push({url:"https://other.test/x"},{url:"javascript:alert(1)"},{url:first+"#top"});
  const p=S.normalizePage(r,first);assert.deepEqual(p.columns,["X","x (2)","Coluna 3"]);assert.equal(p.rows.length,1);assert.equal(p.rows[0][0].length,2000);assert.deepEqual(p.next.map(x=>x.url),[second]);
  assert.throws(()=>S.normalizePage(r,second));assert.equal(S.webURL("https://a:b@example.test/"),"");
  assert.equal(S.nextURL("/two",first),second);
});
test("limita linhas por página, colunas e candidatos",()=>{
  const r=raw();r.rows=Array.from({length:600},(_,i)=>[String(i)]);r.columns=Array.from({length:50},(_,i)=>String(i));r.candidates=Array.from({length:100},(_,i)=>({...r.candidates[0],key:i?"t:"+i:r.selected}));
  const p=S.normalizePage(r,first);assert.equal(p.rows.length,500);assert.equal(p.columns.length,36);assert.equal(p.candidates.length,18);
});
test("deduplicação, schema estável, limites e seleção de colunas",()=>{
  const d=S.createDataset();assert.equal(d.add(S.normalizePage(raw(),first)),2);
  assert.equal(d.add(S.normalizePage(raw(second,[["B","20"],["C","30"]]),second)),1);
  assert.deepEqual(d.exportRows([1]),{columns:["Preço"],rows:[["10"],["20"],["30"]]});assert.equal(d.snapshot().pages,2);
  assert.throws(()=>d.exportRows([0,0]));assert.throws(()=>d.add({...S.normalizePage(raw(),first),columns:["Outro","Preço"]}));
  for(let i=0;i<11;i++)d.add({...S.normalizePage(raw(),first),rows:Array.from({length:500},(_,j)=>[String(i*500+j),"0"])});
  assert.equal(d.snapshot().count,5000);assert.equal(d.snapshot().capped,true);assert.equal(d.snapshot().preview.length,100);
});
test("CSV/TSV mantém aspas, UTF-8 e neutraliza fórmulas",()=>{
  const exp={columns:["Preço","Texto"],rows:[["=1+1",'a,"b"'],[" +SUM(A1)","@xyz"],["-1","\tX"]]};
  const out=S.csv(exp);assert.ok(out.startsWith("\uFEFF"));assert.ok(out.includes('"\'=1+1","a,""b"""'));assert.ok(out.includes('"\' +SUM(A1)","\'@xyz"'));
  assert.ok(S.csv(exp,"\t").includes('"Preço"\t"Texto"'));
});
test("Excel com texto literal, XML escapado e estrutura zip",()=>{
  const buf=S.xlsx({columns:["Café"],rows:[["=1+1"],["<a>&"]]});assert.equal(buf.readUInt32LE(0),0x04034b50);
  assert.ok(buf.includes(Buffer.from('t="inlineStr"')));assert.ok(buf.includes(Buffer.from("&lt;a&gt;&amp;")));assert.ok(!buf.includes(Buffer.from("<f>")));assert.equal(buf.readUInt32LE(buf.length-22),0x06054b50);
});
test("perfis de privacidade",()=>{
  assert.equal(S.canUse("standard",false),true);assert.equal(S.canUse("private",false),true);assert.equal(S.canAutomate("private",false),false);assert.equal(S.canUse("strict",false),false);assert.equal(S.canUse("amnesic",false),false);assert.equal(S.canUse("standard",true),false);
});
function fixture() {
  let url=first, readCount=0, permitted=true, open=true, auto=true, copied="", dest="";
  const wc={id:1,isDestroyed:()=>false,getURL:()=>url,isLoading:()=>false,stop(){},async loadURL(u){url=u;tab.documentId++;},async executeJavaScriptInIsolatedWorld(world,scripts){assert.equal(world,1018);assert.ok(scripts.length);readCount++;return raw(url,url===first?[["A","10"],["B","20"]]:[["B","20"],["C","30"]]);}};
  const tab={view:{webContents:wc},documentId:1};const c=createController({getTab:()=>tab,allowed:()=>permitted,automation:()=>auto,isOpen:()=>open,notify(){},saveDialog:async()=>dest,copyText:v=>{copied=v;}});
  return {c,wc,tab,get copied(){return copied;},get readCount(){return readCount;},get dest(){return dest;},set dest(x){dest=x;},set auto(x){auto=x;},set open(x){open=x;},set permitted(x){permitted=x;}};
}
test("controller captura, pagina, elimina repetidos, copia e exporta",async()=>{
  const f=fixture(),{c}=f;assert.equal((await c.action("inspect")).ok,true);assert.equal(c.snapshot().count,2);assert.equal(c.allowedNavigation(1,"https://other.test"),false);assert.equal(c.allowedNavigation(2,"https://other.test"),true);
  assert.equal((await c.action("paginate",{url:second,rounds:1,delay:1})).ok,true);assert.equal(c.snapshot().count,3);assert.equal(c.snapshot().pages,2);
  assert.equal((await c.action("capture")).ok,true);assert.equal(c.snapshot().count,3);assert.equal((await c.action("copy",{columns:[0]})).ok,true);assert.ok(f.copied.includes('"C"'));
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),"ave-scraper-test-"));
  try{f.dest=path.join(dir,"data.json");assert.equal((await c.action("export",{format:"json",columns:[1]})).ok,true);assert.deepEqual(JSON.parse(await fs.readFile(f.dest,"utf8")),{columns:["Preço"],rows:[["10"],["20"],["30"]]});
    assert.equal((await c.action("export",{format:"json",columns:[1]})).ok,false);
  }finally{await fs.rm(dir,{recursive:true,force:true});}
  c.reset();assert.equal(c.snapshot().count,0);
});
test("controller bloqueia automação no privado, URL externa e cancela",async()=>{
  const f=fixture(),{c}=f;await c.action("inspect");f.auto=false;
  assert.equal((await c.action("paginate",{url:second,rounds:1,delay:1})).ok,false);
  f.auto=true;assert.equal((await c.action("paginate",{url:"https://other.test",rounds:1,delay:1})).ok,true);assert.equal(f.wc.getURL(),first);
  const op=c.action("paginate",{url:second,rounds:1,delay:5});await c.action("stop");assert.equal((await op).ok,false);assert.equal(f.wc.getURL(),first);assert.equal(c.snapshot().busy,false);
  f.permitted=false;assert.equal((await c.action("capture")).ok,false);
});
