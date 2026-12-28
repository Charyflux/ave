"use strict";
const {test}=require("node:test");
const assert=require("node:assert/strict");
const {applicationMenu}=require("./app-menu");
const fixture=(extra={})=>{
  const events=[];
  const template=applicationMenu({hardened:false,canExtensions:true,historyEnabled:true,favorites:["https://example.test/a?x=1&y=2"],history:["https://example.test/b"],action:x=>events.push(x),visit:(s,u)=>events.push([s,u]),...extra});
  return {events,template,find:id=>template.find(x=>x.id===id)};
};
test("menu contém configurações, extensões, favoritos, histórico, sobre e saída",()=>{
  const {events,template,find}=fixture();
  assert.deepEqual(template.filter(x=>x.id).map(x=>x.id),["settings","extensions","favorites","history","info","exit"]);
  for(const id of ["settings","extensions","info","exit"])find(id).click();
  assert.deepEqual(events,["privacy","extensions","info","exit"]);
});
test("favoritos e histórico reais têm submenus, texto escapado e ações exatas",()=>{
  const {events,find}=fixture();
  const fav=find("favorites").submenu[0],hist=find("history").submenu[0];
  assert.ok(fav.label.includes("&&"));fav.click();hist.click();
  assert.deepEqual(events,[["favorites","https://example.test/a?x=1&y=2"],["history","https://example.test/b"]]);
});
test("menu respeita perfis e não mostra histórico desativado nem URLs inválidos",()=>{
  const privateMenu=fixture({canExtensions:false,historyEnabled:false});
  assert.equal(privateMenu.find("extensions").enabled,false);
  assert.equal(privateMenu.find("history").enabled,false);
  assert.equal(privateMenu.find("history").submenu[0].enabled,false);
  const amnesic=fixture({hardened:true,canExtensions:false,historyEnabled:false});
  assert.equal(amnesic.find("favorites").enabled,false);
  assert.equal(amnesic.find("favorites").submenu[0].enabled,false);
  const invalid=fixture({favorites:["javascript:alert(1)","file:///tmp/x"]});
  assert.equal(invalid.find("favorites").submenu[0].enabled,false);
});
