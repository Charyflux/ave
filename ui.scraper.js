"use strict";
(() => {
  const q = id => document.getElementById(id);
  const dlg = q("scraper");
  let state = null, chosen = new Set(), schema = "", currentSelection = "", nextSignature = "", pending = false;
  const counts = ["scraperPages","scraperRows","scraperAdded","scraperTime"];
  function selectedColumns() { return [...chosen].sort((a,b)=>a-b); }
  function text(id,value) { q(id).textContent=String(value ?? ""); }
  function option(value,label) { const opt=document.createElement("option");opt.value=value;opt.textContent=label;return opt; }
  function renderTable() {
    const table=q("scraperTable"), thead=table.tHead, tbody=table.tBodies[0];
    thead.replaceChildren();tbody.replaceChildren();
    const columns=selectedColumns();
    if (!state?.count || !columns.length) {
      q("scraperEmpty").hidden=false;
      text("scraperEmpty",state?.count ? "Selecione as colunas que deseja visualizar." : "Nenhuma linha recolhida.");
      table.hidden=true;return;
    }
    q("scraperEmpty").hidden=true;table.hidden=false;
    const header=thead.insertRow();
    for(const i of columns){const th=document.createElement("th");th.scope="col";th.textContent=state.columns[i];header.append(th);}
    const fragment=document.createDocumentFragment();
    for(const row of state.preview){
      const tr=document.createElement("tr");
      for(const i of columns){const td=tr.insertCell();td.textContent=row[i] ?? "";td.title=td.textContent;}
      fragment.append(tr);
    }
    tbody.append(fragment);
  }
  function updateButtons() {
    const locked=!state||state.busy||pending, hasRows=!!state?.count && chosen.size>0;
    q("scraperSource").disabled=locked||!state?.candidates.length;
    q("scraperSelect").disabled=locked||!q("scraperSource").value||q("scraperSource").value===state?.selection;
    q("scraperCapture").disabled=locked||!state?.selection;
    q("scraperReset").disabled=locked;
    q("scraperNext").disabled=locked||!state?.automation||!state?.next.length;
    q("scraperRounds").disabled=q("scraperDelay").disabled=locked||!state?.automation;
    q("scraperPaginate").disabled=locked||!state?.automation||!q("scraperNext").value||!state?.selection||state?.capped;
    q("scraperScroll").disabled=locked||!state?.automation||!state?.selection||state?.capped;
    q("scraperStop").disabled=!state?.busy;
    q("scraperAllColumns").disabled=locked||!state?.columns.length;
    for(const id of ["scraperCsv","scraperXlsx","scraperJson","scraperCopy"])q(id).disabled=locked||!hasRows;
    for(const check of q("scraperColumns").querySelectorAll("input"))check.disabled=locked;
  }
  function render(s) {
    if(!dlg.open)return;
    const before=state;
    state=s; window.__scraperState=s;
    text("scraperURL",s.url||"Página atual");
    text("scraperPages",s.pages);text("scraperRows",s.count);text("scraperAdded",s.lastAdded);
    text("scraperTime",(s.elapsed/1000).toFixed(1)+" s");
    text("scraperStatus",s.status+(s.capped?" · Limite atingido.":"")+(s.truncated?" · Alguns resultados foram limitados.":""));
    q("scraperStatus").dataset.busy=String(s.busy);
    text("scraperAutomation",s.automation?"Navega apenas por links detetados da mesma origem.":"Perfil Privado: apenas leitura manual, sem automação.");
    const source=q("scraperSource"), sourceSig=JSON.stringify(s.candidates);
    if(source.dataset.key!==sourceSig||currentSelection!==s.selection){
      const desired=currentSelection===s.selection?source.value:s.selection;
      source.replaceChildren(...s.candidates.map(c=>option(c.key,c.name+" · "+c.count+" linhas")));
      if(!s.candidates.length)source.append(option("","Nenhuma fonte detetada"));
      source.value=s.candidates.some(c=>c.key===desired)?desired:s.selection;
      source.dataset.key=sourceSig;currentSelection=s.selection;
    }
    const next=q("scraperNext"), nextSig=JSON.stringify(s.next);
    if(nextSignature!==nextSig){
      const prior=next.value;next.replaceChildren(...s.next.map(n=>option(n.url,(n.preferred?"Próxima · ":"") + n.label + " · " + n.url)));
      if(!s.next.length)next.append(option("","Nenhum link detetado"));
      if(s.next.some(n=>n.url===prior))next.value=prior;
      nextSignature=nextSig;
    }
    const nextSchema=JSON.stringify(s.columns);
    if(schema!==nextSchema){
      schema=nextSchema;chosen=new Set(s.columns.map((_,i)=>i));
      const container=q("scraperColumns");container.replaceChildren();
      s.columns.forEach((name,i)=>{
        const label=document.createElement("label"), box=document.createElement("input"), caption=document.createElement("span");
        box.type="checkbox";box.checked=true;box.dataset.column=String(i);caption.textContent=name;
        box.onchange=()=>{if(box.checked)chosen.add(i);else chosen.delete(i);renderTable();updateButtons();};
        label.append(box,caption);container.append(label);
      });
      if(!s.columns.length){const p=document.createElement("p");p.textContent="Nenhuma coluna.";container.append(p);}
    }
    text("scraperPreviewNote",(s.count>100?"Primeiras 100 de "+s.count:s.count+" linha(s)")+" · "+chosen.size+" de "+s.columns.length+" colunas · "+(s.bytes/1048576).toFixed(2)+" MiB em memória");
    if(!before||JSON.stringify(before.preview)!==JSON.stringify(s.preview)||JSON.stringify(before.columns)!==nextSchema) renderTable();
    updateButtons();
  }
  async function run(op,payload) {
    if(op!=="stop" && pending)return;
    if(op!=="stop"){pending=true;updateButtons();}
    try {
      const result=await ave.scraper(op,payload);
      if(dlg.open&&!result.ok)text("scraperStatus",result.message);
      return result;
    } catch { if(dlg.open)text("scraperStatus","Operação indisponível."); }
    finally { if(op!=="stop"){pending=false;updateButtons();} }
  }
  q("scraperSource").onchange=updateButtons;q("scraperNext").onchange=updateButtons;
  q("scraperSelect").onclick=()=>run("select",{key:q("scraperSource").value});
  q("scraperCapture").onclick=()=>run("capture");
  q("scraperPaginate").onclick=()=>run("paginate",{url:q("scraperNext").value,rounds:Number(q("scraperRounds").value),delay:Number(q("scraperDelay").value)});
  q("scraperScroll").onclick=()=>run("scroll",{rounds:Number(q("scraperRounds").value),delay:Number(q("scraperDelay").value)});
  q("scraperStop").onclick=()=>run("stop");
  q("scraperAllColumns").onclick=()=>{
    if(!state)return;chosen=new Set(state.columns.map((_,i)=>i));
    q("scraperColumns").querySelectorAll("input").forEach(i=>i.checked=true);renderTable();updateButtons();
  };
  q("scraperReset").onclick=async()=>{const result=await run("reset");if(result?.ok)await run("inspect");};
  for(const [id,format] of [["scraperCsv","csv"],["scraperXlsx","xlsx"],["scraperJson","json"]])
    q(id).onclick=()=>run("export",{format,columns:selectedColumns()});
  q("scraperCopy").onclick=()=>run("copy",{columns:selectedColumns()});
  dlg.addEventListener("close",()=>{
    state=null;window.__scraperState=null;chosen.clear();schema=currentSelection=nextSignature="";pending=false;
    q("scraperSource").replaceChildren(option("","A procurar…"));delete q("scraperSource").dataset.key;
    q("scraperNext").replaceChildren(option("","Nenhum link detetado"));
    q("scraperColumns").replaceChildren();q("scraperTable").tHead.replaceChildren();q("scraperTable").tBodies[0].replaceChildren();
    counts.forEach(id=>text(id,id==="scraperTime"?"0 s":"0"));text("scraperStatus","Preparando a recolha…");text("scraperURL","Página atual");updateButtons();
  });
  ave.onScraper(render);
  updateButtons();
})();
