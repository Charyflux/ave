"use strict";
const S = require("./scraper");
const fs = require("node:fs/promises");
const { setTimeout: wait } = require("node:timers/promises");

function createController({ getTab, allowed, automation, isOpen, notify, saveDialog, copyText, now = Date.now }) {
  let tab = null, origin = "", selection = "", data = S.createDataset(), page = null;
  let task = null, status = "Abra uma página para recolher dados.", lastAdded = 0, rounds = 0;
  let started = 0, elapsed = 0, truncated = false, autoNavigation = false;
  function snapshot() {
    return { ...data.snapshot(), candidates: page?.candidates || [], selection, next: page?.next || [],
      url: page?.url || "", lastAdded, rounds, elapsed: task ? Math.max(0, now()-started) : elapsed,
      busy: !!task, status, truncated, automation: automation() };
  }
  function publish() { if (isOpen()) notify(snapshot()); }
  function abort() {
    if (!task) return;
    task.abort();
    if (autoNavigation && tab && !tab.view.webContents.isDestroyed()) {
      try { tab.view.webContents.stop(); } catch {}
    }
  }
  function reset() {
    abort();
    task = null; tab = null; origin = ""; selection = ""; data = S.createDataset(); page = null;
    status = "Abra uma página para recolher dados."; lastAdded = 0; rounds = 0; started = elapsed = 0;
    truncated = autoNavigation = false;
  }
  function sameTab() {
    const current = getTab();
    if (!allowed() || !isOpen() || !tab || current !== tab || tab.view.webContents.isDestroyed())
      throw Error("A recolha já não está vinculada à aba ativa.");
    const wc = tab.view.webContents, url = S.webURL(wc.getURL());
    if (!url || new URL(url).origin !== origin) throw Error("A origem da página mudou.");
    return { wc, url };
  }
  function ensure(signal) {
    if (signal.aborted) throw Error("Recolha interrompida.");
    return sameTab();
  }
  async function settled(wc, signal) {
    const end = now() + 12000;
    while (wc.isLoading()) {
      ensure(signal);
      if (now() >= end) throw Error("A página demorou demasiado a carregar.");
      await wait(100, undefined, {signal});
    }
  }
  // Promise race for page navigation/JS evaluation with no unhandled rejection.
  async function deadline(promise, signal, ms = 15000) {
    let timer, handler;
    try {
      return await Promise.race([
        promise,
        new Promise((_, reject) => {
          timer = setTimeout(()=>reject(Error("A operação excedeu o tempo limite.")),ms);
          handler = () => reject(Error("Recolha interrompida."));
          if (signal.aborted) handler(); else signal.addEventListener("abort",handler,{once:true});
        })
      ]);
    } finally { clearTimeout(timer); if (handler) signal.removeEventListener("abort",handler); }
  }
  async function read(signal, key = selection) {
    let {wc} = ensure(signal);
    await settled(wc, signal);
    const before = ensure(signal);
    const doc = tab.documentId;
    const evaluated = await deadline(wc.executeJavaScriptInIsolatedWorld(1018,[{code:S.scriptFor(key)}]),signal);
    const raw = Array.isArray(evaluated) && evaluated.length === 1 ? evaluated[0] : evaluated;
    const after = ensure(signal);
    if (after.url !== before.url || tab.documentId !== doc) throw Error("A página mudou durante a leitura.");
    const result = S.normalizePage(raw, before.url);
    page = result; truncated ||= result.truncated;
    if (key && !result.selected) throw Error("A estrutura selecionada não foi encontrada nesta página.");
    if (!result.selected) { lastAdded = 0; status = "Nenhuma tabela ou lista visível encontrada."; publish(); return; }
    selection = result.selected;
    lastAdded = data.add(result);
    status = "Recolha concluída · " + lastAdded + " nova(s) linha(s).";
    publish();
  }
  async function follow(url, signal) {
    const before = ensure(signal);
    const target = S.nextURL(url, before.url);
    if (!target || !page?.next.some(n=>n.url===target)) throw Error("Escolha um link de próxima página detetado nesta origem.");
    autoNavigation = true;
    try {
      await deadline(before.wc.loadURL(target), signal, 16000);
      ensure(signal);
      await settled(before.wc, signal);
    } catch (error) {
      try { if (!before.wc.isDestroyed()) before.wc.stop(); } catch {}
      throw error;
    } finally { if (task?.signal === signal) autoNavigation = false; }
  }
  async function collect(op, payload, signal) {
    if (op === "inspect") {
      if (!tab) {
        const active = getTab();
        const url = active && !active.view.webContents.isDestroyed() && S.webURL(active.view.webContents.getURL());
        if (!url) throw Error("Abra uma página HTTP(S) antes de usar a ferramenta.");
        tab = active; origin = new URL(url).origin;
      }
      await read(signal);
      return;
    }
    ensure(signal);
    if (op === "select") {
      if (typeof payload?.key !== "string" || !page?.candidates.some(c=>c.key===payload.key)) throw Error("Tabela ou lista inválida.");
      // Explicitly requested by the user; changing structure starts a new dataset.
      selection = payload.key; data = S.createDataset(); truncated = false; rounds = 0;
      await read(signal);
      return;
    }
    if (op === "capture") { await read(signal); return; }
    if (!automation()) throw Error("Automação disponível apenas no perfil Padrão sem proxy obrigatório.");
    if (!["paginate","scroll"].includes(op) || !selection) throw Error("Selecione primeiro uma tabela ou lista.");
    const n = payload?.rounds, pause = payload?.delay;
    if (!Number.isInteger(n) || n < 1 || n > S.LIMITS.rounds ||
        !Number.isInteger(pause) || pause < 1 || pause > 10) throw Error("Use 1–10 etapas e 1–10 segundos.");
    let chosen = payload?.url;
    const visited = new Set([sameTab().url.split("#")[0]]);
    let idleRounds = 0;
    for (let i=0; i<n; i++) {
      const current = ensure(signal);
      if (data.snapshot().capped) { status = "Limite de recolha atingido."; break; }
      status = "Etapa " + (i+1) + " de " + n + "…"; publish();
      if (op === "paginate") {
        if (typeof chosen !== "string" || !page?.next.some(x=>x.url===chosen) || visited.has(chosen)) {
          status = "Terminou: próxima página ausente, ambígua ou já visitada."; break;
        }
        // Delay before each navigation; never send parallel requests.
        await wait(pause*1000, undefined, {signal});
        await follow(chosen, signal);
        const arrived = ensure(signal).url.split("#")[0];
        if (visited.has(arrived)) { status = "Terminou: a navegação voltou a uma página anterior."; break; }
        visited.add(arrived);
        // Give normal page rendering time to settle.
        await wait(300,undefined,{signal});
      } else {
        const beforeURL = current.url, doc = tab.documentId;
        await deadline(current.wc.executeJavaScriptInIsolatedWorld(1018,[{code:"window.scrollTo({top:Math.max(document.body?.scrollHeight || 0, document.documentElement.scrollHeight),left:0,behavior:\"instant\"}); true"}]),signal);
        await wait(pause*1000, undefined, {signal});
        if (ensure(signal).url !== beforeURL || tab.documentId !== doc) throw Error("A página mudou durante o scroll.");
      }
      await read(signal);
      rounds++;
      if (op === "paginate") {
        const preferred = page.next.filter(x=>x.preferred);
        chosen = preferred.length === 1 ? preferred[0].url : page.next.length === 1 ? page.next[0].url : "";
      } else {
        idleRounds = lastAdded === 0 ? idleRounds+1 : 0;
        if (idleRounds >= 2) { status = "Scroll terminado: duas etapas sem novas linhas."; break; }
      }
      publish();
    }
  }
  function allowedNavigation(wcId, target) {
    if (!isOpen() || !tab || !origin || tab.view.webContents.isDestroyed() || tab.view.webContents.id !== wcId) return true;
    const url = S.webURL(target);
    return !!url && new URL(url).origin === origin;
  }
  async function action(op, payload) {
    if (!isOpen() || !allowed()) return {ok:false,message:"Ferramenta indisponível neste perfil."};
    if (op === "stop") { abort(); return {ok:true,message:"A interromper…"}; }
    if (op === "state") return {ok:true,state:snapshot()};
    if (task) return {ok:false,message:"Aguarde ou interrompa a recolha."};
    if (op === "reset") { reset(); publish(); return {ok:true,message:"Dados descartados."}; }
    if (!["inspect","select","capture","paginate","scroll","export","copy"].includes(op))
      return {ok:false,message:"Operação desconhecida."};
    const controller = new AbortController();
    task = controller; started = now(); status = op === "export" ? "A preparar exportação…" : op === "copy" ? "A preparar cópia…" : "A ler a página…"; publish();
    try {
      if (op === "export" || op === "copy") {
        ensure(controller.signal);
        const exported = data.exportRows(payload?.columns);
        if (!exported.rows.length) throw Error("Sem linhas para exportar.");
        if (op === "copy") {
          copyText(S.csv(exported,"\t"));
          status = "Dados copiados para a área de transferência.";
        } else {
          const format = payload?.format;
          if (!["csv","xlsx","json"].includes(format)) throw Error("Formato de exportação inválido.");
          const output = format === "xlsx" ? S.xlsx(exported) : Buffer.from(format === "csv" ? S.csv(exported) : JSON.stringify(exported,null,2));
          const destination = await saveDialog(format);
          if (!destination) { status = "Exportação cancelada."; return {ok:true,message:status}; }
          ensure(controller.signal);
          await fs.writeFile(destination,output,{flag:"wx",mode:0o600});
          status = "Ficheiro " + format.toUpperCase() + " guardado.";
        }
      } else await collect(op,payload,controller.signal);
      return {ok:true,message:status};
    } catch (error) {
      if (task !== controller) return {ok:false,message:"Sessão encerrada."};
      status = controller.signal.aborted ? "Recolha interrompida." : error.code === "EEXIST" ? "O ficheiro já existe. Escolha um nome novo." : String(error.message || "Falha na recolha.").slice(0,220);
      return {ok:false,message:status};
    } finally {
      if (task === controller) { elapsed = Math.max(0,now()-started); task = null; autoNavigation = false; publish(); }
    }
  }
  return { action, reset, abort, allowedNavigation, snapshot };
}
module.exports = { createController };
