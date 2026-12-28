const AveSafety = require("./safety.js");
const AveSecrets = require("./secrets.js");
const AveCves = require("./cves.js");
const AveLinks = require("./linkgrabber.js");
const AveVuln = require("./vulnscan.js");
const Privacy = require("./privacy.js");
const Vault = require("./vault.js");
const Scraper = require("./scraper.js");
const { createController: createScraper } = require("./scraper-controller.js");
const { applicationMenu } = require("./app-menu");
let scraper;
const fs = require("node:fs/promises");
let workspace, extensions;
let warningOpen = false;
const {
  app,
  powerMonitor,
  BrowserWindow,
  WebContentsView,
  Menu,
  session,
  ipcMain,
  dialog,
} = require("electron");
const {
  address, profileFor, canRequest, localRules, builtInCount,
  web,
  tracker,
  ruleFor,
  idleStatus,
  target,
  external,
  strip,
  origin,
} = require("./policy");
const path = require("node:path");
const APP_ICON = path.join(__dirname, "assets", process.platform === "win32" ? "avebrowser.ico" : "avebrowser.png");
if (process.platform === "win32") app.setAppUserModelId("com.charyflux.avelite");
const AUTO_SCAN_MIN_INTERVAL = 4000;
const AUTO_SCAN_MUTATION_DELAY = 5000;
const AUTO_SCAN_CVE_INTERVAL = 20000;
const AUTO_OBSERVER_DELAY = 3000;
const AUTO_CONSOLE_PREFIX = "[AveBrowser] signal:";
let tor = process.argv.includes("--tor");
app.commandLine.appendSwitch("disable-quic");
app.commandLine.appendSwitch("disable-background-networking");
const activeSessions = new Set();
const sessionMeta = new WeakMap();
let cveAbort = new AbortController();
let cveClient = AveCves.createOfflineClient(null);
let offlineIndex = null;
let routeReport = { message: "Ainda não verificado", status: "idle" };
let networkBlocked = 0, privacyOperation = false;
function onlineCves() { return !offlineIndex && Privacy.allowsOnlineCves(settings.profile, tor); }
function cveAvailable() { return onlineCves() || !!offlineIndex; }
function resetCveClient() {
  cveAbort.abort();
  cveAbort = new AbortController();
  const ses = privateSession, signal = cveAbort.signal;
  cveClient = onlineCves() ? AveCves.createClient(p => Privacy.nvdRequest(ses, p, signal))
    : AveCves.createOfflineClient(offlineIndex);
}
function liveDocument(tab, id) {
  return !closing && !busy && tabs.includes(tab) && tab.documentId === id && !tab.view.webContents.isDestroyed();
}
function resetFindings() {
  scraper?.reset();
  scanQueue.clear(); scanCache.clear(); autoScanState.clear(); blockedDomains.clear();
  secretFindings.clear(); cveFindings.clear(); linkFindings.clear(); vulnFindings.clear();
  recentCvesCache = { items: [], fetchedAt: 0 }; phpCvesCache = { items: [], fetchedAt: 0 };
}
async function cleanSession(ses) {
  activeSessions.delete(ses);
  const outcomes = await Promise.allSettled(["closeAllConnections", "clearAuthCache", "clearCache", "clearStorageData", "clearHostResolverCache", "clearCodeCaches"].map(method => Promise.resolve().then(() => typeof ses[method] === "function" ? (method === "clearCodeCaches" ? ses[method]({}) : ses[method]()) : undefined)));
  return outcomes.every(x => x.status === "fulfilled");
}
const ask = new Set(),
  report = new Map();
let rules = [];
const settings = { profile: process.argv.includes("--amnesic") ? "amnesic" : "standard", minutes: process.argv.includes("--amnesic") ? 15 : 0, history: !tor && !process.argv.includes("--amnesic"), clean: true, notifyCves: true, notifyVuln: true };
let latched = false,
  warningSeconds = 0,
  idleError = false;
function tick() {
  if (closing || busy || privacyOperation || !settings.minutes) return;
  try {
    const next = idleStatus(
      settings.minutes,
      powerMonitor.getSystemIdleTime(),
      latched,
    );
    latched = next.latched;
    const changed = warningSeconds !== next.warning || idleError;
    warningSeconds = next.warning;
    idleError = false;
    if (next.reset) {
      void renew(true);
      return;
    }
    if (changed) render();
  } catch {
    settings.minutes = 0;
    idleError = true;
    warningSeconds = 0;
    render();
  }
}
let filtered = 0,
  cleaned = 0;
const secretFindings = new Map();
const cveFindings = new Map();
let recentCvesCache = { items: [], fetchedAt: 0 };
let phpCvesCache = { items: [], fetchedAt: 0 };
const linkFindings = new Map();
let blockedDomains = new Set();
const vulnFindings = new Map();
const scanCache = new Map();
let scanQueue = new Map();
let scanLoopRunning = false;
let autoScanState = new Map();
let documentSerial = 0;

function queueScan(tab, reason = "manual") {
  if (!tab || !tab.documentId || !liveDocument(tab, tab.documentId) || Privacy.hardened(settings.profile) || panel === "scraper") return;
  const id = tab.documentId;
  const entry = scanQueue.get(id) || { reasons: new Set(), lastQueued: 0 };
  entry.reasons.add(reason);
  entry.lastQueued = Date.now();
  entry.tab = tab;
  scanQueue.set(id, entry);
  updateAutoState(id, { pendingReasons: [...entry.reasons].join(", "), status: scanLoopRunning ? "queued" : "idle" });
  if (!scanLoopRunning) {
    scanLoopRunning = true;
    process.nextTick(runScanLoop);
  }
}

function cancelAutoState(tab) {
  if (!tab?.documentId) return;
  scanCache.delete(`${tab.documentId}-links`);
  scanCache.delete(`${tab.documentId}-vuln`);
  scanCache.delete(`${tab.documentId}-cve`);
  autoScanState.delete(tab.documentId);
  scanQueue.delete(tab.documentId);
  secretFindings.delete(tab.documentId); cveFindings.delete(tab.documentId); linkFindings.delete(tab.documentId); vulnFindings.delete(tab.documentId);
}

async function runScanLoop() {
  while (scanQueue.size) {
    const now = Date.now();
    const next = [...scanQueue.entries()].sort((a, b) => a[1].lastQueued - b[1].lastQueued)[0];
    if (!next) break;
    const [id, info] = next;
    scanQueue.delete(id);
    const tab = info.tab;
    if (!tab || !liveDocument(tab, id) || panel === "scraper") continue;
    updateAutoState(id, { status: "scanning", reason: [...info.reasons].join(", ") });
    const startedAt = Date.now();
    await Promise.allSettled([scanLinksTab(tab), scanVulnTab(tab), scanCveTab(tab)]);
    updateAutoState(id, { status: "idle", lastReason: [...info.reasons].join(", "), finishedAt: Date.now() });
    const elapsed = Date.now() - startedAt;
    if (elapsed < AUTO_SCAN_MIN_INTERVAL) {
      await new Promise((r) => setTimeout(r, AUTO_SCAN_MIN_INTERVAL - elapsed));
    }
  }
  scanLoopRunning = false;
}
function site(wc) {
  return wc && !wc.isDestroyed() ? origin(wc.getURL()) : "";
}
let panel = false,
  busy = false,
  generation = 0,
  denied = 0;
function injectAutoObserver(wc) {
  if (wc.isDestroyed()) return Promise.resolve();
  return wc.executeJavaScriptInIsolatedWorld(1006, [
    {
      code: `(function() {
        if (window.__aveObserver) return;
        let scriptCount = 0;
        let lastScan = 0;
        const obs = new MutationObserver((muts) => {
          const now = Date.now();
          if (now - lastScan < 5000) return;
          let added = 0;
          for (const m of muts) {
            if (m.type === 'childList') {
              added += m.addedNodes.length;
              for (const n of m.addedNodes) {
                if (n.nodeName === 'SCRIPT') scriptCount++;
              }
            }
          }
          if (added > 5 || scriptCount > 0) {
            lastScan = now;
            console.log('${AUTO_CONSOLE_PREFIX}mutation', added, scriptCount);
          }
        });
        obs.observe(document.documentElement, { childList: true, subtree: true });
        const wrapHistory = (fn) => function(...args) {
          const ret = fn.apply(this, args);
          console.log('${AUTO_CONSOLE_PREFIX}history', location.href);
          return ret;
        };
        history.pushState = wrapHistory(history.pushState);
        history.replaceState = wrapHistory(history.replaceState);
        window.__aveObserver = obs;
      })()`,
    },
  ]).catch(() => {});
}
function allowService(owner, destination) {
  const mode = tor ? "deny" : profileFor(settings.profile).services;
  if (mode === "deny") {
    dialog.showMessageBoxSync(owner, {
      message: "Serviço externo desativado neste perfil ou rota.",
      detail: "Para navegar, digite um endereço na barra.",
    });
    return false;
  }
  return mode === "allow" || dialog.showMessageBoxSync(owner, {
    type: "question", message: "Enviar dados para " + destination + "?",
    detail: "O site receberá os dados desta consulta ou navegação.",
    buttons: ["Cancelar", "Continuar"], defaultId: 0, cancelId: 0,
  }) === 1;
}
function createSession(profile = settings.profile, required = tor, persistent = false) {
  // "persistent" só é usado para a sessão de navegação COMPARTILHADA (perfis
  // Padrão/Privado/Restrito, sem Tor): o Electron recusa carregar extensões
  // numa sessão não-persistente ("Extensions cannot be loaded in a temporary
  // session"). A partição ainda não grava cache HTTP (cache: false) e é
  // zerada por completo (clearStorageData/clearCache/...) em cleanSession()
  // sempre que a sessão é descartada — renovar, trocar de perfil ou fechar o
  // navegador continuam sem deixar rastro, como nas sessões efêmeras normais.
  const fresh = session.fromPartition(
    (persistent ? "persist:ave-session-" : "ave-memory-") + ++generation,
    { cache: false },
  );
  if (persistent ? !fresh.isPersistent() : fresh.isPersistent())
    throw Error(persistent ? "Sessão deveria ser persistente" : "Sessão persistente");
  const meta = { ready: false, required, profile };
  sessionMeta.set(fresh, meta);
  activeSessions.add(fresh);
  // Partição persistente é reaproveitada em cada processo (nome determinístico):
  // zera qualquer resquício em disco de uma execução anterior ANTES de liberar
  // a sessão para uso, garantindo que reiniciar o AveBrowser continua sem deixar
  // rastro mesmo com a partição marcada como persistente para as extensões.
  meta.readyPromise = (persistent
    ? Promise.allSettled([
        fresh.clearStorageData(),
        fresh.clearCache(),
        fresh.clearAuthCache(),
        fresh.clearHostResolverCache(),
        fresh.closeAllConnections(),
      ])
    : Promise.resolve()
  ).then(() => fresh.setProxy(Privacy.proxyConfig(required))).then(() => {
    meta.ready = true;
    if (!closing && current && !current.view.webContents.isDestroyed() && current.view.webContents.session === fresh) render();
    return true;
  }, () => {
    if (!closing && current && !current.view.webContents.isDestroyed() && current.view.webContents.session === fresh) render();
    return false;
  });
  fresh.setSpellCheckerEnabled(false);

  fresh.setPermissionRequestHandler(async (wc, p, cb, d) => {
    const key = site(wc);
    const valid = () =>
      activeSessions.has(fresh) &&
      !closing &&
      !panel &&
      current?.view.webContents === wc &&
      site(wc) === key &&
      ask.has(key);
    let permit = false;
    if (
      valid() &&
      d.isMainFrame &&
      origin(d.requestingUrl) === key &&
      !required && canRequest(settings.profile, p)
    ) {
      try {
        const answer = await dialog.showMessageBox(win, {
          type: "question",
          message: key,
          detail:
            p === "media"
              ? "Permitir acesso à câmera ou ao microfone neste pedido?"
              : "Permitir acesso à localização neste pedido?",
          buttons: ["Negar", "Permitir uma vez"],
          cancelId: 0,
          defaultId: 0,
        });
        permit = answer.response === 1 && valid();
      } catch {}
    }
    cb(permit);
    if (!permit && activeSessions.has(fresh)) {
      denied++;
      render();
    }
  });
  fresh.setPermissionCheckHandler(() => false);
  fresh.on("will-download", (event, item) => {
    if (!activeSessions.has(fresh) || busy || closing || Privacy.hardened(profile) ||
        ((settings.profile !== "standard" || required) && dialog.showMessageBoxSync(win, {
          type: "warning", message: "Salvar um arquivo neste computador?",
          detail: "O arquivo permanece no disco mesmo após limpar a sessão.",
          buttons: ["Cancelar", "Escolher destino"], defaultId: 0, cancelId: 0,
        }) !== 1)) {
      event.preventDefault();
      return;
    }
    item.setSaveDialogOptions({
      title: "O arquivo ficará no disco após sair",
    });
  });
  fresh.webRequest.onBeforeRequest(async (d, cb) => {
    if (!activeSessions.has(fresh) || !meta.ready || busy || closing) return cb({ cancel: true });
    if (required && !(await Privacy.routeAllowed(fresh, true, d.url))) {
      networkBlocked++;
      routeReport = { message: "Rota não corresponde ao SOCKS5 obrigatório. Pedido bloqueado.", status: "blocked" };
      render();
      return cb({ cancel: true });
    }
    if (!activeSessions.has(fresh) || busy || closing) return cb({ cancel: true });
    if (d.resourceType === "mainFrame" && scraper && !scraper.allowedNavigation(d.webContentsId, d.url)) return cb({ cancel: true });
    if (
      d.resourceType === "mainFrame" &&
      d.method === "GET" &&
      web(d.url) &&
      !tracker(d.url, rules)
    ) {
      const next = target(d.url, settings.clean);
      if (next !== d.url) {
        if (activeSessions.has(fresh)) cleaned++;
        cb({ redirectURL: next });
        return;
      }
    }
    if (d.resourceType === "mainFrame") {
      const result = AveSafety.inspect(d.url);
      if (
        result &&
        d.url.startsWith("http:") &&
        !["GET", "HEAD"].includes(d.method)
      )
        result.flags.push(
          "Envio por HTTP sem criptografia. Cancele para proteger seus dados.",
        );
      if (result?.flags.length) {
        const tab = tabs.find((t) => t.view.webContents.id === d.webContentsId);
        if (!tab || closing || !activeSessions.has(fresh) || warningOpen)
          return cb({ cancel: true });
        warningOpen = true;
        dialog
          .showMessageBox(win, {
            type: "warning",
            title: "AveBrowser · Verifique o endereço",
            message: "Verifique o destino antes de continuar",
            detail:
              "Destino: " +
              result.host +
              "\n\n" +
              result.flags.join("\n") +
              "\n\nSe estiver em dúvida, cancele e abra o site pelo endereço oficial.",
            buttons: ["Cancelar navegação", "Continuar uma vez"],
            defaultId: 0,
            cancelId: 0,
            noLink: true,
          })
          .then(
            (answer) => answer.response === 1,
            () => false,
          )
          .then((allow) => {
            warningOpen = false;
            const active =
              !closing && !busy && activeSessions.has(fresh) && tabs.includes(tab);
            cb({ cancel: !allow || !active });
            if (!allow && active) {
              const previous = tab.view.webContents.getURL();
              tab.url = web(previous) ? previous : "";
              tab.error = "";
              if (!tab.url) tab.title = "Nova aba";
              if (tab === current) {
                layout();
                render(!tab.url);
              }
            }
          });
        return;
      }
    }
    const rule = ruleFor(d.url, rules);
    const cancel = !!rule;
    cb({ cancel });
    if (cancel && activeSessions.has(fresh)) {
      report.set(rule, (report.get(rule) || 0) + 1);
      count++;
      render();
    }
  });

  function protect(d, cb, field, name) {
    const headers = d[field] || {};
    const top =
      d.webContents && !d.webContents.isDestroyed()
        ? d.webContents.getURL()
        : "";
    if (!external(d.url, top, d.resourceType)) return cb({ [field]: headers });
    const result = strip(headers, name);
    cb({ [field]: result });
    if (
      activeSessions.has(fresh) &&
      Object.keys(headers).length !== Object.keys(result).length
    ) {
      filtered++;
      render();
    }
  }
  fresh.webRequest.onBeforeSendHeaders((d, cb) =>
    protect(d, cb, "requestHeaders", "cookie"),
  );
  fresh.webRequest.onHeadersReceived((d, cb) => {
    // Guarda os headers HTTP para deteccao de tecnologia (PHP, Apache, nginx, etc.)
    if (d.webContents && !d.webContents.isDestroyed() && d.resourceType === "mainFrame") {
      try {
        const url = d.webContents.getURL();
        const t = tabs.find((tb) => tb.view && tb.view.webContents === d.webContents);
        if (t) {
          const hdrs = {};
          for (const line of Object.keys(d.responseHeaders || {})) {
            hdrs[line] = d.responseHeaders[line].value || d.responseHeaders[line];
          }
          t.responseHeaders = hdrs;
        }
      } catch {}
    }
    protect(d, cb, "responseHeaders", "set-cookie");
  });
  return fresh;
}
async function renew(automatic = false, nextProfile = settings.profile, nextTor = tor) {
  if (busy || privacyOperation || (!panel && !automatic)) return;
  busy = true;
  scraper?.reset();
  render();
  cveAbort.abort();
  const old = [...activeSessions];
  activeSessions.clear();
  try {
    const devClean = await extensions.reset().then(() => true, () => false);
    workspace.reset();
    closeSources();
    for (const t of tabs.splice(0)) {
      win.contentView.removeChildView(t.view);
      t.view.webContents.close();
    }
    if (closing) { await Promise.all(old.map(cleanSession)); return; }
    if (settings.profile !== nextProfile) {
      settings.profile = nextProfile;
      settings.history = nextProfile === "standard";
      settings.clean = true;
      if (Privacy.hardened(nextProfile)) settings.minutes = 15;
    }
    tor = nextTor;
    if (tor) settings.history = false;
    current = null;
    offlineIndex = null;
    resetFindings();
    rules = []; ask.clear(); report.clear(); recent.length = 0; favorites.clear();
    count = denied = filtered = cleaned = warningSeconds = networkBlocked = 0;
    routeReport = { message: "Ainda não verificado", status: "idle" };
    privateSession = createSession(settings.profile, tor, true);
    await sessionMeta.get(privateSession).readyPromise;
    resetCveClient();
    const results = await Promise.all(old.map(cleanSession));
    if (closing) return;
    panel = false;
    busy = false;
    add();
    void extensions.ensure();
    if (!devClean || results.some(x => !x))
      dialog.showErrorBox("Limpeza parcial", "As sessões antigas foram desativadas. Feche o aplicativo se precisar descartar os dados residuais.");
  } catch {
    await Promise.allSettled(old.map(cleanSession));
    if (!closing) dialog.showErrorBox("Nova sessão indisponível", "Feche e reabra o navegador.");
  } finally {
    busy = false;
    if (!closing) render();
  }
}
let win,
  privateSession,
  current,
  serial = 0,
  count = 0,
  closing = false;
const tabs = [],
  favorites = new Set(),
  recent = [];
async function scanTab(t) {
  if (settings.profile !== "standard" || tor) return;
  if (!t || !t.view || t.view.webContents.isDestroyed()) return;
  const wc = t.view.webContents;
  const url = wc.getURL();
  const id = t.documentId;
  if (!id) return;
  try {
    const collected = await wc.executeJavaScriptInIsolatedWorld(1002, [
      {
        code: `(function() {
          const out = [];
          try { out.push({ text: document.documentElement.innerHTML.slice(0, 500000), source: 'html' }); } catch(e) {}
          try { if (document.body) out.push({ text: document.body.innerText.slice(0, 200000), source: 'text' }); } catch(e) {}
          document.querySelectorAll('script:not([src])').forEach((s, i) => {
            try { if (s.textContent) out.push({ text: s.textContent, source: 'inline-script-' + i }); } catch(e) {}
          });
          try { if (document.cookie) out.push({ text: document.cookie, source: 'cookie' }); } catch(e) {}
          try {
            for (let i = 0; i < localStorage.length; i++) {
              const k = localStorage.key(i);
              out.push({ text: k + '=' + localStorage.getItem(k), source: 'localStorage' });
            }
          } catch(e) {}
          try {
            for (let i = 0; i < sessionStorage.length; i++) {
              const k = sessionStorage.key(i);
              out.push({ text: k + '=' + sessionStorage.getItem(k), source: 'sessionStorage' });
            }
          } catch(e) {}
          try {
            const keys = ['token', 'key', 'secret', 'api', 'auth', 'pass', 'cred', 'jwt', 'bearer'];
            Object.keys(window).forEach((k) => {
              if (keys.some((w) => k.toLowerCase().includes(w))) {
                const v = window[k];
                if (typeof v === 'string' && v.length >= 8 && v.length <= 2000) {
                  out.push({ text: k + '=' + v, source: 'window.' + k });
                }
              }
            });
          } catch(e) {}
          return out;
        })()`,
      },
    ]);
    if (!liveDocument(t, id)) return;
    const findings = AveSecrets.scanSources(collected);
    const result = { url, findings, scannedAt: Date.now() };
    secretFindings.set(id, result);
    updateAutoState(id, { secretsAt: Date.now(), secretsCount: findings.length });
    if (current === t) render();
  } catch {
    if (!liveDocument(t, id)) return;
    secretFindings.set(id, { url, findings: [], scannedAt: Date.now() });
    updateAutoState(id, { secretsAt: Date.now(), secretsCount: 0 });
  }
}
function getSecrets(t) {
  if (!t) return { count: 0, critical: 0, high: 0, level: "green", items: [] };
  const entry = secretFindings.get(t.documentId);
  const items = entry?.findings || [];
  const critical = items.filter((f) => f.severity === "critical").length;
  const high = items.filter((f) => f.severity === "high").length;
  return {
    count: items.length,
    critical,
    high,
    level: AveSecrets.severityLevel(items),
    items: items.slice(0, 100),
  };
}
async function scanCveTab(t) {
  if (!t || !t.view || t.view.webContents.isDestroyed()) return;
  if (!cveAvailable() || !settings.notifyCves || Privacy.hardened(settings.profile)) return;
  const client = cveClient;
  const wc = t.view.webContents;
  const url = wc.getURL();
  if (!url || !url.startsWith("http")) return;
  const id = t.documentId;
  if (!id) return;
  const cacheKey = `${id}-cve`;
  const cached = scanCache.get(cacheKey);
  if (cached && cached.url === url && Date.now() - cached.scannedAt < AUTO_SCAN_CVE_INTERVAL) {
    cveFindings.set(id, cached.result);
    updateAutoState(id, { cveAt: cached.scannedAt, cveCount: cached.result.cves?.length || 0, cveReason: "cache" });
    return;
  }
  try {
    // Coleta HTML, scripts inline e informacoes adicionais para analise profunda.
    const [{ text, scripts, generator, baseHref, metaTags }] = await wc.executeJavaScriptInIsolatedWorld(1003, [
      {
        code: `(function() {
          const html = document.documentElement.outerHTML || '';
          const scripts = [];
          try {
            document.querySelectorAll('script:not([src])').forEach((s) => {
              if (s.textContent) scripts.push(s.textContent);
            });
          } catch {}
          const gen = (document.querySelector('meta[name="generator"]') || {}).content || '';
          const meta = {};
          try {
            document.querySelectorAll('meta').forEach((m) => {
              const n = m.getAttribute('name');
              const c = m.getAttribute('content');
              if (n && c) meta[n] = c;
            });
          } catch {}
          return {
            text: html.slice(0, 800000),
            scripts: scripts.join('\\n').slice(0, 200000),
            generator: gen,
            baseHref: document.baseURI,
            metaTags: JSON.stringify(meta),
          };
        })()`,
      },
    ]);
    // Headers HTTP capturados pelo onHeadersReceived (X-Powered-By, Server, etc.)
    const httpHeaders = t.responseHeaders || {};
    // Combinamos tudo: HTML + scripts inline + generator meta + meta tags + headers
    const combinedText = [
      text || "",
      scripts || "",
      generator ? '<meta name="generator" content="' + generator + '">' : "",
      metaTags || "",
      // Serializa headers em formato similar ao HTTP para deteccao
      Object.entries(httpHeaders).map(([k, v]) => k + ": " + v).join("\n"),
    ].join("\n");
    if (!liveDocument(t, id) || client !== cveClient) return;
    const result = await client.scanPage(combinedText, httpHeaders);
    if (!liveDocument(t, id) || client !== cveClient) return;
    const now = Date.now();
    const stored = { url, ...result, scannedAt: now };
    cveFindings.set(id, stored);
    scanCache.set(cacheKey, { url, result: stored, scannedAt: now });
    updateAutoState(id, { cveAt: now, cveCount: stored.cves?.length || 0, cveReason: "full" });
    if (result.cves && result.cves.length) cveNotify(url, result);
    if (current === t) render();
  } catch {
    if (!liveDocument(t, id) || client !== cveClient) return;
    cveFindings.set(id, { url, technologies: [], cves: [], grouped: [], scannedAt: Date.now() });
  }
}
function cveNotify(url, result) {
  if (!settings.notifyCves) return;
  if (!result.cves || !result.cves.length) return;
  const summary = AveCves.summarize(result.grouped);
  let host = url;
  try { host = new URL(url).host; } catch {}
  // Top CVEs agrupados por tecnologia (pega a mais grave de cada uma)
  const byTech = {};
  for (const g of result.grouped || []) {
    if (!g.cves.length) continue;
    byTech[g.name] = byTech[g.name] || { name: g.name, version: g.version, count: g.cves.length, top: g.cves[0] };
  }
  const techsAtRisk = Object.values(byTech);
  win.webContents.send("cve-alert", {
    url,
    host,
    count: summary.count,
    critical: summary.critical,
    high: summary.high,
    technologies: (result.technologies || []).slice(0, 6),
    techsAtRisk: techsAtRisk.slice(0, 4),
    top: result.cves.slice(0, 3),
  });
}
function getCves(t) {
  if (!t) return { count: 0, critical: 0, high: 0, level: "green", technologies: [], grouped: [] };
  const entry = cveFindings.get(t.documentId);
  const grouped = entry?.grouped || [];
  const summary = AveCves.summarize(grouped);
  return {
    count: summary.count,
    critical: summary.critical,
    high: summary.high,
    level: AveCves.severityLevel(entry?.cves || []),
    technologies: entry?.technologies || [],
    grouped: grouped.slice(0, 50),
  };
}
async function loadRecentCves() {
  if (!onlineCves() || busy || closing) return [];
  const client = cveClient;
  const now = Date.now();
  if (now - recentCvesCache.fetchedAt < 1000 * 60 * 60) return recentCvesCache.items;
  try {
    const items = await client.getRecentCves({ days: 30, limit: 20 });
    if (client !== cveClient || busy || closing) return [];
    recentCvesCache = { items, fetchedAt: now };
    if (panel === "cves" && current) render();
    return items;
  } catch {
    return recentCvesCache.items;
  }
}
async function loadPhpCves() {
  if (!onlineCves() || busy || closing) return [];
  const client = cveClient;
  const now = Date.now();
  if (now - phpCvesCache.fetchedAt < 1000 * 60 * 60) return phpCvesCache.items;
  try {
    const items = await client.getPhpCves({ limit: 20 });
    if (client !== cveClient || busy || closing) return [];
    phpCvesCache = { items, fetchedAt: now };
    if (panel === "cves" && current) render();
    return items;
  } catch {
    return phpCvesCache.items;
  }
}
async function scanVulnTab(t) {
  if (Privacy.hardened(settings.profile)) return;
  const client = cveClient;
  if (!t || !t.view || t.view.webContents.isDestroyed()) return;
  const wc = t.view.webContents;
  const url = wc.getURL();
  if (!url || !url.startsWith("http")) {
    vulnFindings.set(t.documentId, { url, scanInfo: { skipped: true }, scannedAt: Date.now() });
    return;
  }
  const id = t.documentId;
  if (!id) return;
  const cacheKey = `${id}-vuln`;
  const cached = scanCache.get(cacheKey);
  if (cached && cached.url === url && Date.now() - cached.scannedAt < AUTO_SCAN_CVE_INTERVAL) {
    vulnFindings.set(id, cached.result);
    updateAutoState(id, { vulnAt: cached.scannedAt, vulnScore: cached.result.riskScore || 0, vulnReason: "cache" });
    return;
  }
  try {
    const [{ text, scripts, generator, metaTags }] = await wc.executeJavaScriptInIsolatedWorld(1005, [
      {
        code: `(function() {
          const html = document.documentElement.outerHTML || '';
          const scripts = [];
          try {
            document.querySelectorAll('script:not([src])').forEach((s) => {
              if (s.textContent) scripts.push(s.textContent);
            });
          } catch {}
          const meta = {};
          try {
            document.querySelectorAll('meta').forEach((m) => {
              const n = m.getAttribute('name'); const c = m.getAttribute('content');
              if (n && c) meta[n] = c;
            });
          } catch {}
          return {
            text: html.slice(0, 800000),
            scripts: scripts.join('\\n').slice(0, 200000),
            generator: (document.querySelector('meta[name="generator"]') || {}).content || '',
            metaTags: JSON.stringify(meta),
          };
        })()`,
      },
    ]);
    // Combina headers do webRequest com os da session atual (caso webRequest nao tenha disparado).
    let httpHeaders = { ...(t.responseHeaders || {}) };
    // Fallback: tenta via session se webRequest nao capturou.
    if (Object.keys(httpHeaders).length < 3) {
      try {
        const ses = wc.session;
        if (ses) {
          // Usa o cookies API da session para inferir headers basicos.
          const cookies = await ses.cookies.get({ url });
          const cookieHeader = cookies.map((c) => c.name + "=" + c.value).join("; ");
          if (cookieHeader) httpHeaders["Cookie"] = cookieHeader;
        }
      } catch {}
    }
    const combinedText = [
      text || "",
      scripts || "",
      generator ? '<meta name="generator" content="' + generator + '">' : "",
      metaTags || "",
      Object.entries(httpHeaders).map(([k, v]) => k + ": " + v).join("\n"),
    ].join("\n");
    // 1. Detectar CVEs
    if (!liveDocument(t, id) || client !== cveClient) return;
    const cveResult = cveAvailable()
      ? await client.scanPage(combinedText, httpHeaders)
      : { technologies: AveCves.detectTechnologies(combinedText, httpHeaders), cves: [], grouped: [], scanInfo: { skipped: "profile" } };
    if (!liveDocument(t, id) || client !== cveClient) return;
    // 2. Verificar EOL
    const eolFindings = [];
    for (const tech of cveResult.technologies || []) {
      const eol = AveVuln.isEOL(tech.vendor, tech.version);
      if (eol) {
        eolFindings.push({ technology: tech.name, ...eol });
      }
    }
    // 3. Detectar secrets no HTML + scripts
    const secretsFound = AveVuln.scanSecretsInText(combinedText);
    // 4. Analisar headers de segurança HTTP
    const headerIssues = AveVuln.analyzeSecurityHeaders(httpHeaders);
    // 5. Detectar indicadores expostos no HTML
    const exposedIndicators = AveVuln.detectExposedIndicators(combinedText);
    // 6. Analisar query string da URL atual
    const queryFindings = AveVuln.analyzeQueryString(url);
    // 7. Score consolidado
    const riskScore = AveVuln.calcRiskScore([
      ...secretsFound,
      ...eolFindings.map((e) => ({ severity: e.severity, count: 1 })),
      ...headerIssues,
      ...exposedIndicators,
      ...queryFindings,
    ]);
    const result = {
      url,
      technologies: cveResult.technologies || [],
      cves: cveResult.cves || [],
      grouped: cveResult.grouped || [],
      eolFindings,
      secrets: secretsFound,
      headerIssues,
      exposedIndicators,
      queryFindings,
      riskScore,
      scannedAt: Date.now(),
    };
    vulnFindings.set(id, result);
    const now = Date.now();
    scanCache.set(cacheKey, { url, result, scannedAt: now });
    updateAutoState(id, { vulnAt: now, vulnScore: result.riskScore || 0, vulnReason: "full" });
    // Notifica se tem qualquer problema crítico/alto
    const hasCritical = secretsFound.some((s) => s.severity === "critical") ||
      eolFindings.some((e) => e.severity === "critical") ||
      cveResult.cves?.some((c) => c.severity === "critical");
    if (hasCritical && settings.notifyCves) {
      vulnNotify(url, result);
    }
    if (current === t) render();
  } catch {
    if (!liveDocument(t, id) || client !== cveClient) return;
    vulnFindings.set(id, { url, technologies: [], cves: [], grouped: [], eolFindings: [], secrets: [], headerIssues: [], exposedIndicators: [], queryFindings: [], riskScore: 0, scannedAt: Date.now() });
  }
}
function vulnNotify(url, result) {
  if (!settings.notifyVuln) return;
  let host = url;
  try { host = new URL(url).host; } catch {}
  const summary = {
    secrets: result.secrets?.filter((s) => s.severity === "critical" || s.severity === "high") || [],
    eol: result.eolFindings?.filter((e) => e.severity === "critical" || e.severity === "high") || [],
    cves: result.cves?.filter((c) => c.severity === "critical") || [],
  };
  const total = summary.secrets.length + summary.eol.length + summary.cves.length;
  if (!total) return;
  win.webContents.send("vuln-alert", {
    url, host, total,
    secrets: summary.secrets.slice(0, 3),
    eol: summary.eol.slice(0, 3),
    cves: summary.cves.slice(0, 3),
  });
}
function getVuln(t) {
  if (!t) return { score: 0, secrets: [], eol: [], headerIssues: [], exposed: [], query: [], cves: [], technologies: [] };
  const e = vulnFindings.get(t.documentId) || {};
  return {
    score: e.riskScore || 0,
    secrets: e.secrets || [],
    eol: e.eolFindings || [],
    headerIssues: e.headerIssues || [],
    exposed: e.exposedIndicators || [],
    query: e.queryFindings || [],
    cves: e.cves || [],
    technologies: e.technologies || [],
  };
}
async function scanLinksTab(t) {
  if (Privacy.hardened(settings.profile)) return;
  if (!t || !t.view || t.view.webContents.isDestroyed()) return;
  const wc = t.view.webContents;
  const url = wc.getURL();
  if (!url || !url.startsWith("http")) {
    linkFindings.set(t.documentId, { url, html: "", links: [], scannedAt: Date.now() });
    return;
  }
  const id = t.documentId;
  if (!id) return;
  const cacheKey = `${id}-links`;
  const cached = scanCache.get(cacheKey);
  const htmlSnapshot = await wc.executeJavaScriptInIsolatedWorld(1007, [
    { code: "document.documentElement.outerHTML.slice(0, 200000);" },
  ]).catch(() => "");
  if (!liveDocument(t, id)) return;
  const htmlHash = typeof htmlSnapshot === "string" ? htmlSnapshot.length : 0;
  if (cached && cached.url === url && cached.hash === htmlHash && Date.now() - cached.scannedAt < AUTO_SCAN_MIN_INTERVAL) {
    linkFindings.set(id, cached.result);
    updateAutoState(id, { linksAt: cached.scannedAt, linksCount: cached.result.links?.length || 0, linksReason: "cache" });
    return;
  }
  try {
    // Coleta HTML completa incluindo iframe contents e shadow DOM quando possível.
    const [{ html, location, baseURI, iframes }] = await wc.executeJavaScriptInIsolatedWorld(1004, [
      {
        code: `(function() {
          // Coleta HTML completa
          const main = document.documentElement.outerHTML || '';
          // Coleta HTML dos iframes (mesma origem)
          let iframesHtml = '';
          const iframes = [];
          try {
            document.querySelectorAll('iframe').forEach((f, i) => {
              if (i < 10) {
                try {
                  const doc = f.contentDocument || (f.contentWindow && f.contentWindow.document);
                  if (doc) {
                    const fhtml = doc.documentElement.outerHTML || '';
                    iframesHtml += fhtml;
                    iframes.push(f.src || '');
                  }
                } catch (e) {}
              }
            });
          } catch {}
          return {
            html: (main + iframesHtml).slice(0, 800000),
            location: location.href,
            baseURI: document.baseURI,
            iframes,
          };
        })()`,
      },
    ]);
    if (!liveDocument(t, id)) return;
    const links = AveLinks.extractLinks({ html, location, baseURI });
    const result = { url, html, links, iframes: iframes || [], scannedAt: Date.now() };
    linkFindings.set(id, result);
    const now = Date.now();
    scanCache.set(cacheKey, { url, result, hash: htmlHash, scannedAt: now });
    updateAutoState(id, { linksAt: now, linksCount: result.links.length, linksReason: "full" });
    if (current === t) render();
  } catch {
    if (!liveDocument(t, id)) return;
    linkFindings.set(id, { url, html: "", links: [], iframes: [], scannedAt: Date.now() });
  }
}
function getLinks(t) {
  if (!t) return { count: 0, all: 0, groups: [], subdomains: [], stats: null, items: [], blocked: [...blockedDomains] };
  const entry = linkFindings.get(t.documentId);
  const all = entry?.links || [];
  const currentHost = (() => { try { return new URL(entry?.url || "").host; } catch { return ""; } })();
  const filtered = AveLinks.filterLinks(all, [...blockedDomains], {
    keepForms: false,
    keepResources: false,
    onlyExternal: false,
    currentHost,
  });
  const groups = AveLinks.groupByHost(filtered);
  const subdomains = AveLinks.extractSubdomains(filtered);
  const stats = AveLinks.stats(filtered, currentHost);
  return {
    count: filtered.length,
    all: all.length,
    groups,
    subdomains,
    stats,
    items: filtered.slice(0, 500),
    blocked: [...blockedDomains],
  };
}
function setBlockedDomain(domain, add) {
  domain = String(domain || "").toLowerCase().trim();
  if (!domain) return;
  if (add) blockedDomains.add(domain);
  else blockedDomains.delete(domain);
  if (panel === "links") render();
}
function clearBlockedDomains() {
  blockedDomains.clear();
  if (panel === "links") render();
}
function protection(t) {
  const wc = t.view.webContents;
  const check =
    !t.error &&
    t.url &&
    !wc.isLoadingMainFrame() &&
    wc.getURL() === t.url &&
    AveSafety.inspect(t.url);
  if (!check)
    return {
      level: "gray",
      host: "",
      flags: ["Abra uma página e aguarde o carregamento."],
    };
  const { host, flags } = check;
  const severe = flags.some((f) => /Grafia|outro domínio|antes de @/.test(f));
  if (t.url.startsWith("http:")) flags.push("Conexão HTTP sem criptografia.");
  if (t.formRisk === true)
    flags.push("Há formulário com destino HTTP. Evite enviar dados.");
  if (t.formRisk == null)
    flags.push("Verificação de formulários indisponível ou em andamento.");
  return {
    host,
    flags,
    level:
      severe || t.formRisk === true ? "red" : flags.length ? "yellow" : "green",
  };
}
function updateAutoState(id, info) {
  if (closing || busy || !tabs.some(t => t.documentId === id)) return;
  const prev = autoScanState.get(id) || {};
  const next = { ...prev, ...info };
  autoScanState.set(id, next);
  if (current?.documentId === id) render();
}
function render(focus = false) {
  if (closing || !current) return;
  const h = current.view.webContents.navigationHistory;
  const autoInfo = autoScanState.get(current.documentId) || {};
  win.webContents.send("state", {
    tabs: tabs.map((t) => ({ id: t.id, title: t.title })),
    id: current.id,
    url: current.url,
    error: current.error,
    back: h.canGoBack(),
    forward: h.canGoForward(),
    star: favorites.has(current.url),
    count,
    panel,
    scope: workspace.status(),
    risk: protection(current),
    secrets: getSecrets(current),
    cves: getCves(current),
    recentCves: recentCvesCache.items,
    phpCves: phpCvesCache.items,
    links: getLinks(current),
    vuln: getVuln(current),
    settings,
    profile: profileFor(settings.profile),
    builtInCount,
    localRules: panel === "privacy" ? rules : [],
    warningSeconds,
    idleError,
    report: panel ? [...report].sort((a, b) => b[1] - a[1]) : [],
    exceptions: panel ? [...ask].sort() : [],
    busy,
    denied,
    filtered,
    cleaned,
    site: site(current.view.webContents),
    asking: ask.has(site(current.view.webContents)),
    visits: recent.length,
    saved: favorites.size,
    tor,
    privacy: {
      required: tor, report: routeReport, networkBlocked, operation: privacyOperation,
      isolated: Privacy.isolated(settings.profile, tor), hardened: Privacy.hardened(settings.profile),
      onlineCves: onlineCves(), offlineCount: offlineIndex?.count || 0,
      offlineLoaded: !!offlineIndex, cveAvailable: cveAvailable(),
      ready: !!sessionMeta.get(current.view.webContents.session)?.ready,
      webrtc: current.view.webContents.getWebRTCIPHandlingPolicy?.() || "não consultado"
    },
    scraperEnabled: Scraper.canUse(settings.profile, tor),
    focus,
    autoStats: autoInfo,
    extensionsBar: extensions
      ? extensions.toolbar(current.view.webContents.id)
      : [],
  });
}
function layout() {
  if (!current) return;
  const [width, height] = win.getContentSize();
  // Keep the active document laid out and running while the scraper modal is open.
  // Move its view outside the visible window instead of hiding Chromium, which
  // otherwise suppresses scroll events and lazy-load updates.
  const collecting = panel === "scraper" && !!current.url && !current.error;
  current.view.setBounds({
    x: collecting ? -width - 1 : 0,
    y: 104,
    width,
    height: Math.max(0, height - 104),
  });
  current.view.setVisible(Boolean((!panel || collecting) && current.url && !current.error));
}
function select(t) {
  if (!t) return;
  current?.view.setVisible(false);
  current = t;
  if (!t.url) win.webContents.focus();
  layout();
  render(!t.url);
}
const { clipboard } = require("electron");
const sources = new Set();
function closeSources() {
  for (const w of sources) w.destroy();
}
function source(url) {
  if (!web(url) || Privacy.hardened(settings.profile)) return;
  const child = new BrowserWindow({
    icon: APP_ICON,
    parent: win,
    width: 960,
    height: 700,
    autoHideMenuBar: true,
    title: "Código-fonte",
    webPreferences: {
      session: current.view.webContents.session,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      javascript: false,
      spellcheck: false,
      devTools: false,
    },
  });
  sources.add(child);
  child.once("closed", () => sources.delete(child));
  const wc = child.webContents;
  wc.setWindowOpenHandler(() => ({ action: "deny" }));
  wc.on("will-navigate", (e) => e.preventDefault());
  wc.on("will-redirect", (e) => e.preventDefault());
  context(child, wc);
  wc.loadURL("view-source:" + url).catch(() => {
    if (!child.isDestroyed()) {
      child.destroy();
      dialog.showErrorBox(
        "Código-fonte",
        "Não foi possível exibir o código desta página.",
      );
    }
  });
}
function context(owner, wc, tab) {
  wc.on("context-menu", (event, p) => {
    event.preventDefault();
    const frame = p.frame;
    const url = wc.getURL();
    const valid = () =>
      !busy &&
      !closing &&
      !owner.isDestroyed() &&
      !wc.isDestroyed() &&
      wc.getURL() === url &&
      (!tab || (current === tab && !panel && !tab.error)) &&
      (!frame || !frame.detached);
    if (!valid()) return;
    const items = [];
    function item(label, fn, enabled = true, accelerator) {
      items.push({
        label,
        enabled,
        accelerator,
        registerAccelerator: false,
        click: () => {
          if (valid()) fn();
        },
      });
    }
    function sep() {
      if (items.length && items.at(-1).type !== "separator")
        items.push({ type: "separator" });
    }
    if (tab) {
      const h = wc.navigationHistory;
      item("←  Voltar", () => run("back"), h.canGoBack());
      item("→  Avançar", () => run("forward"), h.canGoForward());
      item("↻  Recarregar", () => run("reload"), true, "CmdOrCtrl+R");
      sep();
      if (web(p.linkURL)) {
        item("Abrir link em nova aba", () => {
          add();
          navigate(p.linkURL);
        });
        item("Copiar endereço do link", () => clipboard.writeText(p.linkURL));
        sep();
      }
      if (p.mediaType === "image" && p.hasImageContents) {
        item("Copiar imagem", () => wc.copyImageAt(p.x, p.y));
        if (web(p.srcURL)) {
          item("Copiar endereço da imagem", () =>
            clipboard.writeText(p.srcURL),
          );
          item("Salvar imagem como…", () => wc.downloadURL(p.srcURL));
        }
        sep();
      }
    }
    const e = p.editFlags;
    if (p.isEditable) {
      item("Desfazer", () => wc.undo(), e.canUndo, "CmdOrCtrl+Z");
      item("Refazer", () => wc.redo(), e.canRedo, "CmdOrCtrl+Shift+Z");
      sep();
      item("Recortar", () => wc.cut(), e.canCut, "CmdOrCtrl+X");
    }
    item("Copiar", () => wc.copy(), e.canCopy, "CmdOrCtrl+C");
    if (p.isEditable)
      item("Colar", () => wc.paste(), e.canPaste, "CmdOrCtrl+V");
    item(
      "Selecionar tudo",
      () => wc.selectAll(),
      e.canSelectAll,
      "CmdOrCtrl+A",
    );
    if (tab && web(url)) {
      sep();
      if (!Privacy.hardened(settings.profile)) item("Imprimir…", () => wc.print({ silent: false }), true, "CmdOrCtrl+P");
      item(
        "Ver código-fonte da página",
        () => source(url),
        true,
        "CmdOrCtrl+U",
      );
      if (!tor && !Privacy.hardened(settings.profile)) item("Inspecionar", () => wc.inspectElement(p.x, p.y));
    }
    Menu.buildFromTemplate(items).popup({ window: owner });
  });
}
function keys(wc) {
  wc.on("before-input-event", (e, k) => {
    if (k.type !== "keyDown" || !(k.control || k.meta) || k.alt) return;
    if (
      !panel &&
      !busy &&
      current?.url &&
      !current.error &&
      ["p", "u"].includes(k.key.toLowerCase())
    ) {
      e.preventDefault();
      const page = current.view.webContents;
      if (k.key.toLowerCase() === "p") { if (!Privacy.hardened(settings.profile)) page.print({ silent: false }); }
      else source(page.getURL());
      return;
    }
    if (k.shift && k.key.toLowerCase() === "k") {
      e.preventDefault();
      run("workspace");
      return;
    }
    const command = {
      l: "focus",
      t: "new",
      w: "close",
      r: "reload",
      d: "star",
      h: "history",
    }[k.key.toLowerCase()];
    if (command) {
      e.preventDefault();
      run(command);
    }
  });
}
function add() {
  const tabSession = Privacy.isolated(settings.profile, tor) ? createSession() : privateSession;
  const view = new WebContentsView({
    webPreferences: {
      session: tabSession,
      ...Privacy.sensitivePrefs(settings.profile, tor),
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      disableDialogs: true,
    },
  });
  const t = { id: ++serial, view, url: "", title: "Nova aba", error: "", responseHeaders: {} };
  tabs.push(t);
  win.contentView.addChildView(view);
  const wc = view.webContents;
  if (tor || Privacy.hardened(settings.profile)) wc.setWebRTCIPHandlingPolicy("disable_non_proxied_udp");
  keys(wc);
  context(win, wc, t);
  wc.setWindowOpenHandler(({ url }) => {
    if (web(url) && !closing && !panel && tabs.includes(t)) {
      add();
      navigate(url);
    }
    return { action: "deny" };
  });
  for (const event of ["will-navigate", "will-redirect"])
    wc.on(event, (e, url) => {
      if (!web(url) || (scraper && !scraper.allowedNavigation(wc.id, url))) e.preventDefault();
    });
  function update(url) {
    if (!tabs.includes(t)) return;
    if (!web(url)) return;
    t.url = url;
    t.title = new URL(url).hostname;
    t.error = "";
    if (settings.history && recent[0] !== url) {
      recent.unshift(url);
      recent.length = Math.min(100, recent.length);
    }
    if (current === t) layout();
    render();
  }
  wc.on("did-navigate", (_, url) => {
    t.formRisk = null;
    const oldId = t.documentId;
    t.documentId = ++documentSerial;
    if (oldId) cancelAutoState({ documentId: oldId });
    update(url);
  });
  wc.on("did-start-loading", () => {
    if (current === t) render();
  });
  wc.on("did-stop-loading", () => {
    if (current === t) render();
    queueScan(t, "stop-loading");
  });
  wc.on("dom-ready", async () => {
    const id = t.documentId;
    if (!id || Privacy.hardened(settings.profile) || panel === "scraper") return;
    const [risk] = await Promise.all([
      wc.executeJavaScriptInIsolatedWorld(1001, [
        {
          code: "Array.prototype.some.call(document.forms,f=>new URL(f.getAttribute('action')||location.href,document.baseURI).protocol==='http:')",
        },
      ]).catch(() => null),
      scanTab(t),
    ]);
    queueScan(t, "dom-ready");
    if (t.documentId === id && tabs.includes(t)) {
      t.formRisk = risk;
      if (current === t) render();
    }
    await injectAutoObserver(wc);
  });
  wc.on("did-navigate-in-page", (_, url, main) => {
    if (!main) return;
    update(url);
    queueScan(t, "history");
  });
  wc.on("console-message", (event, level, message) => {
    message = typeof message === "string" ? message : event?.message;
    try {
      if (Privacy.hardened(settings.profile)) return;
      if (!message.startsWith(AUTO_CONSOLE_PREFIX)) return;
      const parts = message.replace(AUTO_CONSOLE_PREFIX, "").trim().split(/\s+/);
      const type = parts.shift();
      if (type === "mutation") {
        queueScan(t, "mutation");
      } else if (type === "history") {
        queueScan(t, "history");
      }
    } catch {}
  });
  wc.on("page-title-updated", (_, title) => {
    t.title = title.slice(0, 70);
    render();
  });
  wc.on("did-fail-load", (_, code, desc, url, main) => {
    if (!closing && main && code !== -3) {
      t.error = tor
        ? "Falha na conexão. Verifique o serviço Tor local."
        : "Não foi possível abrir esta página.";
      if (current === t) {
        layout();
        render();
      }
    }
  });
  select(t);
}
function navigate(url) {
  if (!web(url)) return;
  current.url = url;
  current.error = "";
  layout();
  render();
  const tab = current, wc = tab.view.webContents;
  const token = (tab.navigationToken || 0) + 1;
  tab.navigationToken = token;
  sessionMeta.get(wc.session).readyPromise.then(ready => {
    if (!tabs.includes(tab) || wc.isDestroyed() || tab.navigationToken !== token || busy || closing) return;
    if (!ready) {
      tab.error = "Não foi possível configurar a rede. Navegação bloqueada.";
      if (current === tab) { layout(); render(); }
      return;
    }
    wc.loadURL(url).catch(() => {});
  });
}
async function checkRoute() {
  if (privacyOperation || busy || closing || !current) return;
  privacyOperation = true;
  const ses = current.view.webContents.session;
  routeReport = { message: "A verificar a configuração…", status: "checking" };
  render();
  try {
    if (!sessionMeta.get(ses)?.ready) throw Error("Rede não configurada.");
    if (!tor) {
      routeReport = { message: "Rede do sistema. Nenhum IP externo consultado; DNS/WebRTC externos não testados.", status: "idle" };
      return;
    }
    const result = await Privacy.inspectRoutes(ses, true);
    if (!result.ok) throw Error("Uma ou mais rotas não usam o proxy exigido.");
    if (!(await Privacy.routeAllowed(ses, true, Privacy.TOR_CHECK))) throw Error("Rota do teste recusada.");
    // Explicit user action only; do not retain or show the returned external IP.
    const response = await ses.fetch(Privacy.TOR_CHECK, {
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(12000)
    });
    const data = await Privacy.boundedJSON(response, 64 * 1024);
    routeReport = data.IsTor === true
      ? { message: "O serviço Tor confirmou esta consulta. Não verifica todo o tráfego, DNS ou fingerprinting.", status: "checked" }
      : { message: "Proxy configurado, mas o serviço não identificou a saída como Tor.", status: "warning" };
  } catch {
    routeReport = { message: "Teste falhou ou a rota não corresponde. Verifique o serviço local; não há garantia de anonimato.", status: "blocked" };
  } finally {
    privacyOperation = false;
    if (!closing) render();
  }
}
async function boundedFile(file, limit) {
  const handle = await fs.open(file, "r");
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > limit) throw Error("Ficheiro inválido ou demasiado grande.");
    const buffer = Buffer.alloc(stat.size + 1);
    let total = 0;
    while (total < buffer.length) {
      const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
      if (!bytesRead) break;
      total += bytesRead;
    }
    if (total !== stat.size) throw Error("O ficheiro mudou durante a leitura.");
    return buffer.subarray(0, total);
  } finally { await handle.close(); }
}
function installPrivacyIPC() {
  ipcMain.handle("privacy-action", async (e, op, password) => {
    if (closing || busy || privacyOperation || panel !== "privacy" ||
        e.sender !== win.webContents || e.senderFrame !== win.webContents.mainFrame)
      return { ok: false, message: "Ação indisponível." };
    if (!["importCves", "clearCves", "encrypt", "decrypt"].includes(op))
      return { ok: false, message: "Operação desconhecida." };
    privacyOperation = true;
    render();
    let data, output;
    try {
      if (op === "importCves") {
        const picked = await dialog.showOpenDialog(win, { properties: ["openFile"], filters: [{ name: "NVD JSON 2.0", extensions: ["json"] }] });
        if (picked.canceled || closing) return { ok: false, message: "Cancelado." };
        data = await boundedFile(picked.filePaths[0], 24 * 1024 * 1024);
        const index = AveCves.normalizeLocal(JSON.parse(data.toString("utf8")));
        if (!index.count) return { ok: false, message: "Nenhuma correspondência exata de CPE encontrada neste ficheiro." };
        offlineIndex = index;
        resetCveClient();
        cveFindings.clear(); vulnFindings.clear(); scanCache.clear();
        queueScan(current, "offline-import");
        return { ok: true, message: "Importação concluída: " + index.count + " CVEs com CPE exato; apenas em memória." };
      }
      if (op === "clearCves") {
        offlineIndex = null; resetCveClient();
        cveFindings.clear(); vulnFindings.clear(); scanCache.clear();
        return { ok: true, message: "Índice local removido." };
      }
      if (!Vault.passwordOK(password)) return { ok: false, message: "Use pelo menos 12 caracteres e até 1024 bytes." };
      const encrypt = op === "encrypt";
      const chosen = await dialog.showOpenDialog(win, {
        properties: ["openFile"],
        ...(encrypt ? {} : { filters: [{ name: "Cofre Ave", extensions: ["avevault"] }] })
      });
      if (chosen.canceled || closing) return { ok: false, message: "Cancelado." };
      data = await boundedFile(chosen.filePaths[0], Vault.LIMIT + (encrypt ? 0 : 128));
      output = await (encrypt ? Vault.seal(data, password) : Vault.unseal(data, password));
      if (closing) return { ok: false, message: "Cancelado." };
      const chosenOut = await dialog.showSaveDialog(win, {
        title: encrypt ? "Guardar cofre encriptado (original permanece)" : "Exportar cópia desencriptada (permanece no disco)",
        defaultPath: encrypt ? "documento.avevault" : "ficheiro-recuperado",
        ...(encrypt ? { filters: [{ name: "Cofre Ave", extensions: ["avevault"] }] } : {})
      });
      if (chosenOut.canceled || !chosenOut.filePath || closing) return { ok: false, message: "Cancelado." };
      // Never replace an existing file, even if a save dialog offers to do so.
      await fs.writeFile(chosenOut.filePath, output, { flag: "wx", mode: 0o600 });
      return { ok: true, message: encrypt ? "Cofre criado. O original não foi apagado." : "Cópia recuperada. O ficheiro está desencriptado no disco." };
    } catch (error) {
      return { ok: false, message: error.code === "EEXIST" ? "O destino já existe. Escolha um novo nome." :
        op === "importCves" ? "JSON inválido ou demasiado grande. Use o formato NVD 2.0." :
        op === "decrypt" ? "Não foi possível abrir o cofre. Verifique a palavra-passe e o formato." :
        "Operação falhou. Verifique permissões, formato e tamanho." };
    } finally {
      data?.fill(0); output?.fill(0);
      privacyOperation = false;
      if (!closing) render();
    }
  });
}

function run(action, value) {
  if (closing || !current || privacyOperation) return;
  const wc = current.view.webContents,
    h = wc.navigationHistory;
  if (
    busy ||
    (panel &&
      ![
        "dismiss",
        "reputation",
        "renew",
        "exit",
        "permission",
        "settings", "profile", "rules", "routeMode", "checkRoute",
        "revoke",
      ].includes(action))
  )
    return;
  switch (action) {
    case "routeMode": {
      if (panel !== "privacy" || typeof value !== "boolean" || tor === value || privacyOperation) return;
      if (dialog.showMessageBoxSync(win, {
        type: "warning", message: value ? "Exigir proxy SOCKS5 local?" : "Voltar à rede do sistema?",
        detail: value ? "Requer um proxy em 127.0.0.1:9050 já em execução. Fecha a sessão. Não equivale ao Tor Browser nem protege todo o sistema." : "Fecha a sessão e permite navegação pela rede normal.", 
        buttons: ["Cancelar", "Trocar rota"], defaultId: 0, cancelId: 0
      }) === 1) void renew(false, settings.profile, value);
      else render();
      break;
    }
    case "checkRoute":
      if (panel === "privacy") void checkRoute();
      break;
    case "profile": {
      const next = profileFor(value);
      if (panel !== "privacy" || !next || value === settings.profile) return;
      if (dialog.showMessageBoxSync(win, {
        type: "warning", message: "Iniciar sessão no perfil " + next.label + "?",
        detail: "Isso fecha abas, Workspace e extensões. Histórico, favoritos, regras extras e trabalhos não salvos serão descartados.",
        buttons: ["Cancelar", "Fechar e trocar"], cancelId: 0, defaultId: 0,
      }) === 1) void renew(false, value);
      else render();
      break;
    }
    case "rules": {
      if (panel !== "privacy") return;
      const parsed = localRules(value);
      if (!parsed) {
        dialog.showErrorBox("Lista inválida", "Use até 300 domínios sem protocolo, curingas ou caminhos.");
        return;
      }
      rules = parsed;
      render();
      break;
    }
    case "blockDomain":
      if (typeof value === "string") setBlockedDomain(value, true);
      break;
    case "unblockDomain":
      if (typeof value === "string") setBlockedDomain(value, false);
      break;
    case "clearBlocked":
      clearBlockedDomains();
      break;
    case "copyLinks": {
      const links = getLinks(current);
      clipboard.writeText(AveLinks.asText(links.items));
      break;
    }
    case "settings": {
      if (!panel || !value) return;
      if ([0, 5, 15, 30, 60].includes(value.minutes)) {
        settings.minutes = value.minutes;
        latched = false;
        warningSeconds = 0;
        idleError = false;
      }
      if (!["strict", "amnesic"].includes(settings.profile) && !tor && typeof value.history === "boolean") {
        settings.history = value.history;
        if (!settings.history) recent.length = 0;
      }
      if (!["strict", "amnesic"].includes(settings.profile) && !tor && typeof value.clean === "boolean") settings.clean = value.clean;
      render();
      break;
    }
    case "revoke":
      if (panel && ask.delete(value)) render();
      break;
    case "permission": {
      const key = site(wc);
      if (!tor && profileFor(settings.profile).media && panel && key.startsWith("https://") && key === value) {
        if (ask.has(key)) ask.delete(key);
        else ask.add(key);
        render();
      }
      break;
    }
    case "go":
      if (typeof value === "string") {
        const direct = address(value, false);
        const url = direct || address(value);
        if (!direct && url && !allowService(win, "DuckDuckGo")) return render(true);
        if (url) navigate(url);
        else render(true);
      }
      break;
    case "focus":
      win.webContents.focus();
      render(true);
      break;
    case "new":
      add();
      break;
    case "select":
      select(tabs.find((t) => t.id === value));
      break;
    case "close": {
      const t =
        value === undefined ? current : tabs.find((x) => x.id === value);
      if (!t) return;
      if (tabs.length === 1) return win.close();
      const i = tabs.indexOf(t);
      const ses = t.view.webContents.session;
      cancelAutoState(t);
      tabs.splice(i, 1);
      if (current === t) select(tabs[Math.min(i, tabs.length - 1)]);
      win.contentView.removeChildView(t.view);
      t.view.webContents.close();
      if (ses !== privateSession) void cleanSession(ses);
      render();
      break;
    }
    case "back":
      if (h.canGoBack()) h.goBack();
      break;
    case "forward":
      if (h.canGoForward()) h.goForward();
      break;
    case "reload":
      if (current.error) navigate(current.url);
      else if (current.url) wc.reload();
      break;
    case "star":
      if (Privacy.hardened(settings.profile)) return;
      if (current.url) {
        if (favorites.has(current.url)) favorites.delete(current.url);
        else favorites.add(current.url);
        render();
      }
      break;
    case "appMenu": {
      const menu = Menu.buildFromTemplate(applicationMenu({
        hardened: Privacy.hardened(settings.profile),
        canExtensions: !tor && profileFor(settings.profile).dev,
        historyEnabled: settings.history && !tor,
        history: recent.slice(),
        favorites: [...favorites],
        action: name => run(name),
        visit: (source, url) => {
          if (closing || busy || panel || privacyOperation || !current || Privacy.hardened(settings.profile)) return;
          const valid = source === "favorites" ? favorites.has(url) : settings.history && !tor && recent.includes(url);
          if (valid) navigate(url);
        },
      }));
      const [width] = win.getContentSize();
      menu.popup({window: win, x: Math.max(0, width - 255), y: 102});
      break;
    }
    case "history":
    case "favorites": {
      const list = action === "history" ? recent : [...favorites];
      Menu.buildFromTemplate(
        list.length
          ? list.map((url) => ({
              label: url.slice(0, 110).replaceAll("&", "&&"),
              click: () => navigate(url),
            }))
          : [{ label: "Nenhuma página nesta sessão", enabled: false }],
      ).popup({ window: win });
      break;
    }
    case "reputation":
      if (panel !== "risk" || !value || value !== protection(current).host)
        return;
      if (!allowService(win, "Google Safe Browsing")) return;
      panel = false;
      add();
      navigate(
        "https://transparencyreport.google.com/safe-browsing/search?url=" +
          encodeURIComponent(value),
      );
      break;
    case "workspace":
      if (!Privacy.hardened(settings.profile) && !tor) workspace.open();
      break;
    case "extensions":
    case "info":
    case "risk":
    case "secrets":
    case "links":
    case "cves":
    case "vuln":
      if (action === "extensions" && (tor || !profileFor(settings.profile).dev)) return;
      if (action === "cves" && !cveAvailable()) return;
      if (action === "secrets" && (settings.profile !== "standard" || tor)) return;
      if (["secrets", "links", "vuln", "cves"].includes(action) && Privacy.hardened(settings.profile)) return;
      panel = action;
      layout();
      win.webContents.focus();
      render();
      if (action === "cves" && onlineCves()) { void loadRecentCves(); void loadPhpCves(); }
      break;
    case "scraper":
      if (!Scraper.canUse(settings.profile, tor) || !web(wc.getURL()) || current.error) return;
      panel = action;
      wc.setBackgroundThrottling(false);
      layout();
      win.webContents.focus();
      render();
      void scraper.action("inspect");
      break;
    case "privacy":
      panel = action;
      layout();
      win.webContents.focus();
      render();
      break;
    case "dismiss":
      if (panel === "scraper") { scraper.reset(); wc.setBackgroundThrottling(true); }
      panel = false;
      layout();
      render(!current.url);
      if (current.url && !current.error) wc.focus();
      break;
    case "renew":
      void renew();
      break;
    case "exit":
      win.close();
  }
}
app
  .whenReady()
  .then(async () => {
    Menu.setApplicationMenu(null);
    privateSession = createSession(settings.profile, tor, true);
    await sessionMeta.get(privateSession).readyPromise;
    resetCveClient();
    win = new BrowserWindow({
      icon: APP_ICON,
      width: 1220,
      height: 810,
      minWidth: 890,
      minHeight: 540,
      backgroundColor: "#100f17",
      webPreferences: {
        partition: "ave-ui-memory",
        preload: path.join(__dirname, "bridge.js"),
        spellcheck: false,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
      },
    });
    win.webContents.on("will-navigate", (e) => e.preventDefault());
    win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    keys(win.webContents);
    extensions = require("./extensions").manager(
      win,
      () => !busy && !closing,
      () => tor,
      () => profileFor(settings.profile).dev && !tor,
      render,
      () => privateSession,
    );
    void extensions.ensure();
    workspace = require("./workspace.main")({
      win,
      getTab: () => current,
      allowService,
      available: () => !panel && !busy && !closing,
      render,
      layout,
      visit: (url) => {
        add();
        navigate(url);
      },
      context,
    });
    context(win, win.webContents);
    ipcMain.on("command", (e, ...args) => {
      if (
        e.sender === win.webContents &&
        e.senderFrame === win.webContents.mainFrame
      )
        run(...args);
    });
    win.webContents.session.webRequest.onBeforeRequest((d, cb) => cb({ cancel: /^https?:|^wss?:/i.test(d.url) }));
    installPrivacyIPC();
    scraper = createScraper({
      getTab: () => current,
      allowed: () => !busy && !closing && Scraper.canUse(settings.profile, tor),
      automation: () => Scraper.canAutomate(settings.profile, tor),
      isOpen: () => panel === "scraper" && !closing,
      notify: state => { if (!win.isDestroyed()) win.webContents.send("scraper-state", state); },
      copyText: value => clipboard.writeText(value),
      saveDialog: async format => {
        const result = await dialog.showSaveDialog(win, {
          title: "Exportar dados selecionados (ficheiro fica no dispositivo)",
          defaultPath: "ave-dados." + format, filters: [{name:format.toUpperCase(), extensions:[format]}]
        });
        return result.canceled ? "" : result.filePath;
      }
    });
    ipcMain.handle("scraper-action", async (event, op, payload) => {
      if (event.sender !== win.webContents || event.senderFrame !== win.webContents.mainFrame || panel !== "scraper" || !Scraper.canUse(settings.profile, tor))
        return {ok:false,message:"Operação indisponível."};
      return scraper.action(op, payload);
    });
    win.on("resize", layout);
    win.on("close", (e) => {
      e.preventDefault();
      if (closing) return;
      closing = true;
      cveAbort.abort();
      const previous = [...activeSessions];
      activeSessions.clear();
      resetFindings();
      win.hide();
      workspace.reset();
      closeSources();
      for (const t of tabs) t.view.webContents.close();
      favorites.clear();
      recent.length = 0;
      Promise.race([
        Promise.allSettled([
          extensions.reset(),
          ...previous.map(cleanSession),
        ]),
        new Promise((resolve) => setTimeout(resolve, 3000)),
      ]).finally(() => app.exit(0));
    });
    await win.loadFile("ui.html");
    add();
    setInterval(tick, 1000).unref();
  })
  .catch((err) => {
    dialog.showErrorBox("Falha ao iniciar", err.message);
    app.exit(1);
  });
