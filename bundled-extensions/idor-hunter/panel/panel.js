(() => {
'use strict';

/* ═══════════════════════════════════════════════════
   STATE
═══════════════════════════════════════════════════ */
const S = {
  sessB: null,
  requests: new Map(),
  selected: null,
  filter: 'all',
  filterText: '',
  autoScan: true,
  onlyInteresting: true,
  nextId: 0,
  scanning: new Set(),
};

const ENGINE = {
  phase: 'idle',          // idle | active | paused | done
  queue: [],              // [{ reqId, priority }]
  testedPatterns: new Map(), // pattern → level
  sessionAInfo: null,     // auto-detected auth from captured requests
  stopped: false,
  stats: { queued: 0, tested: 0, skipped: 0 },
  activityLog: [],        // last 40 events for dashboard
};

const CONCURRENCY = 4;
const recentSeen   = new Map();  // dedup by method+host+path
let _statusTimer   = null;

/* ═══════════════════════════════════════════════════
   HELPERS
═══════════════════════════════════════════════════ */
function evalPage(code) {
  return new Promise((res, rej) => {
    chrome.devtools.inspectedWindow.eval(code, (r, ex) => {
      if (ex) rej(ex.value || ex.description || 'evalPage error');
      else res(r);
    });
  });
}

function fetchFromPage(url, opts = {}) {
  const safeOpts = JSON.stringify(opts);
  const code = `
    (async () => {
      try {
        const r = await fetch(${JSON.stringify(url)}, Object.assign({credentials:'include'}, ${safeOpts}));
        const text = await r.text();
        const hdrs = {};
        r.headers.forEach((v,k) => { hdrs[k]=v; });
        return { ok:r.ok, status:r.status, statusText:r.statusText, headers:hdrs, body:text };
      } catch(e) { return { error: String(e) }; }
    })()
  `;
  return evalPage(code);
}

function esc(s) {
  if (s == null) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function fmtSize(n) {
  if (!n) return '0 B';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n/1024).toFixed(1) + ' KB';
  return (n/1048576).toFixed(2) + ' MB';
}

function fmtTime(ts) {
  return new Date(ts).toLocaleTimeString();
}

function methodClass(m) {
  const known = ['GET','POST','PUT','PATCH','DELETE'];
  const u = (m||'').toUpperCase();
  return known.includes(u) ? 'm-'+u : 'm-OTHER';
}

function statusClass(code) {
  if (!code) return '';
  if (code >= 200 && code < 300) return 'sc-ok';
  if (code >= 300 && code < 400) return 'sc-redir';
  return 'sc-err';
}

function tryParseJSON(s) {
  try { return JSON.parse(s); } catch(e) { return null; }
}

function flattenJSON(obj) {
  const out = {};
  function walk(o, p) {
    if (o === null || typeof o !== 'object') { out[p] = o; return; }
    if (Array.isArray(o)) { o.forEach((v,i) => walk(v, p ? p+'['+i+']':'['+i+']')); return; }
    Object.entries(o).forEach(([k,v]) => walk(v, p ? p+'.'+k : k));
  }
  walk(obj, '');
  return out;
}

function similarity(a, b) {
  if (!a && !b) return 1;
  if (!a || !b) return 0;
  if (a === b) return 1;
  const N = 600;
  const sa = a.slice(0,N), sb = b.slice(0,N);
  const maxLen = Math.max(sa.length, sb.length);
  if (!maxLen) return 1;
  return 1 - editDistance(sa, sb) / maxLen;
}

function editDistance(a, b) {
  const la = a.length, lb = b.length;
  const dp = Array.from({length: la+1}, (_,i) => i);
  for (let j = 1; j <= lb; j++) {
    let prev = j;
    for (let i = 1; i <= la; i++) {
      const val = a[i-1] === b[j-1] ? dp[i-1] : Math.min(dp[i-1]+1, dp[i]+1, prev+1);
      dp[i-1] = prev; prev = val;
    }
    dp[la] = prev;
  }
  return dp[la];
}

const SENSITIVE_KEYS = /email|username|fullname|displayname|role|admin|perm|priv|phone|address|ssn|secret|token|key|pass|dob|birth|balance|credit|salary|account|owner|userId|user_id|memberId|member_id/i;
const AUTH_HEADERS   = /^(authorization|cookie|x-auth-token|x-api-key|x-access-token|x-user-token|x-session|bearer|x-jwt|x-token)$/i;

function requestHasAuth(req) {
  return Object.keys(req.requestHeaders||{}).some(k => AUTH_HEADERS.test(k) && req.requestHeaders[k]);
}

/* ═══════════════════════════════════════════════════
   URL PATTERN + PRIORITY
═══════════════════════════════════════════════════ */
function getUrlPattern(url) {
  try {
    const u = new URL(url);
    const path = u.pathname
      .replace(/\/\d{2,}(?=\/|$)/g, '/{id}')
      .replace(/\/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
      .replace(/\/[A-Za-z0-9_-]{20,}(?=\/|$)/g, '/{token}');
    return (u.hostname + path).toLowerCase();
  } catch(e) { return url.slice(0,100).toLowerCase(); }
}

function requestPriority(req) {
  const hasAuth    = requestHasAuth(req);
  const interesting = isInteresting(req.url);
  const method     = (req.method||'GET').toUpperCase();

  // Score: lower = more urgent
  if (!hasAuth && !interesting) return 90;  // low interest, no auth → skip if onlyInteresting
  if (interesting && hasAuth && method === 'GET') return 1;
  if (interesting && hasAuth && method === 'POST') return 2;
  if (interesting && hasAuth) return 3;
  if (interesting) return 4;
  if (hasAuth && ['POST','PUT','PATCH','DELETE'].includes(method)) return 5;
  if (hasAuth) return 7;
  return 15;
}

function isInteresting(url) {
  if (!url) return false;
  const u = url.split('?')[0];
  if (/\/\d{2,}(?=\/|$)/.test(u)) return true;
  if (/\/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?=\/|$)/i.test(u)) return true;
  if (/\/(user|account|profile|order|invoice|ticket|report|document|file|message|post|comment|item|product|admin|record|entity|member|payment|transaction|subscription|customer)s?\/[a-z0-9_-]{2,}/i.test(u)) return true;
  if (/[?&](user_?id|account_?id|uid|object_?id|resource_?id|owner_?id|member_?id|order_?id|cid)=\d+/i.test(url)) return true;
  return false;
}

/* ═══════════════════════════════════════════════════
   IDOR SCORING
═══════════════════════════════════════════════════ */
function scoreIDOR(req, respA, respB) {
  const result = { level: 'clean', score: 0, reasons: [] };

  if (respA.error || respB.error) {
    result.level = 'pending';
    result.reasons.push('Replay error: ' + (respA.error || respB.error));
    return result;
  }

  const scA = respA.status||0, scB = respB.status||0;
  const bodyA = respA.body||'', bodyB = respB.body||'';
  const hasAuth = requestHasAuth(req);

  if (scA >= 200 && scA < 300 && scB === 403) { result.reasons.push('Properly blocked — 403'); result.level='clean'; return result; }
  if (scA >= 200 && scA < 300 && scB === 401) { result.reasons.push('Properly rejected — 401'); result.level='clean'; return result; }
  if (scA >= 200 && scA < 300 && scB === 404) { result.reasons.push('Resource not exposed to Session B (404)'); result.level='clean'; return result; }

  if (scA >= 200 && scA < 300 && scB >= 200 && scB < 300) {
    result.score += hasAuth ? 30 : 8;
    result.reasons.push(hasAuth
      ? 'Authenticated endpoint accessible by Session B (HTTP ' + scB + ')'
      : 'Both sessions got ' + scB + ' (no auth headers — may be public)');
  }

  const jsonA = tryParseJSON(bodyA), jsonB = tryParseJSON(bodyB);
  if (jsonA && jsonB) {
    const flatA = flattenJSON(jsonA), flatB = flattenJSON(jsonB);
    const sharedKeys = Object.keys(flatA).filter(k => Object.keys(flatB).includes(k));
    const sensitiveShared = sharedKeys.filter(k => SENSITIVE_KEYS.test(k));
    if (sensitiveShared.length > 0) {
      result.score += hasAuth ? 40 : 20;
      result.reasons.push('Sensitive fields in Session B response: ' + sensitiveShared.slice(0,5).join(', '));
    }
    const sensWithData = sensitiveShared.filter(k => flatB[k] !== null && flatB[k] !== '' && flatB[k] !== undefined);
    if (sensWithData.length > 0) {
      result.score += hasAuth ? 25 : 10;
      result.reasons.push(sensWithData.length + ' sensitive fields have real data');
    }
    if (sharedKeys.length >= 5 && hasAuth) {
      result.score += 10;
      result.reasons.push('Session B response has ' + sharedKeys.length + ' matching data fields');
    }
  }

  if (hasAuth && bodyA.length > 80) {
    const sim = similarity(bodyA, bodyB);
    if (sim > 0.92) { result.score += 20; result.reasons.push('Responses ' + Math.round(sim*100) + '% identical (with auth)'); }
    else if (sim > 0.75) { result.score += 10; result.reasons.push('High response similarity ' + Math.round(sim*100) + '%'); }
  }

  if (isInteresting(req.url)) {
    result.score += hasAuth ? 12 : 4;
    result.reasons.push('URL contains user/resource identifiers' + (hasAuth ? ' (with auth)' : ''));
  }

  if (result.score >= 80) result.level = 'critical';
  else if (result.score >= 52) result.level = 'high';
  else if (result.score >= 28) result.level = 'medium';
  else if (result.score >= 12) result.level = 'low';
  else result.level = 'clean';
  return result;
}

/* ═══════════════════════════════════════════════════
   DIFF ENGINE
═══════════════════════════════════════════════════ */
function diffJSON(a, b) {
  const fa = flattenJSON(a), fb = flattenJSON(b);
  const allKeys = [...new Set([...Object.keys(fa),...Object.keys(fb)])].sort();
  return allKeys.map(k => ({ key:k, a:fa[k], b:fb[k], changed:JSON.stringify(fa[k])!==JSON.stringify(fb[k]), sensitive:SENSITIVE_KEYS.test(k) }));
}

function diffText(a, b) {
  const la=(a||'').split('\n'), lb=(b||'').split('\n');
  const out=[], max=Math.max(la.length,lb.length);
  for (let i=0;i<max;i++) out.push({a:la[i]??'',b:lb[i]??'',changed:la[i]!==lb[i]});
  return out;
}

/* ═══════════════════════════════════════════════════
   SESSION B HEADERS
═══════════════════════════════════════════════════ */
function buildSessBHeaders(req) {
  if (!S.sessB) return null;
  const FORBIDDEN = /^(host|content-length|transfer-encoding|connection|upgrade|expect|te|trailer)$/i;
  const override = {};
  Object.entries(req.requestHeaders||{}).forEach(([k,v]) => {
    if (!FORBIDDEN.test(k) && !AUTH_HEADERS.test(k)) override[k] = v;
  });
  const { type, value, key, custom } = S.sessB;
  if (type === 'bearer')     override['authorization'] = 'Bearer ' + value;
  else if (type === 'cookie') override['cookie'] = value;
  else if (type === 'apikey') override[(key||'x-api-key').toLowerCase()] = value;
  else if (type === 'custom') (custom||[]).forEach(({k:ck,v:cv}) => { if (ck) override[ck.toLowerCase()] = cv; });
  return override;
}

/* ═══════════════════════════════════════════════════
   REQUEST REPLAY
═══════════════════════════════════════════════════ */
async function replayRequest(req) {
  const url = req.url, method = (req.method||'GET').toUpperCase();
  const FORBIDDEN = /^(host|content-length|transfer-encoding|connection|upgrade|expect|te|trailer)$/i;
  const cleanHdrs = {};
  Object.entries(req.requestHeaders||{}).forEach(([k,v]) => { if (!FORBIDDEN.test(k)) cleanHdrs[k] = v; });
  const optsBase = { method, headers: cleanHdrs, credentials: 'include' };
  if (req.requestBody && method !== 'GET' && method !== 'HEAD') optsBase.body = req.requestBody;
  const sessBHdrs = buildSessBHeaders(req);
  const [respA, respB] = await Promise.all([
    fetchFromPage(url, optsBase),
    sessBHdrs
      ? fetchFromPage(url, { ...optsBase, headers: sessBHdrs })
      : Promise.resolve({ error: 'Session B not configured' }),
  ]);
  return { respA, respB };
}

/* ═══════════════════════════════════════════════════
   AUTO SESSION A DETECTION
═══════════════════════════════════════════════════ */
function autoDetectSessionA(headers) {
  if (ENGINE.sessionAInfo?.strong) return;
  const auth = headers['authorization'] || '';
  const cookie = headers['cookie'] || '';

  let info = null;
  if (auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7);
    info = { type: 'Bearer', preview: token.slice(0,6)+'…'+token.slice(-6), strong: true };
  } else if (auth) {
    info = { type: 'Auth', preview: auth.slice(0,24)+'…', strong: false };
  } else if (cookie.length > 10) {
    const parts = cookie.split(';').map(p=>p.trim()).filter(p => /session|token|auth|jwt|sid|user/i.test(p));
    const preview = (parts[0] || cookie.split(';')[0]).slice(0,28)+'…';
    info = { type: 'Cookie', preview, strong: parts.length > 0 };
  }

  if (info && (!ENGINE.sessionAInfo || info.strong)) {
    ENGINE.sessionAInfo = info;
    const el = document.getElementById('sess-a-info');
    if (el) el.textContent = info.type + ': ' + info.preview + ' (auto)';
    document.getElementById('dot-a')?.classList.add('active');
    document.getElementById('status-a').textContent = 'Active';
    updateDashboardSteps(1, true);
  }
}

/* ═══════════════════════════════════════════════════
   NETWORK CAPTURE
═══════════════════════════════════════════════════ */
chrome.devtools.network.onRequestFinished.addListener(har => {
  const url    = har.request?.url || '';
  const method = (har.request?.method||'GET').toUpperCase();

  if (!url.startsWith('http')) return;
  if (url.includes('chrome-extension://')) return;
  if (/\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|css|map|webp|mp4|mp3|ogg)(\?|$)/i.test(url)) return;

  // Dedup by method + host + path (ignore query params)
  let dedupeKey;
  try { const u = new URL(url); dedupeKey = method + ':' + u.hostname + u.pathname; }
  catch(e) { dedupeKey = method + ':' + url; }

  const now = Date.now();
  if (recentSeen.has(dedupeKey) && now - recentSeen.get(dedupeKey) < 8000) return;
  recentSeen.set(dedupeKey, now);
  if (recentSeen.size > 500) { for (const [k,t] of recentSeen) { if (now-t>60000) recentSeen.delete(k); } }

  const reqHeaders = {};
  (har.request?.headers||[]).forEach(h => { reqHeaders[h.name.toLowerCase()] = h.value; });
  autoDetectSessionA(reqHeaders);

  const reqId = 's' + (S.nextId++);
  const reqEntry = {
    id: reqId, url, method,
    status: har.response?.status||0,
    requestHeaders: reqHeaders,
    requestBody: har.request?.postData?.text||null,
    responseHeaders: {},
    interesting: isInteresting(url),
    score: null, respA: null, respB: null, tested: false,
    timestamp: now,
  };
  (har.response?.headers||[]).forEach(h => { reqEntry.responseHeaders[h.name.toLowerCase()] = h.value; });

  S.requests.set(reqId, reqEntry);
  renderReqList();
  updateTopStats();
  updateDashboardStats();

  if (S.autoScan && S.sessB) enqueue(reqId);
});

/* ═══════════════════════════════════════════════════
   ENGINE — QUEUE & PUMP
═══════════════════════════════════════════════════ */
function enqueue(reqId) {
  if (ENGINE.stopped) return;
  const req = S.requests.get(reqId);
  if (!req || req.tested || S.scanning.has(reqId)) return;

  const pattern = req.method + ':' + getUrlPattern(req.url);
  if (ENGINE.testedPatterns.has(pattern)) { ENGINE.stats.skipped++; return; }
  if (ENGINE.queue.find(q => q.reqId === reqId)) return;

  const priority = requestPriority(req);
  if (priority >= 90 && S.onlyInteresting) { ENGINE.stats.skipped++; return; }

  ENGINE.testedPatterns.set(pattern, 'queued');

  // Insert sorted by priority
  const pos = ENGINE.queue.findIndex(q => requestPriority(S.requests.get(q.reqId)||{}) > priority);
  if (pos === -1) ENGINE.queue.push({ reqId, priority });
  else ENGINE.queue.splice(pos, 0, { reqId, priority });

  ENGINE.stats.queued = ENGINE.queue.length;
  updateEngineUI();
  pumpQueue();
}

function enqueueAll() {
  if (!S.sessB) return;
  ENGINE.stopped = false;
  [...S.requests.values()]
    .filter(r => !r.tested && !S.scanning.has(r.id))
    .sort((a,b) => requestPriority(a) - requestPriority(b))
    .forEach(r => enqueue(r.id));
}

function pumpQueue() {
  if (ENGINE.stopped || !S.sessB) return;
  const slots = CONCURRENCY - S.scanning.size;
  if (slots <= 0 || ENGINE.queue.length === 0) return;

  const batch = ENGINE.queue.splice(0, slots);
  ENGINE.stats.queued = ENGINE.queue.length;
  ENGINE.phase = 'active';
  updateEngineUI();

  batch.forEach(({ reqId }) => {
    const req = S.requests.get(reqId);
    if (!req) return;
    runTest(reqId).then(() => {
      ENGINE.stats.tested++;
      const lvl = req.score?.level || 'clean';
      ENGINE.testedPatterns.set(req.method + ':' + getUrlPattern(req.url), lvl);
      addActivity(req);
      updateDashboardStats();
      updateEngineUI();
      pumpQueue(); // recursively pump when a slot frees up
    });
  });
}

function stopEngine() {
  ENGINE.stopped = true;
  ENGINE.queue = [];
  ENGINE.phase = 'idle';
  ENGINE.stats.queued = 0;
  updateEngineUI();
  setStatus('Engine stopped', '');
}

function updateEngineUI() {
  const total = ENGINE.stats.tested + ENGINE.stats.queued + S.scanning.size;
  const done  = ENGINE.stats.tested;
  const pct   = total > 0 ? Math.min(100, Math.round(done/total*100)) : 0;

  const pill = document.getElementById('eng-phase-pill');
  const isActive = S.scanning.size > 0 || ENGINE.queue.length > 0;
  const hasCrit = [...S.requests.values()].some(r => r.score?.level === 'critical');

  if (pill) {
    pill.textContent = ENGINE.stopped ? 'STOPPED' : isActive ? 'ACTIVE' : 'IDLE';
    pill.className = 'eng-phase-pill' + (hasCrit ? ' found' : isActive ? ' active' : '');
  }

  setText('eng-n-queued',   ENGINE.queue.length);
  setText('eng-n-testing',  S.scanning.size);
  setText('eng-n-tested',   ENGINE.stats.tested);
  setText('eng-n-patterns', ENGINE.testedPatterns.size);

  const pw = document.getElementById('eng-progress-wrap');
  const pf = document.getElementById('eng-progress-fill');
  if (pw && pf) {
    pw.style.display = total > 0 ? 'block' : 'none';
    pf.style.width = pct + '%';
    pf.style.background = hasCrit ? 'var(--crit)' : isActive ? 'var(--acc)' : 'var(--green)';
  }

  const last = ENGINE.activityLog[0];
  const lastEl = document.getElementById('eng-last');
  if (lastEl && last) {
    lastEl.textContent = (last.level !== 'clean' ? '⚠ ' : '✓ ') + last.method + ' ' + last.urlShort;
    lastEl.style.color = last.level === 'critical' ? 'var(--crit)'
      : last.level === 'high' ? 'var(--high)'
      : last.level === 'medium' ? 'var(--medium)'
      : 'var(--text3)';
  }
}

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

/* ═══════════════════════════════════════════════════
   ACTIVITY LOG
═══════════════════════════════════════════════════ */
function addActivity(req) {
  const level = req.score?.level || 'clean';
  const urlShort = truncUrl(req.url);
  ENGINE.activityLog.unshift({ ts: Date.now(), method: req.method, url: req.url, urlShort, level, reqId: req.id });
  if (ENGINE.activityLog.length > 40) ENGINE.activityLog.pop();
  renderDashboardFeed();
}

const LEVEL_COLOR = { critical:'var(--crit)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', clean:'var(--green)', pending:'var(--text3)' };
const LEVEL_BG    = { critical:'rgba(255,68,68,.18)', high:'rgba(255,136,0,.15)', medium:'rgba(255,204,0,.14)', low:'rgba(0,204,255,.1)', clean:'rgba(63,185,80,.1)', pending:'rgba(255,255,255,.05)' };

/* ═══════════════════════════════════════════════════
   BACKGROUND BADGE
═══════════════════════════════════════════════════ */
function notifyBackground() {
  const all = [...S.requests.values()];
  const critical = all.filter(r => r.score?.level==='critical').length;
  const high     = all.filter(r => r.score?.level==='high').length;
  const medium   = all.filter(r => r.score?.level==='medium').length;
  const low      = all.filter(r => r.score?.level==='low').length;
  const total    = all.filter(r => r.tested).length;
  const findings = all.filter(r => r.tested && r.score && !['clean','pending'].includes(r.score.level))
    .map(r => ({ url:r.url, method:r.method, level:r.score.level, score:r.score.score }));
  chrome.runtime.sendMessage({
    type:'idor-update', tabId:chrome.devtools.inspectedWindow.tabId,
    critical, high, medium, low, total, findings
  }).catch(() => {});
}

/* ═══════════════════════════════════════════════════
   RUN TEST
═══════════════════════════════════════════════════ */
async function runTest(reqId) {
  const req = S.requests.get(reqId);
  if (!req || S.scanning.has(reqId) || !S.sessB) return;

  S.scanning.add(reqId);
  req.tested = false;
  setStatus('Testing ' + req.method + ' ' + truncUrl(req.url) + '…', 'scanning');
  renderReqListItem(reqId);

  try {
    const { respA, respB } = await replayRequest(req);
    req.respA = respA; req.respB = respB;
    req.score = scoreIDOR(req, respA, respB);
    req.tested = true;
  } catch(e) {
    req.score = { level:'pending', score:0, reasons:['Error: '+String(e)] };
    req.tested = true;
  }

  S.scanning.delete(reqId);
  renderReqListItem(reqId);
  updateTopStats();
  notifyBackground();
  if (S.selected === reqId) renderDetail(reqId);

  const allFinished = S.scanning.size === 0 && ENGINE.queue.length === 0;
  const hasCrit = [...S.requests.values()].some(r => r.score?.level==='critical');
  const hasHigh = [...S.requests.values()].some(r => r.score?.level==='high');
  if (hasCrit) setStatus('⚠ IDOR CRITICAL DETECTED — check findings', 'found');
  else if (hasHigh) setStatus('⚡ IDOR HIGH detected — review findings', 'found');
  else if (allFinished) setStatus('Engine complete — ' + ENGINE.stats.tested + ' tested, ' + ([...S.requests.values()].filter(r=>['critical','high','medium'].includes(r.score?.level)).length) + ' findings', '');
  else setStatus('Scanning ' + S.scanning.size + ' active · ' + ENGINE.queue.length + ' queued', 'scanning');
}

async function runAllTests() {
  if (!S.sessB) { setStatus('Configure Session B first', ''); return; }
  ENGINE.stopped = false;
  enqueueAll();
  if (ENGINE.queue.length === 0) setStatus('All requests already tested', '');
}

/* ═══════════════════════════════════════════════════
   RENDER — REQUEST LIST
═══════════════════════════════════════════════════ */
function truncUrl(url) {
  if (!url) return '';
  try { const u = new URL(url); const p = u.pathname+u.search; return p.length > 55 ? p.slice(0,52)+'…':p; }
  catch(e) { return url.slice(0,55); }
}

function renderReqList() {
  const list  = document.getElementById('req-list');
  const count = document.getElementById('req-count');
  const entries = filteredRequests();
  if (count) count.textContent = S.requests.size;

  if (entries.length === 0) {
    list.innerHTML = S.requests.size === 0
      ? '<div class="empty-hint">Browse the target site —<br>requests captured automatically</div>'
      : '<div class="empty-hint">No requests match current filter</div>';
    return;
  }
  const scrollTop = list.scrollTop;
  list.innerHTML = entries.map(reqItemHTML).join('');
  list.scrollTop = scrollTop;
}

function renderReqListItem(reqId) {
  const req = S.requests.get(reqId);
  if (!req) return;
  const list = document.getElementById('req-list');
  const existing = list?.querySelector(`[data-id="${reqId}"]`);
  if (existing) existing.outerHTML = reqItemHTML(req);
  else renderReqList();
}

function reqItemHTML(req) {
  const scanning  = S.scanning.has(req.id);
  const queued    = ENGINE.queue.some(q => q.reqId === req.id);
  const lvl       = req.score?.level || 'pending';
  const active    = S.selected === req.id ? ' active' : '';
  let badgeText   = scanning ? '⟳' : queued ? '…' : req.tested ? lvl.toUpperCase() : 'UNTESTED';
  return `<div class="req-item${active}" data-id="${req.id}">
    <div class="req-item-top">
      <span class="req-method ${methodClass(req.method)}">${esc(req.method)}</span>
      <span class="req-url" title="${esc(req.url)}">${esc(truncUrl(req.url))}</span>
    </div>
    <div class="req-item-bot">
      <span class="idor-badge ib-${lvl}${scanning?' spin':''}">${badgeText}</span>
      <span class="req-status ${statusClass(req.status)}">${req.status||'-'}</span>
      ${req.interesting ? '<span class="req-interesting">★</span>' : ''}
      <span class="req-time">${fmtTime(req.timestamp)}</span>
    </div>
  </div>`;
}

function filteredRequests() {
  const f = S.filter, text = S.filterText.toLowerCase();
  return [...S.requests.values()].filter(req => {
    if (f==='critical' && req.score?.level!=='critical') return false;
    if (f==='high'     && req.score?.level!=='high') return false;
    if (f==='medium'   && req.score?.level!=='medium') return false;
    if (f==='untested' && req.tested) return false;
    if (text && !req.url.toLowerCase().includes(text) && !(req.method||'').toLowerCase().includes(text)) return false;
    return true;
  }).sort((a,b) => {
    const order = {critical:0,high:1,medium:2,low:3,clean:4,pending:5};
    const la = order[a.score?.level||'pending']??5, lb = order[b.score?.level||'pending']??5;
    return la!==lb ? la-lb : b.timestamp-a.timestamp;
  });
}

function updateTopStats() {
  const reqs = [...S.requests.values()];
  const chip = document.getElementById('chip-reqs');
  if (chip) chip.textContent = reqs.length + ' req' + (reqs.length!==1?'s':'');
  const findings = reqs.filter(r => r.score && ['critical','high','medium'].includes(r.score.level)).length;
  const cf = document.getElementById('chip-findings');
  if (cf) { cf.textContent = findings + ' finding' + (findings!==1?'s':''); cf.className = 'stat-chip' + (findings>0?' crit':''); }
}

/* ═══════════════════════════════════════════════════
   DASHBOARD RENDER
═══════════════════════════════════════════════════ */
function showDashboard() {
  S.selected = null;
  document.getElementById('rp-dashboard').classList.remove('hidden');
  document.getElementById('rp-content').classList.add('hidden');
  updateDashboardStats();
  renderDashboardFeed();
  renderDashboardFindings();
}

function updateDashboardStats() {
  const all      = [...S.requests.values()];
  const critical = all.filter(r => r.score?.level==='critical').length;
  const high     = all.filter(r => r.score?.level==='high').length;
  const medium   = all.filter(r => r.score?.level==='medium').length;
  const tested   = all.filter(r => r.tested).length;
  setText('dscn-critical', critical); setText('dscn-high', high);
  setText('dscn-medium', medium);     setText('dscn-tested', tested);
  const dsc = document.getElementById('dsc-critical');
  if (dsc) dsc.classList.toggle('has-findings', critical > 0);
  const dsh = document.getElementById('dsc-high');
  if (dsh) dsh.classList.toggle('has-findings', high > 0);
  renderDashboardFindings();
}

function updateDashboardSteps(step, done) {
  const el = document.getElementById('dss-' + step);
  if (!el) return;
  if (done) { el.classList.add('done'); el.classList.remove('active'); }
  else el.classList.add('active');
}

function renderDashboardFeed() {
  const feed = document.getElementById('dash-act-feed');
  if (!feed) return;
  if (ENGINE.activityLog.length === 0) {
    feed.innerHTML = '<div class="daf-empty">Engine will show live activity here as requests are tested</div>';
    return;
  }
  feed.innerHTML = ENGINE.activityLog.slice(0,25).map(a => `
    <div class="daf-row" data-reqid="${a.reqId}" style="cursor:pointer">
      <span class="daf-badge" style="background:${LEVEL_BG[a.level]||LEVEL_BG.pending};color:${LEVEL_COLOR[a.level]||LEVEL_COLOR.pending}">${a.level.toUpperCase()}</span>
      <span class="daf-method">${esc(a.method)}</span>
      <span class="daf-url" title="${esc(a.url)}">${esc(a.urlShort)}</span>
      <span class="daf-time">${fmtTime(a.ts)}</span>
    </div>`).join('');
}

function renderDashboardFindings() {
  const el = document.getElementById('dash-findings');
  if (!el) return;
  const findings = [...S.requests.values()]
    .filter(r => r.tested && r.score && ['critical','high','medium'].includes(r.score.level))
    .sort((a,b) => {
      const o = {critical:0,high:1,medium:2};
      return (o[a.score.level]??9) - (o[b.score.level]??9);
    });
  if (findings.length === 0) { el.innerHTML = ''; return; }
  el.innerHTML = '<div class="dash-act-title" style="margin-bottom:8px">FINDINGS (' + findings.length + ')</div>' +
    findings.map(req => `
    <div class="dash-finding-card" data-reqid="${req.id}">
      <div class="dfc-top">
        <span class="dfc-badge" style="background:${LEVEL_BG[req.score.level]};color:${LEVEL_COLOR[req.score.level]}">${req.score.level.toUpperCase()}</span>
        <span class="dfc-method">${esc(req.method)}</span>
        <span class="dfc-url" title="${esc(req.url)}">${esc(truncUrl(req.url))}</span>
        <span class="dfc-score">${req.score.score}/100</span>
      </div>
      <div class="dfc-reasons">${req.score.reasons.slice(0,2).map(r=>'• '+esc(r)).join('<br>')}</div>
    </div>`).join('');
}

/* ═══════════════════════════════════════════════════
   DETAIL VIEW
═══════════════════════════════════════════════════ */
function renderDetail(reqId) {
  const req = S.requests.get(reqId);
  if (!req) return;

  document.getElementById('rp-dashboard').classList.add('hidden');
  document.getElementById('rp-content').classList.remove('hidden');

  const lvl = req.score?.level || 'pending';
  const scanning = S.scanning.has(reqId);
  document.getElementById('rp-req-bar').innerHTML = `
    <span class="req-method ${methodClass(req.method)}">${esc(req.method)}</span>
    <span class="rp-url" title="${esc(req.url)}">${esc(req.url)}</span>
    ${scanning
      ? `<span class="rp-idor-score score-pending">⟳ Testing…</span>`
      : req.tested
        ? `<span class="rp-idor-score score-${lvl}">${lvl.toUpperCase()} (${req.score?.score??'?'})</span>
           <button class="mini-btn" data-act="retest-req" data-id="${reqId}">↺ Re-test</button>`
        : `<button class="mini-btn primary" data-act="test-req" data-id="${reqId}">▶ Test IDOR</button>`
    }`;

  activateRpTab('diff');
  renderDiffTab(req);
  renderRespATab(req);
  renderRespBTab(req);
  renderRequestTab(req);
  renderEvidenceTab(req);
}

function activateRpTab(tab) {
  document.querySelectorAll('.rp-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
  document.querySelectorAll('.rp-tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-'+tab));
}

function renderDiffTab(req) {
  const pane = document.getElementById('tab-diff');
  if (!req.tested) {
    pane.innerHTML = `<div class="empty-hint" style="margin-top:40px">
      ${S.sessB ? 'Click <strong>▶ Test IDOR</strong> to replay with both sessions.' : 'Configure <strong>Session B</strong> first.'}
    </div>`; return;
  }
  if (S.scanning.has(req.id)) { pane.innerHTML = '<div class="empty-hint" style="margin-top:40px">⟳ Testing…</div>'; return; }
  const { respA, respB, score } = req;
  if (!respA || !respB) { pane.innerHTML = '<div class="empty-hint">No replay data</div>'; return; }

  let alertHtml = '';
  if (['critical','high'].includes(score.level)) {
    alertHtml = `<div class="idor-alert"><span class="idor-alert-icon">⚠</span><div>
      <div class="idor-alert-title">IDOR Detected — ${score.level.toUpperCase()} (${score.score}/100)</div>
      <div class="idor-alert-body">${score.reasons.map(r=>'• '+esc(r)).join('<br>')}</div>
    </div></div>`;
  } else if (score.level === 'medium') {
    alertHtml = `<div class="idor-alert" style="background:rgba(255,136,0,.1);border-color:rgba(255,136,0,.3)"><span class="idor-alert-icon">⚡</span><div>
      <div class="idor-alert-title" style="color:var(--high)">Possible IDOR — MEDIUM (${score.score}/100)</div>
      <div class="idor-alert-body">${score.reasons.map(r=>'• '+esc(r)).join('<br>')}</div>
    </div></div>`;
  } else if (score.level === 'low') {
    alertHtml = `<div class="idor-alert" style="background:rgba(0,204,255,.07);border-color:rgba(0,204,255,.2)"><span class="idor-alert-icon">ℹ</span><div>
      <div class="idor-alert-title" style="color:var(--low)">Low Confidence (${score.score}/100)</div>
      <div class="idor-alert-body">${score.reasons.map(r=>'• '+esc(r)).join('<br>')}</div>
    </div></div>`;
  } else {
    alertHtml = `<div class="no-idor-alert"><span style="font-size:20px">✓</span>
      <div style="font-size:11px;color:var(--green)">Access control correct — ${score.reasons[0]||'no issues'}</div>
    </div>`;
  }

  const sim = Math.round(similarity(respA.body||'', respB.body||'')*100);
  const sizeDiff = Math.abs((respA.body||'').length-(respB.body||'').length);
  const statsHtml = `<div class="diff-header">
    <div class="diff-stat"><span class="diff-stat-n" style="color:var(--green)">${respA.status||'?'}</span><span class="diff-stat-l">Status A</span></div>
    <div class="diff-stat"><span class="diff-stat-n" style="color:${respB.status>=200&&respB.status<300?'var(--acc2)':'var(--red)'}">${respB.status||'?'}</span><span class="diff-stat-l">Status B</span></div>
    <div class="diff-stat"><span class="diff-stat-n" style="color:${sim>80?'var(--red)':'var(--text)'}">${sim}%</span><span class="diff-stat-l">Similarity</span></div>
    <div class="diff-stat"><span class="diff-stat-n">${fmtSize((respA.body||'').length)}</span><span class="diff-stat-l">Body A</span></div>
    <div class="diff-stat"><span class="diff-stat-n">${fmtSize((respB.body||'').length)}</span><span class="diff-stat-l">Body B</span></div>
    <div class="diff-stat"><span class="diff-stat-n" style="color:var(--orange)">${fmtSize(sizeDiff)}</span><span class="diff-stat-l">Δ diff</span></div>
  </div>`;

  const sideHead = `<div class="diff-side-header">
    <div class="dsh-a">● Session A (current browser)</div>
    <div class="dsh-b">● Session B (${esc(S.sessB?.type||'configured')})</div>
  </div>`;

  let bodyHtml = '';
  const jsonA = tryParseJSON(respA.body), jsonB = tryParseJSON(respB.body);
  if (jsonA && jsonB) {
    const rows = diffJSON(jsonA, jsonB);
    const changed = rows.filter(r=>r.changed), sensitive = rows.filter(r=>r.sensitive), unchanged = rows.filter(r=>!r.changed&&!r.sensitive);
    if (changed.length>0) bodyHtml += `<div class="diff-section"><div class="diff-section-title">Changed Fields (${changed.length})</div><div class="diff-line-wrap">${changed.slice(0,50).map(r=>`<div class="diff-key">${esc(r.key)}</div><div class="diff-row"><div class="diff-cell changed-a">${esc(JSON.stringify(r.a))}</div><div class="diff-cell changed-b">${esc(JSON.stringify(r.b))}</div></div>`).join('')}</div></div>`;
    if (sensitive.length>0) bodyHtml += `<div class="diff-section"><div class="diff-section-title" style="color:var(--crit)">⚠ Sensitive Fields (${sensitive.length})</div><div class="diff-line-wrap">${sensitive.slice(0,30).map(r=>`<div class="diff-key" style="${r.changed?'color:var(--crit)':''}">${esc(r.key)}${r.changed?' ⚠':''}</div><div class="diff-row"><div class="diff-cell ${r.changed?'idor-a':'diff-cell-a'}">${esc(JSON.stringify(r.a))}</div><div class="diff-cell ${r.changed?'idor-b':'diff-cell-b'}">${esc(JSON.stringify(r.b))}</div></div>`).join('')}</div></div>`;
    if (unchanged.length>0&&unchanged.length<=20) bodyHtml += `<div class="diff-section"><div class="diff-section-title" style="opacity:.5">Identical Fields (${unchanged.length})</div><div class="diff-line-wrap">${unchanged.map(r=>`<div class="diff-key">${esc(r.key)}</div><div class="diff-row"><div class="diff-cell diff-cell-a">${esc(JSON.stringify(r.a))}</div><div class="diff-cell diff-cell-b">${esc(JSON.stringify(r.b))}</div></div>`).join('')}</div></div>`;
  } else {
    const lines = diffText(respA.body, respB.body), changedLines = lines.filter(l=>l.changed);
    bodyHtml = changedLines.length===0
      ? `<div style="color:var(--text3);font-size:11px;padding:8px">Responses are byte-for-byte identical</div>`
      : `<div class="diff-section"><div class="diff-section-title">Line Diff (${changedLines.length} changed / ${lines.length} total)</div><div class="diff-line-wrap">${changedLines.slice(0,100).map(l=>`<div class="diff-row"><div class="diff-cell changed-a">${esc(l.a)}</div><div class="diff-cell changed-b">${esc(l.b)}</div></div>`).join('')}</div></div>`;
  }
  pane.innerHTML = alertHtml + statsHtml + sideHead + bodyHtml;
}

function renderRespATab(req) {
  const pane = document.getElementById('tab-resp-a');
  if (!req.tested || !req.respA) { pane.innerHTML='<div class="empty-hint">Run test first</div>'; return; }
  const r = req.respA;
  pane.innerHTML = `<div class="resp-meta"><span class="resp-status ${statusClass(r.status)}">${r.status} ${esc(r.statusText)}</span><span class="resp-size">${fmtSize((r.body||'').length)}</span><button class="mini-btn" data-act="copy-resp-a">Copy</button></div>
    <div class="rdb-title" style="margin-bottom:5px">Headers</div><div class="rdb-body" style="margin-bottom:10px">${Object.entries(r.headers||{}).map(([k,v])=>`<div class="rdb-row"><span class="rdb-name">${esc(k)}</span><span class="rdb-val">${esc(v)}</span></div>`).join('')}</div>
    <div class="rdb-title" style="margin-bottom:5px">Body</div><pre class="resp-body">${esc(prettyBody(r.body,r.headers))}</pre>`;
}

function renderRespBTab(req) {
  const pane = document.getElementById('tab-resp-b');
  if (!req.tested||!req.respB) { pane.innerHTML='<div class="empty-hint">Run test first</div>'; return; }
  const r = req.respB;
  if (r.error) { pane.innerHTML='<div class="empty-hint">Session B error:<br>'+esc(r.error)+'</div>'; return; }
  pane.innerHTML = `<div class="resp-meta"><span class="resp-status ${statusClass(r.status)}">${r.status} ${esc(r.statusText)}</span><span class="resp-size">${fmtSize((r.body||'').length)}</span><button class="mini-btn" data-act="copy-resp-b">Copy</button></div>
    <div class="rdb-title" style="margin-bottom:5px">Headers</div><div class="rdb-body" style="margin-bottom:10px">${Object.entries(r.headers||{}).map(([k,v])=>`<div class="rdb-row"><span class="rdb-name">${esc(k)}</span><span class="rdb-val">${esc(v)}</span></div>`).join('')}</div>
    <div class="rdb-title" style="margin-bottom:5px">Body</div><pre class="resp-body">${esc(prettyBody(r.body,r.headers))}</pre>`;
}

function prettyBody(body, headers) {
  if (!body) return '(empty)';
  const ct = headers?.['content-type']||'';
  if (ct.includes('json')||/^\s*[\[{]/.test(body)) { try { return JSON.stringify(JSON.parse(body),null,2); } catch(e){} }
  return body;
}

function renderRequestTab(req) {
  const pane = document.getElementById('tab-request');
  const hasAuth = requestHasAuth(req);
  const headersHtml = Object.entries(req.requestHeaders||{}).map(([k,v]) => {
    const isAuth = AUTH_HEADERS.test(k);
    const dv = v.length>120 ? v.slice(0,117)+'…' : v;
    return `<div class="rdb-row"><span class="rdb-name" style="${isAuth?'color:var(--orange)':''}">${esc(k)}</span><span class="rdb-val" style="${isAuth?'color:var(--orange)':''}">${esc(dv)}</span></div>`;
  }).join('');

  const sessBHdrs = buildSessBHeaders(req);
  const sessBHtml = sessBHdrs
    ? Object.entries(sessBHdrs).filter(([k])=>AUTH_HEADERS.test(k)).slice(0,4).map(([k,v])=>`<div class="rdb-row"><span class="rdb-name" style="color:var(--acc2)">${esc(k)}</span><span class="rdb-val">${esc(v.length>60?v.slice(0,57)+'…':v)}</span></div>`).join('') || '<div style="color:var(--text3);padding:4px 0">No auth headers in Session B</div>'
    : '<div style="color:var(--text3);padding:4px 0">Session B not configured</div>';

  pane.innerHTML = `
    <div class="req-detail-block"><div class="rdb-title">Request Info</div><div class="rdb-body">
      <div class="rdb-row"><span class="rdb-name">Method</span><span class="rdb-val">${esc(req.method)}</span></div>
      <div class="rdb-row"><span class="rdb-name">URL</span><span class="rdb-val">${esc(req.url)}</span></div>
      <div class="rdb-row"><span class="rdb-name">Original Status</span><span class="rdb-val ${statusClass(req.status)}">${req.status||'-'}</span></div>
      <div class="rdb-row"><span class="rdb-name">Has Auth Headers</span><span class="rdb-val" style="color:${hasAuth?'var(--orange)':'var(--text3)'}">${hasAuth?'Yes ★ (will be replaced with Session B)':'No (may be public endpoint)'}</span></div>
      <div class="rdb-row"><span class="rdb-name">URL Pattern</span><span class="rdb-val" style="color:var(--purple);font-size:10px">${esc(getUrlPattern(req.url))}</span></div>
      <div class="rdb-row"><span class="rdb-name">Priority Score</span><span class="rdb-val">${requestPriority(req)} (1=highest)</span></div>
    </div></div>
    <div class="req-detail-block"><div class="rdb-title">Session A Headers</div><div class="rdb-body">${headersHtml||'<div style="color:var(--text3)">No headers</div>'}</div></div>
    ${req.requestBody?`<div class="req-detail-block"><div class="rdb-title">Request Body</div><pre class="resp-body">${esc(prettyBody(req.requestBody,{'content-type':req.requestHeaders?.['content-type']||''}))}</pre></div>`:''}
    <div class="req-detail-block"><div class="rdb-title">Session B Auth Override</div><div class="rdb-body">${sessBHtml}</div></div>`;
}

function renderEvidenceTab(req) {
  const pane = document.getElementById('tab-evidence');
  if (!req.tested) { pane.innerHTML='<div class="empty-hint">Run test first to generate evidence</div>'; return; }
  const score = req.score, md = buildEvidenceMarkdown(req);
  pane.innerHTML = `
    <div class="ev-block">
      <div class="ev-title">Finding: ${score.level.toUpperCase()} — IDOR/BOLA (OWASP A01)</div>
      <div class="ev-field"><div class="ev-label">URL</div><div class="ev-value">${esc(req.url)}</div></div>
      <div class="ev-field"><div class="ev-label">Method</div><div class="ev-value">${esc(req.method)}</div></div>
      <div class="ev-field"><div class="ev-label">Severity</div><div class="ev-value">${score.level.toUpperCase()} — ${score.score}/100</div></div>
      <div class="ev-field"><div class="ev-label">Evidence</div><div class="ev-value">${score.reasons.join('\n')}</div></div>
      <div class="ev-field"><div class="ev-label">Status A / B</div><div class="ev-value">${req.respA?.status||'?'} / ${req.respB?.status||'?'}</div></div>
      <div class="ev-actions">
        <button class="ev-btn primary" data-act="copy-evidence">Copy Markdown</button>
        <button class="ev-btn success" data-act="download-evidence">Download .md</button>
      </div>
    </div>
    <div class="ev-block"><div class="ev-title" style="font-size:10px;color:var(--text3)">Preview</div>
      <pre class="resp-body" style="max-height:260px">${esc(md)}</pre>
    </div>`;
}

function buildEvidenceMarkdown(req) {
  const score = req.score;
  const sim = Math.round(similarity(req.respA?.body||'',req.respB?.body||'')*100);
  let md = `# IDOR Finding\n\n**Severity:** ${score.level.toUpperCase()}  \n**Score:** ${score.score}/100  \n**Date:** ${new Date().toISOString()}  \n\n`;
  md += `## Endpoint\n\n\`\`\`\n${req.method} ${req.url}\n\`\`\`\n\n## Evidence\n\n`;
  score.reasons.forEach(r => { md += `- ${r}\n`; });
  md += `\n## Response Comparison\n\n| | Session A | Session B |\n|---|---|---|\n`;
  md += `| **Status** | ${req.respA?.status||'?'} | ${req.respB?.status||'?'} |\n`;
  md += `| **Body Size** | ${(req.respA?.body||'').length} bytes | ${(req.respB?.body||'').length} bytes |\n`;
  md += `| **Similarity** | ${sim}% | ← |\n\n`;
  const jsonA = tryParseJSON(req.respA?.body), jsonB = tryParseJSON(req.respB?.body);
  if (jsonA && jsonB) {
    const rows = diffJSON(jsonA,jsonB).filter(r=>r.changed||r.sensitive);
    if (rows.length>0) {
      md += `## Key Fields\n\n| Field | Session A | Session B | Changed |\n|---|---|---|---|\n`;
      rows.slice(0,20).forEach(r => { md += `| \`${r.key}\` | ${JSON.stringify(r.a)} | ${JSON.stringify(r.b)} | ${r.changed?'⚠ YES':'no'} |\n`; });
      md += '\n';
    }
  }
  md += `## Session B: \`${S.sessB?.type||'unknown'}\`\n\n---\n*IDOR Hunter — OWASP A01*\n`;
  return md;
}

/* ═══════════════════════════════════════════════════
   SESSION B FORM
═══════════════════════════════════════════════════ */
function renderSessBFields(type) {
  const c = document.getElementById('sb-fields');
  if (!c) return;
  if (type==='bearer') {
    c.innerHTML = `<div class="sf-row"><label>Paste the victim's JWT / Bearer Token</label><textarea id="sb-value" class="sf-input" placeholder="Paste full token here (eyJ...)" style="min-height:70px"></textarea></div>`;
  } else if (type==='cookie') {
    c.innerHTML = `<div class="sf-row"><label>Paste victim's Cookie header value</label><textarea id="sb-value" class="sf-input" placeholder="Paste cookies here (session=abc; auth=xyz)" style="min-height:70px"></textarea></div>`;
  } else if (type==='apikey') {
    c.innerHTML = `<div class="sf-row"><label>Header Name</label><input id="sb-keyname" class="sf-input" placeholder="X-API-Key" value="X-API-Key"></div>
      <div class="sf-row" style="margin-top:5px"><label>API Key (victim's)</label><input id="sb-value" class="sf-input" placeholder="Paste API key here"></div>`;
  } else if (type==='custom') {
    c.innerHTML = `<div class="sf-row"><label>Custom Headers — one per line: Name: Value</label><textarea id="sb-value" class="sf-input" placeholder="Authorization: Bearer eyJ...\nX-User-ID: 456\nCookie: session=abc" style="min-height:90px"></textarea></div>`;
  }
}

function saveSessB() {
  const type  = document.getElementById('sb-type')?.value;
  const value = document.getElementById('sb-value')?.value?.trim();
  if (!value) { setStatus('Paste a token in the field first', ''); return; }

  if (type==='custom') {
    const custom = value.split('\n').map(line => {
      const idx = line.indexOf(':');
      return idx<0 ? null : { k:line.slice(0,idx).trim(), v:line.slice(idx+1).trim() };
    }).filter(Boolean);
    S.sessB = { type, custom };
  } else if (type==='apikey') {
    const key = document.getElementById('sb-keyname')?.value?.trim()||'X-API-Key';
    S.sessB = { type, key, value };
  } else {
    S.sessB = { type, value };
  }

  const label = type==='bearer' ? 'Bearer …'+value.slice(-10)
    : type==='cookie' ? 'Cookie ('+value.split(';').length+' entries)'
    : type==='apikey' ? (S.sessB.key+': …'+value.slice(-6))
    : 'Custom: '+(S.sessB.custom?.length||0)+' headers';

  document.getElementById('sess-b-dot').classList.add('active');
  document.getElementById('sess-b-info').textContent = label;
  document.getElementById('sess-b-info').style.color = '';
  document.getElementById('dot-b').classList.add('configured');
  document.getElementById('status-b').textContent = type;
  document.getElementById('sess-b-form').classList.add('hidden');

  chrome.storage.local.set({ idorSessB: S.sessB });
  updateDashboardSteps(2, true);
  updateDashboardSteps(3, false);

  // Start engine: scan all already-captured requests
  ENGINE.stopped = false;
  enqueueAll();
  const q = ENGINE.queue.length;
  setStatus(q > 0 ? '⚡ Session B saved — engine started, ' + q + ' requests queued' : 'Session B saved — waiting for requests', 'scanning');
}

function loadSessB() {
  chrome.storage.local.get(['idorSessB'], data => {
    if (!data.idorSessB) return;
    S.sessB = data.idorSessB;
    document.getElementById('sess-b-dot').classList.add('active');
    document.getElementById('dot-b').classList.add('configured');
    document.getElementById('status-b').textContent = data.idorSessB.type;
    document.getElementById('sess-b-info').textContent = 'Session B: '+data.idorSessB.type+' (restored)';
    document.getElementById('sess-b-info').style.color = '';
    updateDashboardSteps(2, true);
    setStatus('Session B restored — auto-scan ON', '');
  });
}

/* ═══════════════════════════════════════════════════
   STATUS BAR
═══════════════════════════════════════════════════ */
function setStatus(msg, mode) {
  if (_statusTimer) { clearTimeout(_statusTimer); _statusTimer = null; }
  document.getElementById('st-state').textContent = msg;
  document.querySelector('.statusbar').className = 'statusbar' +
    (mode==='scanning' ? ' scanning' : mode==='found' ? ' found' : '');
  if (!mode || mode==='') {
    _statusTimer = setTimeout(() => {
      _statusTimer = null;
      const idle = S.sessB
        ? 'Ready · Session B: '+S.sessB.type+' · auto '+(S.autoScan?'ON':'OFF')
        : 'Configure Session B to begin · auto-scan ON';
      document.getElementById('st-state').textContent = idle;
    }, 6000);
  }
}

/* ═══════════════════════════════════════════════════
   EXPORT
═══════════════════════════════════════════════════ */
function exportAll() {
  const findings = [...S.requests.values()].filter(r => r.tested && r.score?.level && !['clean','pending'].includes(r.score.level));
  if (findings.length===0) { setStatus('No findings to export — run tests first', ''); return; }
  let md = `# IDOR Hunter — Report\n\n**Date:** ${new Date().toISOString()}\n**Findings:** ${findings.length}\n**Patterns tested:** ${ENGINE.testedPatterns.size}\n\n---\n\n`;
  findings.forEach((req,i) => { md += `## ${i+1}. ${req.score.level.toUpperCase()} — ${req.method} ${req.url}\n\n`+buildEvidenceMarkdown(req)+'\n\n---\n\n'; });
  downloadText('idor-report-'+Date.now()+'.md', md);
}

function downloadText(filename, text) {
  evalPage(`(()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([${JSON.stringify(text)}],{type:'text/markdown'}));a.download=${JSON.stringify(filename)};document.body.appendChild(a);a.click();a.remove();})()`).catch(()=>{});
}

/* ═══════════════════════════════════════════════════
   EVENT DELEGATION
═══════════════════════════════════════════════════ */
document.addEventListener('click', e => {
  const t = e.target.closest('[data-act]');
  if (t) {
    const act = t.dataset.act, id = t.dataset.id;
    if (act==='test-req') { runTest(id); return; }
    if (act==='retest-req') {
      const req = S.requests.get(id);
      if (req) { req.tested=false; req.score=null; req.respA=null; req.respB=null; }
      runTest(id); return;
    }
    if (act==='show-dashboard') { showDashboard(); return; }
    if (act==='copy-resp-a') { navigator.clipboard.writeText(S.requests.get(S.selected)?.respA?.body||'').catch(()=>{}); return; }
    if (act==='copy-resp-b') { navigator.clipboard.writeText(S.requests.get(S.selected)?.respB?.body||'').catch(()=>{}); return; }
    if (act==='copy-evidence') { const req=S.requests.get(S.selected); if(req) navigator.clipboard.writeText(buildEvidenceMarkdown(req)).catch(()=>{}); return; }
    if (act==='download-evidence') { const req=S.requests.get(S.selected); if(req) downloadText('idor-evidence-'+Date.now()+'.md',buildEvidenceMarkdown(req)); return; }
    return;
  }

  // Click on request item
  const item = e.target.closest('.req-item');
  if (item) { S.selected = item.dataset.id; renderReqList(); renderDetail(item.dataset.id); return; }

  // Click on activity feed row → open detail
  const dafRow = e.target.closest('[data-reqid]');
  if (dafRow) { const id = dafRow.dataset.reqid; S.selected=id; renderReqList(); renderDetail(id); return; }

  const fp = e.target.closest('.fp');
  if (fp) { document.querySelectorAll('.fp').forEach(p=>p.classList.remove('active')); fp.classList.add('active'); S.filter=fp.dataset.f; renderReqList(); return; }

  const tab = e.target.closest('.rp-tab');
  if (tab && !tab.dataset.act) { activateRpTab(tab.dataset.tab); return; }
});

/* ═══════════════════════════════════════════════════
   BUTTON WIRING
═══════════════════════════════════════════════════ */
document.getElementById('btn-config-b').addEventListener('click', () => {
  const form = document.getElementById('sess-b-form');
  const wasHidden = form.classList.contains('hidden');
  form.classList.toggle('hidden', !wasHidden);
  if (wasHidden && !document.getElementById('sb-value')) renderSessBFields(document.getElementById('sb-type')?.value||'bearer');
});

document.getElementById('sb-type')?.addEventListener('change', e => {
  const existing = document.getElementById('sb-value')?.value?.trim();
  if (existing && !confirm('Changing auth type will clear your token. Continue?')) {
    e.target.value = S.sessB?.type||'bearer'; return;
  }
  renderSessBFields(e.target.value);
});

document.getElementById('btn-save-sessb').addEventListener('click', saveSessB);

document.getElementById('btn-scan-all').addEventListener('click', runAllTests);
document.getElementById('btn-stop-engine').addEventListener('click', stopEngine);

document.getElementById('btn-clear-all').addEventListener('click', () => {
  S.requests.clear(); S.selected=null; S.scanning.clear(); recentSeen.clear();
  ENGINE.queue=[]; ENGINE.testedPatterns.clear(); ENGINE.activityLog=[];
  ENGINE.stats={queued:0,tested:0,skipped:0}; ENGINE.phase='idle'; ENGINE.stopped=false;
  renderReqList(); updateTopStats(); updateEngineUI(); updateDashboardStats(); renderDashboardFeed();
  chrome.runtime.sendMessage({ type:'idor-clear', tabId:chrome.devtools.inspectedWindow.tabId }).catch(()=>{});
  showDashboard();
  setStatus('Cleared — ready to scan', '');
});

document.getElementById('btn-export').addEventListener('click', exportAll);

document.getElementById('toggle-auto').addEventListener('change', e => {
  S.autoScan = e.target.checked;
  setStatus('Auto-scan '+(S.autoScan?'ON':'OFF'), '');
});

document.getElementById('toggle-only-interesting').addEventListener('change', e => {
  S.onlyInteresting = e.target.checked;
  setStatus(S.onlyInteresting ? 'Mode: interesting endpoints only' : 'Mode: all endpoints', '');
});

document.getElementById('req-filter').addEventListener('input', e => {
  S.filterText = e.target.value; renderReqList();
});

/* ═══════════════════════════════════════════════════
   INIT
═══════════════════════════════════════════════════ */
document.getElementById('dot-a').classList.add('active');
document.getElementById('status-a').textContent = 'Active';
renderSessBFields('bearer');
loadSessB();
updateTopStats();
updateEngineUI();
showDashboard();
setStatus('Ready — auto-scan ON · configure Session B to begin', '');

})();
