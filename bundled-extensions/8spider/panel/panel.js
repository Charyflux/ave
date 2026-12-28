'use strict';

// ══════════════════════════════════════════════
// UTILS
// ══════════════════════════════════════════════
const $   = id  => document.getElementById(id);
const qs  = sel => document.querySelector(sel);
const qsa = sel => [...document.querySelectorAll(sel)];
const esc = s   => String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const fmtBytes = b => { if(!b||b<0)return'—'; if(b<1024)return b+'B'; if(b<1048576)return(b/1024).toFixed(1)+'KB'; return(b/1048576).toFixed(1)+'MB'; };
const fmtDate  = ts => { try{return new Date(ts*1000).toLocaleString();}catch(e){return String(ts);} };
const on = (el, ev, fn) => el?.addEventListener(ev, fn);

function copyText(t) {
  if (navigator.clipboard?.writeText) { navigator.clipboard.writeText(t).catch(()=>copyFallback(t)); return; }
  copyFallback(t);
}
function copyFallback(t) {
  const a=document.createElement('textarea');a.value=t;a.style.cssText='position:fixed;opacity:0;top:0;left:0';
  document.body.appendChild(a);a.select();document.execCommand('copy');document.body.removeChild(a);
}
function flash(el, txt, delay=1400) {
  if(!el)return; const orig=el.textContent; el.textContent=txt;
  setTimeout(()=>el.textContent=orig, delay);
}

// ══════════════════════════════════════════════
// EVAL HELPERS
// ══════════════════════════════════════════════
function evalPage(code) {
  return new Promise(r => chrome.devtools.inspectedWindow.eval(code, (res,err) => r(err?null:res)));
}
async function fetchFromPage(url, opts={}) {
  const safeOpts = { method: opts.method||'GET', headers: opts.headers||{} };
  if (opts.body) safeOpts.body = opts.body;
  const code = `(async()=>{try{const r=await fetch(${JSON.stringify(url)},${JSON.stringify(safeOpts)});const t=await r.text();return{ok:r.ok,status:r.status,body:t};}catch(e){return{ok:false,error:e.message};}})()`;
  const res = await evalPage(code);
  if (!res) return {ok:false,error:'Eval failed'};
  return res;
}

// Reliable crawler fetch — sync IIFE stores result in page global, panel polls
let _cwId = 0;
async function crawlFetchUrl(url) {
  const id = '_cw' + (++_cwId);
  const code = `(function(){window._cwR=window._cwR||{};var c=new AbortController(),t=setTimeout(function(){c.abort();},12000);fetch(${JSON.stringify(url)},{method:'GET',credentials:'same-origin',redirect:'follow',signal:c.signal,headers:{'Accept':'text/html,application/json,*/*'}}).then(function(r){clearTimeout(t);return r.text().then(function(b){window._cwR[${JSON.stringify(id)}]={s:r.status,ok:r.ok,b:b.slice(0,500000)};});}).catch(function(e){clearTimeout(t);window._cwR[${JSON.stringify(id)}]={s:0,ok:false,e:e.message};});return 1;})()`;
  await evalPage(code);
  for (let i = 0; i < 180; i++) {
    const r = await evalPage(`window._cwR&&window._cwR[${JSON.stringify(id)}]`);
    if (r) { evalPage(`delete window._cwR[${JSON.stringify(id)}]`); return {ok:r.ok,status:r.s,body:r.b||'',error:r.e}; }
    await new Promise(w => setTimeout(w, 70));
  }
  return {ok:false, status:0, body:'', error:'Timeout'};
}

// ══════════════════════════════════════════════
// STATE
// ══════════════════════════════════════════════
const S = {
  view: 'scanner',
  tabs: [],
  activeTab: null,
  scanResult: null,
  supabase: null,
  netReqs: [],
  netSel: null,
  netPaused: false,
  netFilter: '',
  netTypeFilter: '',
  currentStore: 'local',
  srcRaw: '',
  srcMatches: [],
  srcMatchIdx: 0,
  inspCSS: null,
  netDtMode: 'req-headers',
  paramResult: null,
  paramFilter: '',
  paramCat: 'all',
  crawl: {
    running: false,
    pages: new Map(),   // url -> {status,title,params[],depth,ms}
    queue: [],
    allParams: new Map(), // param -> Set of source urls
    domain: '',
    startUrl: '',
    maxUrls: 80,
    maxDepth: 3,
    delay: 200,
    selectedUrl: null,
    statusFilter: 'all',
  },
};

// ══════════════════════════════════════════════
// SECRET PATTERNS
// ══════════════════════════════════════════════
const PATTERNS = [
  { id:'supabase-url',  name:'Supabase URL',       regex:/https:\/\/[a-z0-9]+\.supabase\.co(?:\/[^\s'"<>]*)*/gi, sev:'critical', cat:'supabase', icon:'🟢', color:'#3ecf8e' },
  { id:'supabase-key',  name:'Supabase Key',        regex:/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{0,}/g, sev:'critical', cat:'supabase', icon:'🔑', color:'#3ecf8e', isJWT:true },
  { id:'stripe-live',   name:'Stripe Secret Key',   regex:/sk_live_[A-Za-z0-9]{24,}/g,     sev:'critical', cat:'stripe',   icon:'💳', color:'#635bff' },
  { id:'stripe-pub',    name:'Stripe Public Key',   regex:/pk_live_[A-Za-z0-9]{24,}/g,     sev:'medium',   cat:'stripe',   icon:'💳', color:'#635bff' },
  { id:'stripe-test',   name:'Stripe Test Key',     regex:/sk_test_[A-Za-z0-9]{24,}/g,     sev:'low',      cat:'stripe',   icon:'💳', color:'#635bff' },
  { id:'aws-key',       name:'AWS Access Key',      regex:/AKIA[0-9A-Z]{16}/g,              sev:'critical', cat:'aws',      icon:'☁️', color:'#ff9900' },
  { id:'google-api',    name:'Google API Key',      regex:/AIza[0-9A-Za-z_-]{35}/g,        sev:'high',     cat:'google',   icon:'🔍', color:'#4285f4' },
  { id:'firebase-url',  name:'Firebase URL',        regex:/https:\/\/[a-z0-9-]+\.firebaseio\.com/gi, sev:'high', cat:'firebase', icon:'🔥', color:'#ffca28' },
  { id:'openai',        name:'OpenAI Key',          regex:/sk-(?:proj-)?[A-Za-z0-9]{48,}/g, sev:'critical', cat:'ai',      icon:'🤖', color:'#74aa9c' },
  { id:'anthropic',     name:'Anthropic Key',       regex:/sk-ant-[A-Za-z0-9_-]{80,}/g,    sev:'critical', cat:'ai',       icon:'🤖', color:'#d4a574' },
  { id:'github-token',  name:'GitHub Token',        regex:/gh[opsr]_[A-Za-z0-9]{36,}/g,    sev:'critical', cat:'github',   icon:'🐙', color:'#f0f6fc' },
  { id:'sendgrid',      name:'SendGrid Key',        regex:/SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g, sev:'high', cat:'email', icon:'📧' },
  { id:'mapbox',        name:'Mapbox Token',        regex:/pk\.eyJ1[A-Za-z0-9._-]{40,}/g,  sev:'medium',   cat:'maps',     icon:'🗺' },
  { id:'postgres',      name:'PostgreSQL URL',      regex:/postgres(?:ql)?:\/\/[^:@\s]+:[^@\s]+@[^\s/]+\/\w+/gi, sev:'critical', cat:'db', icon:'🐘' },
  { id:'mongodb',       name:'MongoDB URL',         regex:/mongodb(?:\+srv)?:\/\/[^:@\s]+:[^@\s]+@[^\s/]+/gi, sev:'critical', cat:'db', icon:'🍃' },
  { id:'jwt',           name:'JWT Token',           regex:/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{0,}/g, sev:'high', cat:'auth', icon:'🎟', color:'#a78bfa', isJWT:true },
  { id:'bearer',        name:'Bearer Token',        regex:/Bearer\s+([A-Za-z0-9._-]{30,})/g, sev:'medium', cat:'auth',     icon:'🔐' },
];
const SEV_ORDER  = { critical:0, high:1, medium:2, low:3 };
const SEV_COLORS = { critical:'var(--red)', high:'var(--aws)', medium:'var(--yellow)', low:'var(--teal)' };

// ══════════════════════════════════════════════
// EVENT DELEGATION — sidebar & editor (no inline onclick)
// ══════════════════════════════════════════════
document.addEventListener('click', e => {
  const t = e.target.closest('[data-act]');
  if (!t) return;
  const act = t.dataset.act;
  e.stopPropagation();

  switch(act) {
    // Activity bar
    case 'view': switchView(t.dataset.v); break;

    // Sidebar common
    case 'toggle-sec': {
      const body = $(t.dataset.id);
      if (!body) return;
      const hidden = body.classList.toggle('hidden');
      t.classList.toggle('open', !hidden);
      break;
    }

    // Scanner
    case 'open-secret':   openSecretDetail(parseInt(t.dataset.idx)); break;
    case 'open-supabase': openSupabaseExplorer(); break;
    case 'scan':          runScan(); break;

    // Explorer
    case 'switch-view':   switchToView(t.dataset.v); break;
    case 'load-src':      openSourceTab(t.dataset.what); break;
    case 'open-js-src':   openJsSrcTab(t.dataset.src, t.dataset.name); break;

    // Source sidebar
    case 'src-full':  openSourceTab('document.documentElement.outerHTML'); break;
    case 'src-body':  openSourceTab('document.body.innerHTML'); break;
    case 'src-head':  openSourceTab('document.head.innerHTML'); break;

    // Storage
    case 'set-store': setStore(t.dataset.store); break;

    // Inspector sidebar
    case 'pick-el':     pickElement(); break;
    case 'refresh-el':  inspectElement(); break;

    // Params
    case 'extract-params': extractParams(); break;
    case 'param-cat':   setParamCat(t.dataset.cat); break;

    // Crawler
    case 'crawl-start':  startCrawl(); break;
    case 'crawl-stop':   stopCrawl(); break;
    case 'crawl-url':    selectCrawlUrl(t.dataset.url); break;
    case 'crawl-copy':   copyCrawlWordlist(); break;
    case 'crawl-dl':     downloadCrawlWordlist(); break;
    case 'crawl-filter': S.crawl.statusFilter=t.dataset.sf||'all'; updateCrawlerPane(); break;

    // Tabs
    case 'close-tab':   closeTab(t.dataset.pane); break;
    case 'activate-tab': activateTab(t.dataset.pane); break;
  }
});

// ══════════════════════════════════════════════
// ACTIVITY BAR
// ══════════════════════════════════════════════
qsa('.act').forEach(btn => on(btn, 'click', () => switchView(btn.dataset.v)));

function switchView(view) {
  S.view = view;
  qsa('.act').forEach(b => b.classList.toggle('active', b.dataset.v===view));
  const titles = { scanner:'SECURITY SCANNER', explorer:'EXPLORER', network:'NETWORK', source:'PAGE SOURCE', storage:'STORAGE', inspector:'ELEMENT INSPECTOR', params:'PARAMETER EXTRACTOR', crawler:'SITE CRAWLER' };
  $('sb-title').textContent = titles[view]||view.toUpperCase();
  const btn = $('sb-action');
  btn.onclick = null;
  renderSidebar(view);
}

function switchToView(v) { switchView(v); }

// ══════════════════════════════════════════════
// SIDEBAR ROUTER
// ══════════════════════════════════════════════
function renderSidebar(v) {
  const btn = $('sb-action');
  const handlers = {
    scanner:  [()=>runScan(),              renderScannerSidebar],
    explorer: [()=>renderExplorerSidebar(),renderExplorerSidebar],
    network:  [()=>{ clearNetwork(); renderNetworkSidebar(); }, renderNetworkSidebar],
    source:   [()=>openSourceTab('document.documentElement.outerHTML'), renderSourceSidebar],
    storage:  [()=>loadStorage(),          renderStorageSidebar],
    inspector:[()=>inspectElement(),       renderInspectorSidebar],
    params:   [()=>extractParams(),        renderParamsSidebar],
    crawler:  [()=>openCrawlerPane(),      renderCrawlerSidebar],
  };
  const [btnFn, renderFn] = handlers[v]||[null, ()=>{}];
  if (btnFn) btn.onclick = btnFn;
  renderFn();
}

// ══════════════════════════════════════════════
// SCANNER SIDEBAR
// ══════════════════════════════════════════════
function renderScannerSidebar() {
  const body = $('sb-body');
  if (!S.scanResult) {
    body.innerHTML = '<div class="sb-empty"><div class="sb-empty-icon spin">🛡</div><div class="sb-empty-text">Scanning…</div></div>';
    return;
  }
  const { secrets } = S.scanResult;
  if (!secrets.length) {
    body.innerHTML = '<div class="sb-empty"><div class="sb-empty-icon">✅</div><div class="sb-empty-text">No secrets detected</div></div>';
    return;
  }

  const byCat = {};
  secrets.forEach(s => { (byCat[s.cat]||(byCat[s.cat]=[])).push(s); });

  let html = '';
  if (byCat.supabase) {
    html += `<div style="background:rgba(62,207,142,.07);border-bottom:1px solid rgba(62,207,142,.2);padding:6px 8px;">
      <div style="font-size:10px;font-weight:700;color:var(--supabase);letter-spacing:.5px;margin-bottom:5px;">🟢 SUPABASE DETECTED</div>
      <button class="toolbar-btn" style="font-size:11px;width:100%;border-color:var(--supabase);color:var(--supabase)" data-act="open-supabase">🗄 Open Explorer</button>
    </div>`;
  }

  ['critical','high','medium','low'].forEach(sev => {
    const ss = secrets.filter(s=>s.sev===sev);
    if (!ss.length) return;
    const id = 'sec-'+sev;
    html += `<div class="tree-section">
      <div class="tree-section-head open" data-act="toggle-sec" data-id="${id}">
        <span class="chevron">›</span>
        <span style="color:${SEV_COLORS[sev]};font-size:9px">●</span>
        <span>${sev.toUpperCase()}</span>
        <span class="tree-item-badge ${sev}" style="margin-left:auto">${ss.length}</span>
      </div>
      <div class="tree-section-body" id="${id}">
        ${ss.map(s => `
          <div class="tree-item${s.cat==='supabase'?' tree-supabase':''}" data-act="open-secret" data-idx="${secrets.indexOf(s)}">
            <span class="tree-item-ico">${s.icon||'🔑'}</span>
            <span class="tree-item-name" title="${esc(s.value.slice(0,80))}">${esc(s.name)}</span>
            ${s.isJWT?'<span class="tree-item-badge info">JWT</span>':''}
          </div>`).join('')}
      </div>
    </div>`;
  });
  body.innerHTML = html;
}

// ══════════════════════════════════════════════
// SCANNER — CORE
// ══════════════════════════════════════════════
async function runScan() {
  S.scanResult = null;
  const sb = qs('.statusbar');
  if (sb) sb.className = 'statusbar scanning';
  $('st-scan-state').textContent = '🛡 Scanning…';
  if (S.view==='scanner') renderScannerSidebar();

  const sources = await evalPage(`(function(){
    const BORING=new Set(['undefined','null','NaN','Infinity','location','history','document',
      'window','navigator','screen','performance','console','chrome','globalThis','self','top',
      'parent','opener','frames','localStorage','sessionStorage','indexedDB','caches','crypto',
      'fetch','XMLHttpRequest','WebSocket','Worker','Blob','File','URL','Promise','JSON','Math',
      'Date','Array','Object','String','Number','Boolean','Symbol','BigInt','Error','Map','Set',
      'WeakMap','WeakSet','Proxy','Reflect','atob','btoa','clearInterval','clearTimeout',
      'setInterval','setTimeout','requestAnimationFrame','cancelAnimationFrame','addEventListener',
      'removeEventListener','alert','confirm','prompt','open','close','focus','blur','scroll',
      'print','getComputedStyle','matchMedia','devicePixelRatio','innerHeight','innerWidth',
      'outerHeight','outerWidth','pageXOffset','pageYOffset','scrollX','scrollY','screenX',
      'screenY','status','name','closed','length','customElements','visualViewport',
      'Notification','speechSynthesis','trustedTypes','event','returnValue']);
    const src=[];
    try{for(const k of Object.getOwnPropertyNames(window)){if(BORING.has(k)||k.startsWith('webkit')||k.length>80)continue;try{const v=window[k];if(typeof v==='string'&&v.length>=8&&v.length<=5000)src.push({w:'global:'+k,t:k+'='+v});else if(v&&typeof v==='object'&&!Array.isArray(v)){try{src.push({w:'obj:'+k,t:JSON.stringify(v,null,0).slice(0,3000)});}catch(e){}}}catch(e){}}}catch(e){}
    try{for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);src.push({w:'localStorage:'+k,t:k+'='+localStorage.getItem(k)});}}catch(e){}
    try{for(let i=0;i<sessionStorage.length;i++){const k=sessionStorage.key(i);src.push({w:'sessionStorage:'+k,t:k+'='+sessionStorage.getItem(k)});}}catch(e){}
    try{src.push({w:'cookies',t:document.cookie});}catch(e){}
    try{[...document.querySelectorAll('meta')].forEach(m=>src.push({w:'meta',t:(m.name||m.getAttribute('property')||'')+'='+m.content}));}catch(e){}
    try{[...document.querySelectorAll('script:not([src])')].slice(0,20).forEach((s,i)=>src.push({w:'script#'+i,t:(s.textContent||'').slice(0,10000)}));}catch(e){}
    try{src.push({w:'html',t:document.documentElement.outerHTML.slice(0,30000)});}catch(e){}
    return src;
  })()`);

  if (!sources) {
    $('st-scan-state').textContent='⚠ Scan failed — click ↻ to retry';
    return;
  }

  const secrets=[], seen=new Set();
  sources.forEach(src => {
    PATTERNS.forEach(p => {
      const re = new RegExp(p.regex.source, p.regex.flags.replace(/[^gi]/g,'')||'g');
      let m;
      while ((m=re.exec(src.t))!==null && secrets.length<200) {
        const val=m[0].trim();
        if (val.length<8) continue;
        const dedup=p.id+':'+val.slice(0,50);
        if (seen.has(dedup)) continue;
        seen.add(dedup);
        secrets.push({ patternId:p.id, name:p.name, sev:p.sev, cat:p.cat, icon:p.icon||'🔑', color:p.color, isJWT:!!p.isJWT, value:val, source:src.w });
      }
    });
  });
  secrets.sort((a,b)=>(SEV_ORDER[a.sev]||9)-(SEV_ORDER[b.sev]||9));

  // Detect Supabase
  const sbUrl = secrets.find(s=>s.patternId==='supabase-url');
  const sbKey = secrets.find(s=>s.isJWT && s.cat==='supabase');
  if (sbUrl) {
    const urlM = sbUrl.value.match(/https:\/\/[a-z0-9]+\.supabase\.co/i);
    S.supabase = { url: urlM?urlM[0]:sbUrl.value, key: sbKey?.value||'' };
  }

  S.scanResult = { secrets };

  const crit = secrets.filter(s=>s.sev==='critical').length;
  const badge = $('badge-scanner');
  if (badge) { badge.textContent=secrets.length; badge.classList.toggle('hidden',!secrets.length); }

  const bar = qs('.statusbar');
  if (bar) bar.className = 'statusbar'+(S.supabase?' supabase':crit?' critical':'');
  $('st-scan-state').textContent = secrets.length ? `🛡 ${secrets.length} secrets` : '✅ Clean';
  const stSupa = $('st-supabase'), stCrit = $('st-critical');
  if (stSupa) stSupa.classList.toggle('hidden', !S.supabase);
  if (stCrit) { stCrit.classList.toggle('hidden', !crit); if(crit) stCrit.textContent=`🔴 ${crit} critical`; }

  if (S.view==='scanner') renderScannerSidebar();
}

// ══════════════════════════════════════════════
// SECRET DETAIL
// ══════════════════════════════════════════════
function openSecretDetail(idx) {
  const s = S.scanResult?.secrets[idx];
  if (!s) return;
  openTab('secret-'+idx, s.name, s.icon||'🔑', pane => {
    if (s.isJWT) { renderJWTPanel(pane, s.value); return; }
    pane.innerHTML = `<div class="secret-panel">
      <div class="secret-hero">
        <div class="secret-icon-wrap" style="background:${s.color||'var(--bg2)'}22">${s.icon||'🔑'}</div>
        <div class="secret-hero-info">
          <div class="secret-name">${esc(s.name)}</div>
          <div class="secret-source">Found in: ${esc(s.source)}</div>
          <div style="margin-top:6px"><span class="severity-badge sev-${s.sev}">${s.sev.toUpperCase()}</span></div>
        </div>
      </div>
      <div class="secret-value-block">
        <div class="svb-label">Value</div>
        <div class="svb-value"><span id="sv-val">${esc(s.value)}</span><button class="svb-copy" id="btn-copy-sv">⎘ Copy</button></div>
      </div>
      <div class="secret-value-block">
        <div class="svb-label">Source</div>
        <div class="svb-value" style="color:var(--blue)">${esc(s.source)}</div>
      </div>
      <div class="secret-actions">
        <button class="action-btn primary" id="btn-build-req">🔨 Build Request</button>
        ${s.cat==='supabase'?'<button class="action-btn success" id="btn-supa-exp">🗄 Supabase Explorer</button>':''}
      </div>
    </div>`;
    on(pane.querySelector('#btn-copy-sv'), 'click', () => { copyText(s.value); flash(pane.querySelector('#btn-copy-sv'), '✅ Copied'); });
    on(pane.querySelector('#btn-build-req'), 'click', () => openRequestBuilder({ value:s.value, isJWT:s.isJWT }));
    on(pane.querySelector('#btn-supa-exp'), 'click', openSupabaseExplorer);
  });
}

// ══════════════════════════════════════════════
// JWT DECODER
// ══════════════════════════════════════════════
function renderJWTPanel(pane, token) {
  let header={}, payload={}, expired=false, valid=null;
  try {
    const parts = token.split('.');
    header  = JSON.parse(atob(parts[0].replace(/-/g,'+').replace(/_/g,'/')));
    payload = JSON.parse(atob(parts[1].replace(/-/g,'+').replace(/_/g,'/')));
    if (payload.exp) { expired=Math.floor(Date.now()/1000)>payload.exp; valid=!expired; }
  } catch {}

  const isSupabase = payload.iss && String(payload.iss).includes('supabase');
  pane.innerHTML = `<div class="jwt-panel">
    <div class="jwt-header">
      <div class="jwt-title">
        🎟 JWT Token
        ${valid===true?'<span class="jwt-status jwt-valid">✅ VALID</span>':valid===false?'<span class="jwt-status jwt-expired">❌ EXPIRED</span>':''}
        ${isSupabase?'<span class="jwt-status" style="background:rgba(62,207,142,.15);color:var(--supabase)">🟢 SUPABASE</span>':''}
      </div>
      <div class="jwt-parts">
        <span class="jwt-p jwt-p-header">${esc(token.split('.')[0]||'')}</span>
        <span class="jwt-p-dot">.</span>
        <span class="jwt-p jwt-p-payload">${esc(token.split('.')[1]||'')}</span>
        <span class="jwt-p-dot">.</span>
        <span class="jwt-p jwt-p-sig">${esc(token.split('.')[2]||'')}</span>
      </div>
    </div>
    <div class="jwt-sections">
      <div class="jwt-section">
        <div class="jwt-section-title">HEADER</div>
        <div class="jwt-claims">${Object.entries(header).map(([k,v])=>`<div class="claim-row"><span class="claim-key">"${esc(k)}"</span><span class="claim-val">${esc(JSON.stringify(v))}</span></div>`).join('')}</div>
      </div>
      <div class="jwt-section">
        <div class="jwt-section-title">PAYLOAD</div>
        <div class="jwt-claims">${Object.entries(payload).map(([k,v])=>{
          let hint='',cls='claim-val';
          if(k==='exp'||k==='iat'||k==='nbf'){hint=fmtDate(v);if(k==='exp')cls=v<Date.now()/1000?'claim-val claim-exp-expired':'claim-val claim-exp-valid';}
          return`<div class="claim-row"><span class="claim-key">"${esc(k)}"</span><span class="${cls}">${esc(JSON.stringify(v))}</span>${hint?`<span class="claim-hint">${esc(hint)}</span>`:''}</div>`;
        }).join('')}</div>
      </div>
      <div class="jwt-section">
        <div class="jwt-section-title">ACTIONS</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;padding:4px 0">
          <button class="action-btn primary" id="jwt-build-req">🔨 Build Request</button>
          <button class="action-btn" id="jwt-copy">⎘ Copy Token</button>
          ${isSupabase?'<button class="action-btn success" id="jwt-open-supa">🗄 Supabase Explorer</button>':''}
        </div>
      </div>
    </div>
  </div>`;

  on(pane.querySelector('#jwt-build-req'), 'click', () => openRequestBuilder({ value:token, isJWT:true }));
  on(pane.querySelector('#jwt-copy'), 'click', e => { copyText(token); flash(e.currentTarget, '✅ Copied'); });
  on(pane.querySelector('#jwt-open-supa'), 'click', openSupabaseExplorer);
}

// ══════════════════════════════════════════════
// REQUEST BUILDER
// ══════════════════════════════════════════════
function openRequestBuilder(preset={}) {
  const tabId = 'req-builder-'+Date.now();
  openTab(tabId, 'Request Builder', '🔨', pane => renderRequestBuilderPane(pane, preset));
}

function renderRequestBuilderPane(pane, preset={}) {
  const jwt = preset.value && preset.isJWT ? preset.value : '';
  const url = S.supabase?.url ? S.supabase.url+'/rest/v1/' : '';
  pane.innerHTML = `<div class="req-panel scroll" style="max-width:800px">
    <div style="font-size:14px;font-weight:600;color:var(--text);margin-bottom:4px">🔨 Request Builder</div>
    <div style="font-size:11px;color:var(--text3);margin-bottom:16px">Execute requests from the page context (bypasses CORS)</div>
    <div><div class="req-label">Method & URL</div>
      <div class="req-row">
        <select class="req-select" id="rq-method"><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option></select>
        <input class="req-input" id="rq-url" value="${esc(url)}" placeholder="https://…">
      </div>
    </div>
    <div><div class="req-label">Headers</div>
      <div id="rq-headers">
        ${jwt?`<div class="req-header-row"><input class="req-input req-header-name" value="Authorization"><input class="req-input req-header-val" value="Bearer ${esc(jwt)}"></div>`:''}
        ${S.supabase?.key&&jwt?`<div class="req-header-row"><input class="req-input req-header-name" value="apikey"><input class="req-input req-header-val" value="${esc(S.supabase.key)}"></div>`:''}
        <div class="req-header-row"><input class="req-input req-header-name" placeholder="Header name"><input class="req-input req-header-val" placeholder="Header value"></div>
      </div>
      <button class="toolbar-btn" id="rq-add-hdr" style="margin-top:4px">+ Add Header</button>
    </div>
    <div><div class="req-label">Body (JSON)</div>
      <textarea class="req-textarea" id="rq-body" placeholder="{}"></textarea>
    </div>
    <div style="display:flex;gap:8px;align-items:center;margin-top:4px">
      <button class="action-btn primary" id="rq-send">▶ Execute</button>
      <button class="action-btn" id="rq-clear-resp">✕ Clear</button>
      <span id="rq-loading" style="font-size:11px;color:var(--text3);display:none"><span class="spin">⬡</span> Sending…</span>
    </div>
    <div id="rq-response" class="req-response" style="display:none">
      <div class="req-response-head">
        RESPONSE <span id="rq-status"></span>
        <span id="rq-time" style="margin-left:auto;color:var(--text3)"></span>
        <button class="svb-copy" id="rq-copy-resp" style="position:static;margin-left:8px">⎘ Copy</button>
      </div>
      <div class="req-response-body scroll" id="rq-resp-body"></div>
    </div>
  </div>`;

  on(pane.querySelector('#rq-add-hdr'), 'click', () => {
    const row=document.createElement('div'); row.className='req-header-row';
    row.innerHTML='<input class="req-input req-header-name" placeholder="Header name"><input class="req-input req-header-val" placeholder="Header value">';
    pane.querySelector('#rq-headers').appendChild(row);
  });
  on(pane.querySelector('#rq-clear-resp'), 'click', () => { pane.querySelector('#rq-response').style.display='none'; });
  on(pane.querySelector('#rq-copy-resp'), 'click', e => { copyText(pane.querySelector('#rq-resp-body').textContent); flash(e.currentTarget,'✅'); });
  on(pane.querySelector('#rq-send'), 'click', async () => {
    const method = pane.querySelector('#rq-method').value;
    const url    = pane.querySelector('#rq-url').value.trim();
    if (!url) return;
    const headers = {};
    pane.querySelectorAll('#rq-headers .req-header-row').forEach(row => {
      const [n,v]=row.querySelectorAll('input'); if(n?.value&&v?.value) headers[n.value.trim()]=v.value.trim();
    });
    const body = pane.querySelector('#rq-body').value.trim();
    if (body && !headers['Content-Type']) headers['Content-Type']='application/json';
    pane.querySelector('#rq-loading').style.display='flex';
    pane.querySelector('#rq-send').disabled=true;
    const t0=Date.now();
    const opts={method,headers};
    if(body&&!['GET','HEAD'].includes(method)) opts.body=body;
    const res = await fetchFromPage(url, opts);
    const ms = Date.now()-t0;
    pane.querySelector('#rq-loading').style.display='none';
    pane.querySelector('#rq-send').disabled=false;
    pane.querySelector('#rq-response').style.display='block';
    pane.querySelector('#rq-time').textContent=ms+'ms';
    pane.querySelector('#rq-status').innerHTML=res.ok?`<span class="status-ok2">${res.status}</span>`:`<span class="status-err2">${res.error||res.status}</span>`;
    try{ pane.querySelector('#rq-resp-body').textContent=JSON.stringify(JSON.parse(res.body),null,2); }
    catch{ pane.querySelector('#rq-resp-body').textContent=res.body||res.error||'No response'; }
  });
}

// ══════════════════════════════════════════════
// SUPABASE EXPLORER
// ══════════════════════════════════════════════
function openSupabaseExplorer() {
  if (!S.supabase?.url) { alert('Supabase URL not detected. Run scanner first.'); return; }
  openTab('supabase-explorer', 'Supabase Explorer', '🟢', pane => renderSupabasePane(pane));
}

async function renderSupabasePane(pane) {
  const { url, key } = S.supabase;
  pane.innerHTML = `<div class="supa-panel">
    <div class="supa-header">
      <div class="supa-title">🟢 Supabase Explorer</div>
      <div class="supa-url">${esc(url)}</div>
      ${key?`<div style="margin-top:5px;font-size:10px;color:var(--text3)">Key: <span style="color:var(--orange);font-family:var(--mono)">${esc(key.slice(0,40))}…</span></div>`:''}
    </div>
    <div id="supa-conn-bar" style="padding:8px 16px;background:var(--bg1);border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px">
      <span class="spin">⬡</span><span style="font-size:11px;color:var(--text3)">Connecting…</span>
    </div>
    <div class="supa-layout">
      <div class="supa-sidebar" id="supa-table-list">
        <div class="sb-empty"><div class="sb-empty-text">Loading…</div></div>
      </div>
      <div class="supa-main">
        <div class="supa-main-toolbar" id="supa-main-tb">
          <span style="font-size:11px;color:var(--text3)">Select a table</span>
        </div>
        <div class="supa-result scroll" id="supa-result">
          <div class="empty-state"><div class="empty-ico">🗄</div><div class="empty-sub">Select a table</div></div>
        </div>
      </div>
    </div>
  </div>`;

  const schemaRes = await fetchFromPage(`${url}/rest/v1/`, { headers:{ apikey:key, Authorization:`Bearer ${key}`, Accept:'application/json' } });

  const connBar = pane.querySelector('#supa-conn-bar');
  if (!schemaRes.ok) {
    connBar.innerHTML=`<span style="color:var(--red)">❌ Failed: ${esc(schemaRes.error||String(schemaRes.status))}</span>`;
    return;
  }

  let tables=[];
  try {
    const schema=JSON.parse(schemaRes.body);
    tables=Object.keys(schema.paths||schema.definitions||{}).map(p=>p.replace(/^\//,'').split('?')[0]).filter(t=>t&&!t.includes('/')).filter((t,i,a)=>a.indexOf(t)===i).sort();
    S.supabase.tables=tables;
  } catch {}

  connBar.innerHTML=`<span style="color:var(--supabase);font-size:11px">✅ Connected · ${tables.length} tables</span>
    <button class="toolbar-btn primary" style="margin-left:auto;font-size:10px" id="supa-open-req">🔨 Query Builder</button>`;
  on(connBar.querySelector('#supa-open-req'), 'click', () => openRequestBuilder({}));

  const listEl = pane.querySelector('#supa-table-list');
  listEl.innerHTML = tables.length
    ? tables.map(t=>`<div class="supa-table-item" data-table="${esc(t)}">📋 ${esc(t)}</div>`).join('')
    : '<div class="sb-empty"><div class="sb-empty-text">No tables found<br><small>Check key permissions</small></div></div>';

  listEl.addEventListener('click', async e => {
    const item = e.target.closest('[data-table]');
    if (!item) return;
    const tableName = item.dataset.table;
    listEl.querySelectorAll('[data-table]').forEach(el=>el.classList.toggle('active', el===item));
    await queryTable(pane, tableName);
  });
}

async function queryTable(pane, tableName) {
  const { url, key } = S.supabase||{};
  if (!url||!key) return;

  const tb = pane.querySelector('#supa-main-tb');
  const result = pane.querySelector('#supa-result');
  if (!tb||!result) return;

  tb.innerHTML=`<span style="font-family:var(--mono);font-size:12px;color:var(--teal)">📋 ${esc(tableName)}</span>
    <input class="toolbar-search" id="supa-limit" value="50" style="width:56px;text-align:center;margin-left:8px" title="Row limit">
    <button class="toolbar-btn primary" id="supa-run" style="font-size:11px">▶ Run</button>
    <span class="spacer"></span><span id="supa-row-cnt" style="font-size:11px;color:var(--text3)"></span>`;
  result.innerHTML='<div class="empty-state"><div class="empty-ico spin">⬡</div><div class="empty-sub">Querying…</div></div>';

  const doQuery = async () => {
    const limit = parseInt(tb.querySelector('#supa-limit')?.value)||50;
    result.innerHTML='<div class="empty-state"><div class="empty-ico spin">⬡</div><div class="empty-sub">Querying…</div></div>';
    const res = await fetchFromPage(
      `${url}/rest/v1/${tableName}?select=*&limit=${limit}`,
      { headers:{ apikey:key, Authorization:`Bearer ${key}`, Accept:'application/json', Range:`0-${limit-1}` } }
    );
    if (!res.ok) { result.innerHTML=`<div class="empty-state"><div class="empty-ico">❌</div><div class="empty-sub">${esc(res.error||'Query failed')}</div></div>`; return; }
    let rows=[];
    try { rows=JSON.parse(res.body); } catch { result.innerHTML=`<pre style="padding:12px;font-family:var(--mono);font-size:11px;color:var(--orange);white-space:pre-wrap">${esc(res.body)}</pre>`; return; }
    if (!Array.isArray(rows)||!rows.length) { result.innerHTML='<div class="empty-state"><div class="empty-ico">📭</div><div class="empty-sub">No rows</div></div>'; return; }
    const cnt=tb.querySelector('#supa-row-cnt'); if(cnt) cnt.textContent=rows.length+' rows';
    const cols=Object.keys(rows[0]);
    result.innerHTML=`<table class="data-table"><thead><tr>${cols.map(c=>`<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows.map(row=>`<tr>${cols.map(c=>{const v=row[c];if(v===null)return`<td class="td-null">null</td>`;if(typeof v==='number')return`<td class="td-num">${esc(v)}</td>`;if(typeof v==='boolean')return`<td class="td-bool">${esc(v)}</td>`;const s=typeof v==='string'?v:JSON.stringify(v);return`<td class="td-str" title="${esc(s)}">${esc(s.slice(0,80))}${s.length>80?'…':''}</td>`;}).join('')}</tr>`).join('')}</tbody></table>`;
  };
  on(tb.querySelector('#supa-run'), 'click', doQuery);
  await doQuery();
}

// ══════════════════════════════════════════════
// EXPLORER SIDEBAR
// ══════════════════════════════════════════════
async function renderExplorerSidebar() {
  const body=$('sb-body');
  body.innerHTML='<div class="sb-empty"><div class="sb-empty-icon spin">📁</div><div class="sb-empty-text">Loading…</div></div>';
  const info=await evalPage(`({url:location.href,title:document.title,htmlSize:document.documentElement.outerHTML.length,scripts:[...document.querySelectorAll('script[src]')].map(s=>({name:s.src.split('/').pop().split('?')[0].slice(0,30)||'script.js',src:s.src})).slice(0,20)})`);
  if(!info){body.innerHTML='<div class="sb-empty"><div class="sb-empty-text">Failed</div></div>';return;}
  const host=(()=>{try{return new URL(info.url).hostname;}catch(e){return'';}})();
  if($('st-url'))$('st-url').textContent=host;
  body.innerHTML=`<div class="tree-section">
    <div class="tree-section-head open" data-act="toggle-sec" data-id="exp-root">
      <span class="chevron">›</span>📄 ${esc(info.title||'Untitled')}
    </div>
    <div class="tree-section-body" id="exp-root">
      <div class="tree-item" data-act="src-full">
        <span class="tree-item-ico">📄</span>
        <span class="tree-item-name">index.html</span>
        <span class="tree-item-badge info">${fmtBytes(info.htmlSize)}</span>
      </div>
      <div class="tree-section">
        <div class="tree-section-head open" data-act="toggle-sec" data-id="exp-js">
          <span class="chevron">›</span>📁 scripts
          <span class="tree-item-badge info" style="margin-left:auto">${info.scripts.length}</span>
        </div>
        <div class="tree-section-body" id="exp-js">
          ${info.scripts.map(s=>`<div class="tree-item" data-act="open-js-src" data-src="${esc(s.src)}" data-name="${esc(s.name)}">
            <span class="tree-item-ico">📜</span>
            <span class="tree-item-name" title="${esc(s.src)}">${esc(s.name)}</span>
          </div>`).join('')}
        </div>
      </div>
      <div class="tree-item" data-act="switch-view" data-v="network">
        <span class="tree-item-ico">🌐</span><span class="tree-item-name">Network</span>
        <span class="tree-item-badge info">${S.netReqs.length}</span>
      </div>
      <div class="tree-item" data-act="switch-view" data-v="storage">
        <span class="tree-item-ico">🗄</span><span class="tree-item-name">Storage</span>
      </div>
      <div class="tree-item" data-act="switch-view" data-v="scanner">
        <span class="tree-item-ico">🛡</span><span class="tree-item-name">Secrets</span>
        <span class="tree-item-badge ${(S.scanResult?.secrets.length||0)?'critical':'low'}">${S.scanResult?.secrets.length||0}</span>
      </div>
    </div>
  </div>`;
}

// ══════════════════════════════════════════════
// NETWORK SIDEBAR & PANE
// ══════════════════════════════════════════════
function renderNetworkSidebar() {
  $('sb-body').innerHTML='<div class="sb-empty"><div class="sb-empty-icon">🌐</div><div class="sb-empty-text">Requests appear here as you browse</div></div>';
  openNetworkTab();
}

function openNetworkTab() {
  // Always force re-open
  const existing = S.tabs.find(t=>t.id==='network-main');
  if (existing) { activateTab(existing.paneId); return; }
  openTab('network-main','Network Monitor','🌐', pane => renderNetworkPane(pane));
}

function renderNetworkPane(pane) {
  pane.innerHTML=`<div class="net-pane">
    <div class="net-toolbar">
      <button class="toolbar-btn danger" id="net-clear">✕ Clear</button>
      <button class="toolbar-btn" id="net-pause">⏸ Pause</button>
      <div class="toolbar-sep"></div>
      <input class="toolbar-search" id="net-search" placeholder="Filter…" style="max-width:200px">
      <div class="toolbar-sep"></div>
      <button class="toolbar-btn active" data-nf="">ALL</button>
      <button class="toolbar-btn" data-nf="xhr">XHR</button>
      <button class="toolbar-btn" data-nf="fetch">Fetch</button>
      <button class="toolbar-btn" data-nf="script">JS</button>
      <button class="toolbar-btn" data-nf="stylesheet">CSS</button>
      <span class="spacer"></span>
      <span id="net-count" style="font-size:11px;color:var(--text3)">0 requests</span>
    </div>
    <div class="scroll" id="net-wrap" style="flex:1">
      <table class="net-table">
        <thead><tr>
          <th style="width:26px">#</th>
          <th style="min-width:200px">URL</th>
          <th style="width:55px">Method</th>
          <th style="width:50px;text-align:center">Status</th>
          <th style="width:60px">Type</th>
          <th style="width:58px;text-align:right">Size</th>
          <th style="width:62px;text-align:right">Time</th>
        </tr></thead>
        <tbody id="net-body"></tbody>
      </table>
    </div>
    <div class="net-detail" id="net-detail" style="display:none">
      <div class="net-dtabs">
        <div class="net-dtab active" data-dt="req-headers">Req Headers</div>
        <div class="net-dtab" data-dt="res-headers">Res Headers</div>
        <div class="net-dtab" data-dt="body">Body</div>
        <div class="net-dtab" data-dt="timing">Timing</div>
      </div>
      <div class="net-dbody scroll" id="net-dbody"></div>
    </div>
  </div>`;

  // Rebuild existing reqs
  S.netReqs.forEach((r,i)=>appendNetRow(r,i+1));
  updateNetCount();

  on(pane.querySelector('#net-clear'), 'click', clearNetwork);
  on(pane.querySelector('#net-pause'), 'click', e => {
    S.netPaused=!S.netPaused;
    e.currentTarget.textContent=S.netPaused?'▶ Resume':'⏸ Pause';
    e.currentTarget.classList.toggle('active',S.netPaused);
  });
  on(pane.querySelector('#net-search'), 'input', e => { S.netFilter=e.target.value; rebuildNetTable(); });
  pane.querySelectorAll('[data-nf]').forEach(btn=>{
    on(btn,'click',()=>{ pane.querySelectorAll('[data-nf]').forEach(b=>b.classList.remove('active')); btn.classList.add('active'); S.netTypeFilter=btn.dataset.nf; rebuildNetTable(); });
  });
  pane.querySelectorAll('.net-dtab').forEach(tab=>{
    on(tab,'click',()=>{ pane.querySelectorAll('.net-dtab').forEach(t=>t.classList.remove('active')); tab.classList.add('active'); S.netDtMode=tab.dataset.dt; if(S.netSel)renderNetDetail(S.netSel); });
  });
}

chrome.devtools.network.onRequestFinished.addListener(req => {
  if (S.netPaused) return;
  S.netReqs.push(req);
  const b=$('badge-network'); if(b){b.textContent=S.netReqs.length;b.classList.remove('hidden');}
  appendNetRow(req, S.netReqs.length);
  updateNetCount();
});

function getNetKind(req){const m=req.response.content?.mimeType||'';if(m.includes('javascript')||m.includes('script'))return'script';if(m.includes('css'))return'stylesheet';if(m.includes('image'))return'image';if(m.includes('font'))return'font';if(m.includes('json')||req.request.url.includes('/api/'))return'xhr';if(m.includes('html'))return'document';return'fetch';}
function matchNet(req){const k=getNetKind(req),q=S.netFilter.toLowerCase(),url=req.request.url;if(S.netTypeFilter&&k!==S.netTypeFilter)return false;if(q&&!url.toLowerCase().includes(q)&&!req.request.method.toLowerCase().includes(q)&&!String(req.response.status).includes(q))return false;return true;}
function appendNetRow(req,idx){
  const body=$('net-body');if(!body)return;
  if(!matchNet(req))return;
  const url=req.request.url,short=url.replace(/^https?:\/\/[^/]+/,'').slice(0,60)||'/',host=(()=>{try{return new URL(url).hostname;}catch(e){return'';}})();
  const meth=req.request.method,stat=req.response.status,ms=Math.round(req.time),sz=req.response.bodySize>0?fmtBytes(req.response.bodySize):'—',kind=getNetKind(req);
  const mc={GET:'m-GET',POST:'m-POST',PUT:'m-PUT',DELETE:'m-DELETE'}[meth]||'m-OTHER';
  const sc=stat>=400?'s-err':stat>=300?'s-redir':'s-ok';
  const tr=document.createElement('tr');
  tr.innerHTML=`<td style="color:var(--text3);text-align:right">${idx}</td><td title="${esc(url)}" style="max-width:0"><span style="color:var(--text3);font-size:9px">${esc(host)}</span> <span style="color:var(--text)">${esc(short)}</span></td><td><span class="meth ${mc}">${meth}</span></td><td style="text-align:center"><span class="${sc}">${stat}</span></td><td style="color:var(--text3)">${kind}</td><td style="text-align:right">${sz}</td><td style="text-align:right">${ms}ms</td>`;
  on(tr,'click',()=>{$('net-body')?.querySelectorAll('tr.sel').forEach(r=>r.classList.remove('sel'));tr.classList.add('sel');S.netSel=req;const d=$('net-detail');if(d)d.style.display='flex';renderNetDetail(req);});
  body.appendChild(tr);
  const w=$('net-wrap');if(w)w.scrollTop=w.scrollHeight;
}
function rebuildNetTable(){const b=$('net-body');if(!b)return;b.innerHTML='';let i=0;S.netReqs.forEach(r=>{if(matchNet(r)){i++;appendNetRow(r,i);}});updateNetCount();}
function updateNetCount(){const c=$('net-count');if(c)c.textContent=`${$('net-body')?.children.length||0} / ${S.netReqs.length}`;}
function clearNetwork(){S.netReqs.length=0;const b=$('net-body');if(b)b.innerHTML='';const d=$('net-detail');if(d)d.style.display='none';updateNetCount();const badge=$('badge-network');if(badge)badge.classList.add('hidden');}
function renderNetDetail(req){
  const body=$('net-dbody');if(!body)return;
  if(S.netDtMode==='req-headers') body.innerHTML=req.request.headers.map(h=>`<div class="hdr-row"><span class="hdr-name">${esc(h.name)}</span><span class="hdr-val">${esc(h.value)}</span></div>`).join('')||'<div style="padding:8px;color:var(--text3)">No headers</div>';
  else if(S.netDtMode==='res-headers') body.innerHTML=req.response.headers.map(h=>`<div class="hdr-row"><span class="hdr-name">${esc(h.name)}</span><span class="hdr-val">${esc(h.value)}</span></div>`).join('')||'<div style="padding:8px;color:var(--text3)">No headers</div>';
  else if(S.netDtMode==='body') req.getContent(c=>{try{body.innerHTML=`<pre style="padding:10px;font-family:var(--mono);font-size:11px;color:var(--orange);white-space:pre-wrap;word-break:break-all">${esc(JSON.stringify(JSON.parse(c),null,2))}</pre>`;}catch(e){body.innerHTML=`<pre style="padding:10px;font-family:var(--mono);font-size:11px;color:var(--text2);white-space:pre-wrap;word-break:break-all">${esc(String(c||'(empty)').slice(0,10000))}</pre>`;}});
  else if(S.netDtMode==='timing'){const t=req.timings||{};body.innerHTML=Object.entries(t).map(([k,v])=>v>0?`<div class="hdr-row"><span class="hdr-name">${k}</span><span class="hdr-val">${Math.round(v)}ms</span></div>`:'').join('')||'<div style="padding:8px;color:var(--text3)">No timing</div>';}
}

// ══════════════════════════════════════════════
// SOURCE SIDEBAR & PANE
// ══════════════════════════════════════════════
function renderSourceSidebar() {
  $('sb-body').innerHTML=`<div style="padding:8px;display:flex;flex-direction:column;gap:6px">
    <button class="toolbar-btn primary" data-act="src-full" style="width:100%">📄 Full HTML</button>
    <button class="toolbar-btn" data-act="src-body" style="width:100%">📦 Body Only</button>
    <button class="toolbar-btn" data-act="src-head" style="width:100%">🔖 Head Only</button>
  </div>`;
}

function openSourceTab(what) {
  // Remove existing source tab so it reloads
  const ex=S.tabs.find(t=>t.id==='source-view');
  if (ex) closeTab(ex.paneId);
  openTab('source-view','Source Viewer','📄', pane => renderSourcePane(pane, what));
}

async function renderSourcePane(pane, what) {
  pane.innerHTML=`<div style="display:flex;flex-direction:column;height:100%">
    <div class="src-toolbar">
      <button class="toolbar-btn primary" data-act="src-full">📄 Full</button>
      <button class="toolbar-btn" data-act="src-body">📦 Body</button>
      <button class="toolbar-btn" data-act="src-head">🔖 Head</button>
      <div class="toolbar-sep"></div>
      <input class="toolbar-search" id="src-search" placeholder="Search…" style="max-width:180px">
      <button class="toolbar-btn" id="src-prev">↑</button>
      <button class="toolbar-btn" id="src-next">↓</button>
      <div class="toolbar-sep"></div>
      <button class="toolbar-btn" id="src-copy">⎘ Copy</button>
      <button class="toolbar-btn" id="src-dl">⬇ Download</button>
      <span class="spacer"></span>
      <span id="src-info" style="font-size:11px;color:var(--text3)">Loading…</span>
    </div>
    <div class="scroll" id="src-viewer" style="flex:1">
      <div class="empty-state"><div class="empty-ico spin">⬡</div><div class="empty-sub">Fetching…</div></div>
    </div>
  </div>`;

  on(pane.querySelector('#src-search'), 'input', e => doSrcSearch(e.target.value));
  on(pane.querySelector('#src-prev'), 'click', ()=>{S.srcMatchIdx=(S.srcMatchIdx-1+Math.max(S.srcMatches.length,1))%Math.max(S.srcMatches.length,1);scrollSrcMatch();});
  on(pane.querySelector('#src-next'), 'click', ()=>{S.srcMatchIdx=(S.srcMatchIdx+1)%Math.max(S.srcMatches.length,1);scrollSrcMatch();});
  on(pane.querySelector('#src-copy'),   'click', e=>{ if(S.srcRaw){copyText(S.srcRaw);flash(e.currentTarget,'✅ Copied');} });
  on(pane.querySelector('#src-dl'), 'click', ()=>{ if(!S.srcRaw)return;const b=new Blob([S.srcRaw],{type:'text/html'});const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='source.html';a.click(); });

  const size=await evalPage(`(${what}).length`);
  if(!size){$('src-info').textContent='Empty';return;}
  let raw='';
  const CHUNK=80000,LIMIT=Math.min(size,800000);
  for(let i=0;i<LIMIT;i+=CHUNK){const c=await evalPage(`(${what}).slice(${i},${i+CHUNK})`);if(!c)break;raw+=c;}
  S.srcRaw=raw;S.srcMatches=[];S.srcMatchIdx=0;
  const lines=raw.split('\n');
  const info=$('src-info');if(info)info.textContent=`${fmtBytes(size)} · ${lines.length.toLocaleString()} lines${size>800000?' (truncated)':''}`;
  renderSrcLines(lines);
}

function renderSrcLines(lines,hl=''){
  const viewer=$('src-viewer');if(!viewer)return;
  viewer.innerHTML=`<table class="src-table"><tbody>${lines.map((l,i)=>`<tr><td class="src-ln">${i+1}</td><td class="src-code">${syntaxHTML(l)}</td></tr>`).join('')}</tbody></table>`;
}
function syntaxHTML(raw){let out='',i=0;while(i<raw.length){if(raw[i]==='<'){const e=raw.indexOf('>',i);if(e===-1){out+=esc(raw.slice(i));break;}out+=colorTag(raw.slice(i,e+1));i=e+1;}else{const n=raw.indexOf('<',i);if(n===-1){out+=`<span class="sh-text">${esc(raw.slice(i))}</span>`;break;}out+=`<span class="sh-text">${esc(raw.slice(i,n))}</span>`;i=n;}}return out;}
function colorTag(tag){if(tag.startsWith('<!--'))return`<span class="sh-cmt">${esc(tag)}</span>`;if(/^<!doctype/i.test(tag))return`<span class="sh-doctype">${esc(tag)}</span>`;const m=tag.match(/^(<\/?)([a-z][\w-]*)([^>]*)(\s*\/?>)$/is);if(!m)return`<span class="sh-bracket">${esc(tag)}</span>`;const[,op,nm,rest,cl]=m;const attrs=esc(rest).replace(/(\s+)([\w:-]+)(=)(&quot;[^&quot;]*&quot;|&#39;[^&#39;]*&#39;|\S+)/g,'$1<span class="sh-attr">$2</span><span class="sh-eq">$3</span><span class="sh-str">$4</span>');return`<span class="sh-bracket">${esc(op)}</span><span class="sh-tag">${esc(nm)}</span>${attrs}<span class="sh-bracket">${esc(cl)}</span>`;}
function doSrcSearch(q){
  if(!S.srcRaw||!q){if(S.srcRaw)renderSrcLines(S.srcRaw.split('\n'));const i=$('src-info');if(i)i.textContent='';return;}
  const lines=S.srcRaw.split('\n');S.srcMatches=[];
  lines.forEach((l,i)=>{if(l.toLowerCase().includes(q.toLowerCase()))S.srcMatches.push(i);});
  S.srcMatchIdx=0;
  const info=$('src-info');if(info)info.textContent=`${S.srcMatches.length} results`;
  const re=new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'gi');
  const viewer=$('src-viewer');if(!viewer)return;
  viewer.innerHTML=`<table class="src-table"><tbody>${lines.map((l,i)=>{let code=syntaxHTML(l);if(S.srcMatches.includes(i))code=code.replace(re,m=>`<span class="src-match">${esc(m)}</span>`);return`<tr><td class="src-ln">${i+1}</td><td class="src-code">${code}</td></tr>`;}).join('')}</tbody></table>`;
  scrollSrcMatch();
}
function scrollSrcMatch(){if(!S.srcMatches.length)return;const rows=$('src-viewer')?.querySelectorAll('tr');rows?.[S.srcMatches[S.srcMatchIdx]]?.scrollIntoView({block:'center',behavior:'smooth'});}

function openJsSrcTab(src, name) {
  openTab('js-'+src, name||'script.js', '📜', async pane => {
    pane.innerHTML='<div class="empty-state"><div class="empty-ico spin">⬡</div><div class="empty-sub">Loading…</div></div>';
    const res=await fetchFromPage(src,{});
    if(!res.ok){pane.innerHTML=`<div class="empty-state"><div class="empty-sub">Failed: ${esc(res.error||'')}</div></div>`;return;}
    pane.innerHTML=`<pre style="padding:12px;font-family:var(--mono);font-size:11px;color:var(--text2);white-space:pre-wrap;word-break:break-all;line-height:1.6">${esc((res.body||'').slice(0,300000))}</pre>`;
  });
}

// ══════════════════════════════════════════════
// STORAGE SIDEBAR & PANE
// ══════════════════════════════════════════════
function renderStorageSidebar() {
  $('sb-body').innerHTML=`<div class="store-section-title">Data</div>
    ${[['local','📦 localStorage'],['session','📋 sessionStorage'],['cookies','🍪 Cookies'],['idb','🗃 IndexedDB']]
      .map(([k,l])=>`<div class="store-item${S.currentStore===k?' active':''}" data-act="set-store" data-store="${k}">${l}</div>`).join('')}`;
  openStorageTab();
}

function openStorageTab() {
  const ex=S.tabs.find(t=>t.id==='storage-main');
  if (ex) { activateTab(ex.paneId); return; }
  openTab('storage-main','Storage','🗄', pane => renderStoragePane(pane));
}

function setStore(k) {
  S.currentStore=k;
  qsa('[data-act="set-store"]').forEach(el=>el.classList.toggle('active',el.dataset.store===k));
  loadStorage();
}

function renderStoragePane(pane) {
  pane.innerHTML=`<div class="store-layout" style="height:100%">
    <div class="store-sidebar">
      <div class="store-section-title">Data</div>
      ${[['local','📦 localStorage'],['session','📋 sessionStorage'],['cookies','🍪 Cookies'],['idb','🗃 IndexedDB']]
        .map(([k,l])=>`<div class="store-item${S.currentStore===k?' active':''}" id="psi-${k}">${l}</div>`).join('')}
    </div>
    <div class="store-main">
      <div class="store-toolbar">
        <button class="toolbar-btn primary" id="st-refresh">↺ Refresh</button>
        <button class="toolbar-btn danger" id="st-clear-all">✕ Clear</button>
        <input class="toolbar-search" id="st-search" placeholder="Search keys…" style="max-width:180px">
        <span class="store-cnt" id="st-cnt">0 items</span>
      </div>
      <div class="scroll" style="flex:1">
        <table class="store-table">
          <thead><tr><th class="td-key">Key</th><th class="td-val">Value</th><th class="td-sz">Size</th></tr></thead>
          <tbody id="st-body"></tbody>
        </table>
      </div>
    </div>
  </div>`;

  // Wire sidebar items
  [['local','📦 localStorage'],['session','📋 sessionStorage'],['cookies','🍪 Cookies'],['idb','🗃 IndexedDB']].forEach(([k])=>{
    on(pane.querySelector('#psi-'+k),'click',()=>{
      S.currentStore=k;
      pane.querySelectorAll('.store-item').forEach(el=>el.classList.toggle('active',el.id==='psi-'+k));
      qsa('[data-act="set-store"]').forEach(el=>el.classList.toggle('active',el.dataset.store===k));
      loadStorage();
    });
  });
  on(pane.querySelector('#st-refresh'),'click', loadStorage);
  on(pane.querySelector('#st-search'),'input', loadStorage);
  on(pane.querySelector('#st-clear-all'),'click', async ()=>{
    if(!confirm('Clear '+S.currentStore+'?'))return;
    if(S.currentStore==='local') await evalPage('localStorage.clear()');
    if(S.currentStore==='session') await evalPage('sessionStorage.clear()');
    loadStorage();
  });
  loadStorage();
}

async function loadStorage() {
  const q=($('st-search')?.value||'').toLowerCase();
  let items=[];
  if(S.currentStore==='local') items=await evalPage(`(()=>{const r=[];for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);r.push({k,v:localStorage.getItem(k)||''});}return r;})()`)||[];
  else if(S.currentStore==='session') items=await evalPage(`(()=>{const r=[];for(let i=0;i<sessionStorage.length;i++){const k=sessionStorage.key(i);r.push({k,v:sessionStorage.getItem(k)||''});}return r;})()`)||[];
  else if(S.currentStore==='cookies') items=await evalPage(`document.cookie.split(';').filter(Boolean).map(c=>{const e=c.indexOf('=');return{k:c.slice(0,e<0?c.length:e).trim(),v:e<0?'':c.slice(e+1).trim()}}).filter(c=>c.k)`)||[];
  else items=await evalPage(`(()=>new Promise(r=>{if(!indexedDB.databases){r([{k:'N/A',v:'Not available'}]);return;}indexedDB.databases().then(l=>r(l.map(d=>({k:d.name,v:'v'+d.version})))).catch(()=>r([]));}))()`)|| [];
  if(q) items=items.filter(i=>i.k.toLowerCase().includes(q)||String(i.v).toLowerCase().includes(q));
  items.sort((a,b)=>a.k.localeCompare(b.k));
  const cnt=$('st-cnt');if(cnt)cnt.textContent=items.length+' items';
  const body=$('st-body');if(!body)return;
  body.innerHTML=items.length?items.map(i=>{const vs=String(i.v);let dv=vs;try{dv=JSON.stringify(JSON.parse(vs)).slice(0,120);}catch(e){}return`<tr><td class="td-key">${esc(i.k)}</td><td class="td-val" title="${esc(vs.slice(0,500))}">${esc(dv.slice(0,100))}${dv.length>100?'…':''}</td><td class="td-sz">${fmtBytes(new Blob([vs]).size)}</td></tr>`;}).join(''):`<tr><td colspan="3" style="padding:12px;text-align:center;color:var(--text3)">No data in ${S.currentStore}</td></tr>`;
}

// ══════════════════════════════════════════════
// INSPECTOR SIDEBAR & PANE
// ══════════════════════════════════════════════
function renderInspectorSidebar() {
  $('sb-body').innerHTML=`<div style="padding:8px;display:flex;flex-direction:column;gap:6px">
    <button class="toolbar-btn primary" data-act="pick-el">🎯 Pick Element</button>
    <button class="toolbar-btn" data-act="refresh-el">↺ Refresh</button>
    <div style="margin-top:6px;font-size:10px;color:var(--text3);padding:0 4px;line-height:1.6">Click Pick Element then click any element on the page</div>
  </div>`;
  openInspectorTab();
}

function openInspectorTab() {
  const ex=S.tabs.find(t=>t.id==='inspector-main');
  if(ex){activateTab(ex.paneId);return;}
  openTab('inspector-main','Inspector','🔍', pane => renderInspectorPane(pane));
}

function renderInspectorPane(pane) {
  pane.innerHTML=`<div style="display:flex;flex-direction:column;height:100%">
    <div class="insp-toolbar">
      <button class="toolbar-btn primary" id="btn-pick">🎯 Pick Element</button>
      <button class="toolbar-btn" id="btn-ref-el">↺ Refresh</button>
      <div class="toolbar-sep"></div>
      <button class="toolbar-btn" id="btn-cp-sel">⎘ Selector</button>
      <button class="toolbar-btn" id="btn-cp-html">⎘ HTML</button>
      <span class="spacer"></span>
      <span id="el-breadcrumb" style="font-family:var(--mono);font-size:10px;color:var(--text3)"></span>
    </div>
    <div class="insp-layout" style="flex:1">
      <div class="insp-left">
        <div class="insp-title">Element</div>
        <div class="scroll" id="el-info"><div class="empty-state"><div class="empty-ico">🎯</div><div class="empty-sub">Pick or select in Elements panel</div></div></div>
        <div class="insp-title">Box Model</div>
        <div id="box-model" style="padding:8px;flex-shrink:0"></div>
      </div>
      <div class="insp-right">
        <div class="insp-title">Computed Styles <input class="toolbar-search" id="css-filter" placeholder="Filter…" style="margin-left:8px;width:110px;font-size:11px"></div>
        <div class="scroll" id="css-props"><div class="empty-state"><div class="empty-sub">Select element</div></div></div>
      </div>
    </div>
  </div>`;
  on(pane.querySelector('#btn-pick'),'click',pickElement);
  on(pane.querySelector('#btn-ref-el'),'click',inspectElement);
  on(pane.querySelector('#btn-cp-sel'),'click', async ()=>{const s=await evalPage(`(()=>{const e=window.__phantomEl||$0;if(!e)return'';let p='',n=e;while(n&&n.tagName){let s=n.tagName.toLowerCase();if(n.id){s+='#'+n.id;p=s+(p?' > '+p:'');break;}const c=typeof n.className==='string'?'.'+n.className.trim().split(/\s+/).join('.'):'';p=s+c+(p?' > '+p:'');n=n.parentElement;}return p;})()`);if(s){copyText(s);flash(pane.querySelector('#btn-cp-sel'),'✅ Copied');}});
  on(pane.querySelector('#btn-cp-html'),'click', async ()=>{const h=await evalPage('(window.__phantomEl||$0)?.outerHTML||""');if(h){copyText(h);flash(pane.querySelector('#btn-cp-html'),'✅ Copied');}});
  on(pane.querySelector('#css-filter'),'input',()=>S.inspCSS&&renderCSS(S.inspCSS));
  chrome.devtools.panels.elements.onSelectionChanged.addListener(inspectElement);
}

let pickMode=false;
function pickElement(){
  pickMode=!pickMode;
  const btn=qs('#btn-pick');
  if(btn){btn.textContent=pickMode?'⏹ Stop Picking':'🎯 Pick Element';btn.classList.toggle('active',pickMode);}
  if(pickMode){
    evalPage(`window.__phantomPickMode=true;document.addEventListener('click',function __ph(e){e.preventDefault();e.stopPropagation();window.__phantomEl=e.target;document.removeEventListener('click',__ph,true);window.__phantomPickMode=false;},true);`);
    const t=setInterval(async()=>{const d=await evalPage('!window.__phantomPickMode');if(d){clearInterval(t);pickMode=false;const b=qs('#btn-pick');if(b){b.textContent='🎯 Pick Element';b.classList.remove('active');}inspectElement();}},300);
  }
}
async function inspectElement(){
  const info=await evalPage(`(()=>{const el=window.__phantomEl||$0;if(!el||!el.tagName)return null;const cs=getComputedStyle(el),rect=el.getBoundingClientRect();const box={mT:cs.marginTop,mR:cs.marginRight,mB:cs.marginBottom,mL:cs.marginLeft,pT:cs.paddingTop,pR:cs.paddingRight,pB:cs.paddingBottom,pL:cs.paddingLeft,w:Math.round(rect.width)+'px',h:Math.round(rect.height)+'px'};const attrs={};for(const a of el.attributes)attrs[a.name]=a.value;const css={};for(let i=0;i<cs.length;i++)css[cs[i]]=cs.getPropertyValue(cs[i]).trim();return{tag:el.tagName.toLowerCase(),id:el.id,cls:el.className,attrs,box,css,text:(el.innerText||'').slice(0,120),path:el.tagName.toLowerCase()+(el.id?'#'+el.id:'')+(typeof el.className==='string'&&el.className?'.'+el.className.trim().split(/\s+/).slice(0,3).join('.'):'')};})()`)
  ;
  const bc=$('el-breadcrumb');if(bc&&info)bc.textContent=info.path||'';
  const elInfo=$('el-info');if(!elInfo)return;
  if(!info){elInfo.innerHTML='<div class="empty-state"><div class="empty-sub">No element selected</div></div>';return;}
  elInfo.innerHTML=`<div class="el-info"><div class="el-tag">&lt;${info.tag}&gt;</div>${info.id?`<div class="el-attr-row"><span class="attr-name">#id</span><span class="attr-val">${esc(info.id)}</span></div>`:''
  }${info.cls&&typeof info.cls==='string'?`<div class="el-attr-row"><span class="attr-name">.class</span><span class="attr-val">${esc(info.cls)}</span></div>`:''
  }${info.text?`<div class="el-attr-row"><span class="attr-name">text</span><span class="attr-val" style="color:var(--text2)">${esc(info.text)}</span></div>`:''
  }<div style="margin-top:8px;padding-top:8px;border-top:1px solid var(--border);font-size:9px;color:var(--text3);font-weight:700;letter-spacing:.8px;margin-bottom:4px">ATTRIBUTES</div>${Object.entries(info.attrs).map(([k,v])=>`<div class="el-attr-row"><span class="attr-name">${esc(k)}</span><span class="attr-val">"${esc(String(v).slice(0,80))}"</span></div>`).join('')||'<div style="color:var(--text3);font-size:11px">—</div>'}</div>`;
  const b=info.box;const bm=$('box-model');if(bm)bm.innerHTML=`<div class="box-outer"><div class="box-label">MARGIN</div><div class="box-dim"><span class="box-name">T</span><span class="box-val">${b.mT}</span><span class="box-name">R</span><span class="box-val">${b.mR}</span><span class="box-name">B</span><span class="box-val">${b.mB}</span><span class="box-name">L</span><span class="box-val">${b.mL}</span></div><div class="box-inner"><div class="box-label" style="color:var(--acc2)">PADDING</div><div class="box-dim"><span class="box-name">T</span><span class="box-val">${b.pT}</span><span class="box-name">R</span><span class="box-val">${b.pR}</span><span class="box-name">B</span><span class="box-val">${b.pB}</span><span class="box-name">L</span><span class="box-val">${b.pL}</span></div><div class="box-content">${b.w} × ${b.h}</div></div></div>`;
  S.inspCSS=info.css;renderCSS(info.css);
}
function renderCSS(css){const f=(qs('#css-filter')?.value||'').toLowerCase();const cp=$('css-props');if(!cp)return;cp.innerHTML=Object.entries(css).filter(([k])=>!f||k.includes(f)).map(([k,v])=>{let sw='';if((k.includes('color')||k.includes('background'))&&v&&v!=='none'&&v!=='transparent'&&v!=='rgba(0, 0, 0, 0)')sw=`<span class="clr-swatch" style="background:${v}"></span>`;return`<div class="css-prop"><span class="css-name">${k}</span><span class="css-val">${sw}${esc(v)}</span></div>`;}).join('')||`<div class="empty-state"><div class="empty-sub">No match</div></div>`;}

// ══════════════════════════════════════════════
// TAB MANAGER
// ══════════════════════════════════════════════
let tabCounter=0;
function openTab(id, title, icon, renderFn) {
  const ex=S.tabs.find(t=>t.id===id);
  if(ex){activateTab(ex.paneId);return;}
  tabCounter++;
  const paneId='pane-'+tabCounter;
  S.tabs.push({id,title,icon,paneId});

  // Tab button — uses data-act instead of onclick
  const tabEl=document.createElement('div');
  tabEl.className='editor-tab';
  tabEl.dataset.pane=paneId;
  tabEl.innerHTML=`<span>${icon}</span><span>${esc(title)}</span><span class="tab-close" data-act="close-tab" data-pane="${paneId}">✕</span>`;
  on(tabEl,'click',e=>{ if(e.target.closest('[data-act="close-tab"]'))return; activateTab(paneId); });
  $('tab-bar').appendChild(tabEl);

  const pane=document.createElement('div');
  pane.className='editor-pane';
  pane.id=paneId;
  pane.innerHTML='<div class="empty-state"><div class="empty-ico spin">⬡</div></div>';
  $('editor-body').appendChild(pane);
  activateTab(paneId);

  try {
    const result = renderFn(pane);
    if (result && typeof result.catch === 'function') {
      result.catch(e => { pane.innerHTML=`<div class="empty-state"><div class="empty-sub" style="color:var(--red)">Error: ${esc(String(e))}</div></div>`; });
    }
  } catch(e) {
    pane.innerHTML=`<div class="empty-state"><div class="empty-sub" style="color:var(--red)">Error: ${esc(String(e))}</div></div>`;
  }
}

function activateTab(paneId) {
  S.activeTab=paneId;
  qsa('.editor-tab').forEach(t=>t.classList.toggle('active',t.dataset.pane===paneId));
  qsa('.editor-pane').forEach(p=>p.classList.toggle('active',p.id===paneId));
}

function closeTab(paneId) {
  const idx=S.tabs.findIndex(t=>t.paneId===paneId);
  if(idx===-1)return;
  S.tabs.splice(idx,1);
  qs(`.editor-tab[data-pane="${paneId}"]`)?.remove();
  $(paneId)?.remove();
  if(S.tabs.length) activateTab(S.tabs[S.tabs.length-1].paneId);
}

// ══════════════════════════════════════════════
// SPLITTER
// ══════════════════════════════════════════════
(()=>{
  const sp=$('splitter'),sb=$('sidebar');
  if(!sp||!sb)return;
  let drag=false,sx,sw;
  on(sp,'mousedown',e=>{drag=true;sx=e.clientX;sw=sb.offsetWidth;e.preventDefault();});
  on(document,'mousemove',e=>{if(!drag)return;sb.style.width=Math.max(140,Math.min(sw+e.clientX-sx,480))+'px';});
  on(document,'mouseup',()=>drag=false);
})();

// ══════════════════════════════════════════════
// PARAMETER EXTRACTOR
// ══════════════════════════════════════════════
async function extractParams() {
  const sb=$('sb-body');
  if(sb) sb.innerHTML='<div class="sb-empty"><div class="sb-empty-icon spin">📋</div><div class="sb-empty-text">Extracting…</div></div>';
  if($('st-scan-state')) $('st-scan-state').textContent='📋 Extracting params…';

  // Run in page context
  const domParams = await evalPage(`(function(){
    const params=[];
    function add(name,source,type,extra){
      if(!name||name.length<1||name.length>80)return;
      params.push({name:String(name).trim(),source,type,extra:extra||''});
    }
    // 1. Current URL query params
    try{new URL(location.href).searchParams.forEach((v,k)=>add(k,'URL: '+location.pathname,'url',v.slice(0,60)));}catch(e){}
    // 2. All links with query strings
    try{document.querySelectorAll('a[href],form[action],link[href]').forEach(el=>{
      try{const u=new URL(el.href||el.action||el.getAttribute('href')||'',location.href);
        u.searchParams.forEach((v,k)=>add(k,'Link: '+el.tagName.toLowerCase(),'url',v.slice(0,60)));
        if(el.tagName==='FORM'&&el.action)add(el.getAttribute('action')||'','Form action','form','');
      }catch(e){}
    });}catch(e){}
    // 3. ALL form inputs including hidden
    try{document.querySelectorAll('input,select,textarea,button[name]').forEach(el=>{
      if(el.name){
        const t=el.type||el.tagName.toLowerCase();
        const hidden=t==='hidden';
        add(el.name,'Form: '+(el.form?el.form.id||el.form.name||el.form.action||'form':'orphan'), hidden?'hidden':'form', el.value?String(el.value).slice(0,60):'');
      }
    });}catch(e){}
    // 4. data-* attributes
    try{document.querySelectorAll('*').forEach(el=>{
      for(const a of el.attributes){
        if(a.name.startsWith('data-')){
          const k=a.name.slice(5);
          if(k&&k.length>1&&k.length<50&&/^[a-zA-Z]/.test(k))
            add(k,'data-attr: '+el.tagName.toLowerCase(),'data',a.value?a.value.slice(0,40):'');
        }
      }
    });}catch(e){}
    // 5. Inline script scanning
    try{document.querySelectorAll('script:not([src])').forEach((s,si)=>{
      const t=s.textContent||'';
      // JSON object keys e.g. { "key": val } or { key: val }
      const jsonKeys=t.matchAll(/[{,]\s*['"\`]?([a-zA-Z_][a-zA-Z0-9_]{1,39})['"\`]?\s*:/g);
      for(const m of jsonKeys)add(m[1],'JS script #'+si,'js','');
      // URL query params ?key= or &key=
      const urlP=t.matchAll(/[?&]([a-zA-Z_][a-zA-Z0-9_.-]{0,39})=/g);
      for(const m of urlP)add(m[1],'JS url param #'+si,'js','');
      // FormData.append('key')
      const fdP=t.matchAll(/\.append\s*\(\s*['"\`]([a-zA-Z_][a-zA-Z0-9_.-]{0,39})['"\`]/g);
      for(const m of fdP)add(m[1],'JS FormData #'+si,'js','');
      // axios/fetch path params like /DOLLAR{varname} or /:param
      const pathP=t.matchAll(/\/\$\{([a-zA-Z_]\w{0,39})\}/g);
      for(const m of pathP)add(m[1],'JS path var #'+si,'js','');
      // variable assignments to common param-like names
      const varP=t.matchAll(/(?:params|body|data|payload|form|query)\s*\.\s*([a-zA-Z_][a-zA-Z0-9_]{1,39})\s*=/g);
      for(const m of varP)add(m[1],'JS var assign #'+si,'js','');
    });}catch(e){}
    // 6. Cookie names
    try{document.cookie.split(';').forEach(c=>{
      const k=c.split('=')[0].trim();
      if(k)add(k,'Cookie','cookie','');
    });}catch(e){}
    // 7. localStorage keys
    try{for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);if(k)add(k,'localStorage','storage','');}}catch(e){}
    // 8. sessionStorage keys
    try{for(let i=0;i<sessionStorage.length;i++){const k=sessionStorage.key(i);if(k)add(k,'sessionStorage','storage','');}}catch(e){}
    // 9. Meta tag names
    try{document.querySelectorAll('meta[name],meta[property]').forEach(m=>{
      const k=m.name||m.getAttribute('property')||'';
      if(k)add(k,'Meta tag','meta',m.content?m.content.slice(0,40):'');
    });}catch(e){}
    return params;
  })()`);

  // Also extract from network requests
  const netParams = [];
  S.netReqs.forEach(req => {
    try {
      const u = new URL(req.request.url);
      u.searchParams.forEach((v,k) => netParams.push({name:k, source:'Network: '+u.pathname.slice(0,40), type:'net-url', extra:v.slice(0,60)}));
    } catch(e){}
    // POST body JSON keys
    if (req.request.postData?.text) {
      try {
        const body = JSON.parse(req.request.postData.text);
        const flatten = (obj, prefix='') => {
          Object.keys(obj).forEach(k => {
            netParams.push({name:prefix+k, source:'Network POST: '+req.request.url.slice(0,40), type:'net-body', extra:''});
            if (obj[k]&&typeof obj[k]==='object'&&!Array.isArray(obj[k])) flatten(obj[k], k+'.');
          });
        };
        flatten(body);
      } catch(e){}
      // Also try form-encoded
      try {
        new URLSearchParams(req.request.postData.text).forEach((v,k) => netParams.push({name:k, source:'Network POST form', type:'net-body', extra:v.slice(0,60)}));
      } catch(e){}
    }
  });

  const allRaw = [...(domParams||[]), ...netParams];

  // Deduplicate by name — keep first occurrence but count
  const byName = new Map();
  allRaw.forEach(p => {
    if(!p.name||p.name.length<1) return;
    const key = p.name.toLowerCase();
    if(!byName.has(key)) byName.set(key, {name:p.name, sources:[], type:p.type, extra:p.extra, count:0});
    const entry = byName.get(key);
    entry.count++;
    if(entry.sources.length<5) entry.sources.push(p.source);
  });

  const params = [...byName.values()].sort((a,b)=>a.name.localeCompare(b.name));
  S.paramResult = params;

  // Update badge
  const badge=$('badge-params');
  if(badge){badge.textContent=params.length;badge.classList.toggle('hidden',!params.length);}
  if($('st-scan-state')) $('st-scan-state').textContent=`📋 ${params.length} params`;

  if(S.view==='params') {
    renderParamsSidebar();
    openParamsPane();
  }
}

function renderParamsSidebar() {
  const body=$('sb-body');
  if(!body) return;
  const pr=S.paramResult;
  if(!pr) {
    body.innerHTML='<div class="sb-empty"><div class="sb-empty-icon spin">📋</div><div class="sb-empty-text">Extracting…</div></div>';
    return;
  }
  const cats = {
    all:      { label:'All Params',    icon:'📋', count: pr.length },
    url:      { label:'URL Params',    icon:'🔗', count: pr.filter(p=>p.type==='url').length },
    form:     { label:'Form Fields',   icon:'📝', count: pr.filter(p=>p.type==='form').length },
    hidden:   { label:'Hidden Inputs', icon:'👁',  count: pr.filter(p=>p.type==='hidden').length },
    js:       { label:'JS / Script',   icon:'📜', count: pr.filter(p=>p.type==='js').length },
    net_url:  { label:'Network URL',   icon:'🌐', count: pr.filter(p=>p.type==='net-url').length },
    net_body: { label:'Network Body',  icon:'📦', count: pr.filter(p=>p.type==='net-body').length },
    data:     { label:'data-* attrs',  icon:'🏷', count: pr.filter(p=>p.type==='data').length },
    cookie:   { label:'Cookies',       icon:'🍪', count: pr.filter(p=>p.type==='cookie').length },
    storage:  { label:'Storage Keys',  icon:'🗄', count: pr.filter(p=>p.type==='storage').length },
    meta:     { label:'Meta Tags',     icon:'🔖', count: pr.filter(p=>p.type==='meta').length },
  };
  body.innerHTML = Object.entries(cats).map(([k,c])=>
    `<div class="store-item${(S.paramCat||'all')===k?' active':''}" data-act="param-cat" data-cat="${k}">
      <span>${c.icon}</span><span>${c.label}</span>
      ${c.count?`<span class="tree-item-badge info" style="margin-left:auto">${c.count}</span>`:''}
    </div>`
  ).join('');
}

function setParamCat(cat) {
  S.paramCat = cat;
  renderParamsSidebar();
  // Update existing params pane if open
  const ex=S.tabs.find(t=>t.id==='params-main');
  if(ex) { const pane=$(ex.paneId); if(pane) renderParamsTable(pane); }
}

function openParamsPane() {
  const ex=S.tabs.find(t=>t.id==='params-main');
  if(ex) { activateTab(ex.paneId); const pane=$(ex.paneId); if(pane) renderParamsTable(pane); return; }
  openTab('params-main','Parameters','📋', pane => renderParamsTable(pane));
}

function renderParamsTable(pane) {
  const pr=S.paramResult||[];
  const cat=S.paramCat||'all';
  const catTypeMap={url:'url',form:'form',hidden:'hidden',js:'js',net_url:'net-url',net_body:'net-body',data:'data',cookie:'cookie',storage:'storage',meta:'meta'};
  const catType=catTypeMap[cat];
  const filtered = pr.filter(p=>{
    if(cat!=='all'&&p.type!==catType) return false;
    if(S.paramFilter&&!p.name.toLowerCase().includes(S.paramFilter.toLowerCase())) return false;
    return true;
  });
  const wordlist = filtered.map(p=>p.name).join('\n');

  pane.innerHTML=`<div style="display:flex;flex-direction:column;height:100%">
    <div class="params-toolbar">
      <input class="toolbar-search" id="pm-search" placeholder="Filter params…" value="${esc(S.paramFilter)}" style="max-width:220px">
      <div class="toolbar-sep"></div>
      <button class="action-btn primary" id="pm-copy">⎘ Copy Wordlist (${filtered.length})</button>
      <button class="action-btn" id="pm-dl">⬇ Download .txt</button>
      <button class="toolbar-btn" id="pm-rescan">↺ Re-scan</button>
      <span class="spacer"></span>
      <span style="font-size:11px;color:var(--text3)">${filtered.length} / ${pr.length} params</span>
    </div>
    <div class="params-split">
      <div class="scroll" style="flex:1">
        <table class="params-table">
          <thead><tr>
            <th style="width:32px">#</th>
            <th>Parameter Name</th>
            <th style="width:80px">Type</th>
            <th style="width:50px;text-align:center">Count</th>
            <th>Sources</th>
            <th>Sample Value</th>
          </tr></thead>
          <tbody id="pm-tbody">
            ${filtered.map((p,i)=>{
              const cls = p.type==='hidden'?'param-hidden':p.type==='net-body'||p.type==='net-url'?'param-net':p.type==='js'?'param-js':'';
              return`<tr class="${cls}">
                <td style="color:var(--text3);text-align:right">${i+1}</td>
                <td class="pm-name"><span class="pm-name-text">${esc(p.name)}</span>${p.type==='hidden'?'<span class="pm-tag pm-tag-hidden">hidden</span>':''}</td>
                <td><span class="pm-type pm-type-${p.type.replace('-','_')}">${p.type}</span></td>
                <td style="text-align:center;color:var(--text3)">${p.count}</td>
                <td class="pm-sources" title="${esc(p.sources.join('\n'))}">${esc(p.sources[0]||'')}</td>
                <td class="pm-val" title="${esc(p.extra)}">${esc((p.extra||'').slice(0,40))}</td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
        ${!filtered.length?'<div class="empty-state"><div class="empty-ico">📋</div><div class="empty-sub">No params found in this category</div></div>':''}
      </div>
      <div class="params-wordlist scroll" id="pm-wordlist">
        <div class="pm-wl-header">
          <span>WORDLIST</span>
          <button class="svb-copy" id="pm-copy-wl" style="position:static">⎘</button>
        </div>
        <pre id="pm-wl-content" class="pm-wl-body">${esc(wordlist)}</pre>
      </div>
    </div>
  </div>`;

  on(pane.querySelector('#pm-search'), 'input', e => { S.paramFilter=e.target.value; renderParamsTable(pane); });
  on(pane.querySelector('#pm-copy'), 'click', e => { copyText(wordlist); flash(e.currentTarget,'✅ Copied!'); });
  on(pane.querySelector('#pm-copy-wl'), 'click', e => { copyText(wordlist); flash(e.currentTarget,'✅'); });
  on(pane.querySelector('#pm-dl'), 'click', () => {
    const b=new Blob([wordlist],{type:'text/plain'});
    const a=document.createElement('a'); a.href=URL.createObjectURL(b);
    a.download='params-wordlist.txt'; a.click();
  });
  on(pane.querySelector('#pm-rescan'), 'click', extractParams);
  // Click row to copy param name
  pane.querySelectorAll('#pm-tbody tr').forEach((tr,i) => {
    on(tr,'click',()=>{ copyText(filtered[i].name); const nm=tr.querySelector('.pm-name-text'); if(nm){nm.style.color='var(--teal)';setTimeout(()=>nm.style.color='',1000);} });
  });
}

// ══════════════════════════════════════════════
// SITE CRAWLER
// ══════════════════════════════════════════════

// Extract params from a URL string
function paramsFromUrl(urlStr) {
  const out = [];
  try { new URL(urlStr).searchParams.forEach((v,k)=>out.push({name:k,val:v.slice(0,80),src:'url'})); } catch(e){}
  return out;
}

// Extract params from raw HTML (extension context — DOMParser available)
function paramsFromHtml(html, pageUrl) {
  const out = [];
  try {
    const doc = new DOMParser().parseFromString(html, 'text/html');
    // Form inputs (including hidden)
    doc.querySelectorAll('input[name],select[name],textarea[name]').forEach(el => {
      const t = (el.type||el.tagName).toLowerCase();
      out.push({name:el.name, val:(el.value||el.getAttribute('value')||'').slice(0,60), src:t==='hidden'?'hidden':'form'});
    });
    // All links with query strings
    doc.querySelectorAll('[href],[action]').forEach(el => {
      try {
        const href = el.href||el.action||'';
        if (!href) return;
        const u = new URL(href, pageUrl);
        u.searchParams.forEach((v,k) => out.push({name:k,val:v.slice(0,60),src:'link'}));
      } catch(e){}
    });
    // data-* attributes
    doc.querySelectorAll('*').forEach(el => {
      for(const a of el.attributes) {
        if(a.name.startsWith('data-')) {
          const k=a.name.slice(5);
          if(k&&k.length>1&&k.length<50&&/^[a-zA-Z]/.test(k))
            out.push({name:k,val:(a.value||'').slice(0,40),src:'data'});
        }
      }
    });
    // Inline scripts — JSON keys + URL params
    doc.querySelectorAll('script:not([src])').forEach(s => {
      const t=s.textContent||'';
      const jk=t.matchAll(/[{,]\s*["']?([a-zA-Z_][a-zA-Z0-9_]{1,39})["']?\s*:/g);
      for(const m of jk) out.push({name:m[1],val:'',src:'js'});
      const up=t.matchAll(/[?&]([a-zA-Z_][a-zA-Z0-9_.]{0,39})=/g);
      for(const m of up) out.push({name:m[1],val:'',src:'js'});
      const fd=t.matchAll(/\.append\s*\(\s*["']([a-zA-Z_][a-zA-Z0-9_.]{0,39})["']/g);
      for(const m of fd) out.push({name:m[1],val:'',src:'js-fd'});
    });
  } catch(e){}
  return out;
}

// Extract same-domain links from HTML
function linksFromHtml(html, baseUrl, domain) {
  const links = new Set();
  try {
    const doc = new DOMParser().parseFromString(html, 'text/html');
    doc.querySelectorAll('a[href],form[action],area[href]').forEach(el => {
      try {
        const raw = el.getAttribute('href')||el.getAttribute('action')||'';
        if(!raw||raw.startsWith('#')||raw.startsWith('mailto:')||raw.startsWith('javascript:')) return;
        const u = new URL(raw, baseUrl);
        if(u.hostname!==domain) return;
        u.hash='';
        const clean=u.href.replace(/\/$/,'');
        if(clean) links.add(clean);
      } catch(e){}
    });
  } catch(e){}
  return [...links];
}

// Deduplicate params array by name (case-insensitive)
function dedupeParams(arr) {
  const seen=new Map();
  arr.forEach(p=>{
    const key=p.name.toLowerCase();
    if(!seen.has(key)) seen.set(key,{...p,count:0});
    seen.get(key).count++;
    if(!seen.get(key).val&&p.val) seen.get(key).val=p.val;
  });
  return [...seen.values()].sort((a,b)=>a.name.localeCompare(b.name));
}

// Render crawler sidebar
function renderCrawlerSidebar() {
  const body=$('sb-body');
  if(!body) return;
  const cr=S.crawl;
  const pages=[...cr.pages.values()];
  const alive=pages.filter(p=>p.status>=200&&p.status<300).length;
  const redir=pages.filter(p=>p.status>=300&&p.status<400).length;
  const err4=pages.filter(p=>p.status>=400&&p.status<500).length;
  const err5=pages.filter(p=>p.status>=500).length;
  const totalParams=cr.allParams.size;

  body.innerHTML=`
    <div style="padding:8px;display:flex;flex-direction:column;gap:6px">
      ${cr.running
        ? `<button class="action-btn danger" style="width:100%" data-act="crawl-stop">⏹ Stop Crawler</button>`
        : `<button class="action-btn primary" style="width:100%" data-act="crawl-start">▶ Start Crawl</button>`}
    </div>
    <div style="padding:0 8px 8px;display:grid;grid-template-columns:1fr 1fr;gap:4px">
      <div class="cw-stat"><div class="cw-stat-n" style="color:var(--teal)">${alive}</div><div class="cw-stat-l">Alive</div></div>
      <div class="cw-stat"><div class="cw-stat-n" style="color:var(--yellow)">${redir}</div><div class="cw-stat-l">Redirect</div></div>
      <div class="cw-stat"><div class="cw-stat-n" style="color:var(--red)">${err4}</div><div class="cw-stat-l">4xx Error</div></div>
      <div class="cw-stat"><div class="cw-stat-n" style="color:var(--purple)">${err5}</div><div class="cw-stat-l">5xx Error</div></div>
    </div>
    <div style="padding:4px 8px 8px;border-top:1px solid var(--border)">
      <div class="cw-stat"><div class="cw-stat-n" style="color:var(--acc2)">${totalParams}</div><div class="cw-stat-l">Unique Params</div></div>
      <div class="cw-stat" style="margin-top:4px"><div class="cw-stat-n">${cr.pages.size}/${cr.maxUrls}</div><div class="cw-stat-l">Pages crawled</div></div>
      ${cr.queue.length&&cr.running?`<div style="font-size:10px;color:var(--text3);margin-top:4px">Queue: ${cr.queue.length} URLs</div>`:''}
    </div>
    <div style="padding:0 8px;font-size:9px;font-weight:700;color:var(--text3);letter-spacing:.8px;margin-bottom:4px">SETTINGS</div>
    <div style="padding:0 8px 8px;display:flex;flex-direction:column;gap:6px">
      <div style="display:flex;align-items:center;gap:8px;font-size:11px">
        <span style="color:var(--text3);width:70px">Depth</span>
        <input type="number" class="toolbar-search" id="cw-depth" value="${cr.maxDepth}" min="1" max="5" style="width:50px;text-align:center">
      </div>
      <div style="display:flex;align-items:center;gap:8px;font-size:11px">
        <span style="color:var(--text3);width:70px">Max URLs</span>
        <input type="number" class="toolbar-search" id="cw-max" value="${cr.maxUrls}" min="10" max="500" style="width:50px;text-align:center">
      </div>
      <div style="display:flex;align-items:center;gap:8px;font-size:11px">
        <span style="color:var(--text3);width:70px">Delay(ms)</span>
        <input type="number" class="toolbar-search" id="cw-delay" value="${cr.delay}" min="0" max="2000" step="50" style="width:50px;text-align:center">
      </div>
    </div>`;

  on(body.querySelector('#cw-depth'),  'change', e=>{ cr.maxDepth=parseInt(e.target.value)||3; });
  on(body.querySelector('#cw-max'),    'change', e=>{ cr.maxUrls=parseInt(e.target.value)||80; });
  on(body.querySelector('#cw-delay'),  'change', e=>{ cr.delay=parseInt(e.target.value)||200; });
}

async function startCrawl() {
  const cr=S.crawl;
  if(cr.running) return;

  // Reset state
  cr.pages = new Map();
  cr.queue = [];
  cr.allParams = new Map();
  cr.selectedUrl = null;

  const startUrl = await evalPage('location.href');
  if(!startUrl) return;
  cr.startUrl = startUrl;
  try { cr.domain = new URL(startUrl).hostname; } catch(e){ return; }
  cr.running = true;

  if(S.view==='crawler') renderCrawlerSidebar();
  openCrawlerPane();

  // Seed queue from current page source + robots.txt + sitemap
  const origin = (()=>{ try{return new URL(startUrl).origin;}catch(e){return '';} })();

  // Fetch start URL
  cr.queue.push({url:startUrl, depth:0});

  // Try robots.txt
  try {
    const r=await crawlFetchUrl(origin+'/robots.txt');
    if(r.ok) {
      const paths=[...r.body.matchAll(/(?:Disallow|Allow):\s*(\S+)/gi)].map(m=>m[1]).filter(p=>p&&p!=='/'&&!p.includes('*'));
      paths.forEach(p=>{ try{ cr.queue.push({url:origin+p, depth:1}); }catch(e){} });
    }
  } catch(e){}

  // Try sitemap.xml
  try {
    const r=await crawlFetchUrl(origin+'/sitemap.xml');
    if(r.ok) {
      const urls=[...r.body.matchAll(/<loc>\s*(https?:\/\/[^\s<]+)\s*<\/loc>/gi)].map(m=>m[1]);
      urls.filter(u=>{ try{return new URL(u).hostname===cr.domain;}catch(e){return false;} })
          .slice(0,40).forEach(u=>cr.queue.push({url:u,depth:1}));
    }
  } catch(e){}

  // Common paths to probe
  const COMMON=['/api','/api/v1','/api/v2','/admin','/login','/register','/signup',
    '/dashboard','/profile','/user','/users','/settings','/config','/search','/checkout',
    '/cart','/products','/categories','/blog','/wp-admin','/wp-json','/graphql',
    '/.well-known/security.txt','/.env','/swagger.json','/openapi.json','/api-docs'];
  COMMON.forEach(p=>cr.queue.push({url:origin+p, depth:1}));

  const seen=new Set();
  let paneUpdateTimer=null;
  const scheduleUpdate=()=>{ clearTimeout(paneUpdateTimer); paneUpdateTimer=setTimeout(()=>{renderCrawlerSidebar();updateCrawlerPane();},300); };

  while(cr.queue.length>0 && cr.pages.size<cr.maxUrls && cr.running) {
    const {url,depth}=cr.queue.shift();
    if(seen.has(url)) continue;
    seen.add(url);

    const t0=Date.now();
    let status=0,title='',params=[],body='';
    try {
      const res=await crawlFetchUrl(url);
      status=res.status||0;
      body=res.body||'';
      const ms=Date.now()-t0;

      // Extract title
      try{ const m=body.match(/<title[^>]*>([^<]{0,120})<\/title>/i);if(m)title=m[1].trim(); }catch(e){}

      // Params from URL itself
      params.push(...paramsFromUrl(url));

      // Params from response body
      const ct=res.body?.[0]==='{'||res.body?.[0]==='['
        ? 'json'
        : (res.body?.toLowerCase().includes('<!doctype')||res.body?.toLowerCase().includes('<html'))?'html':'text';

      if(ct==='html') {
        params.push(...paramsFromHtml(body,url));
        // Extract and queue new same-domain links
        if(depth<cr.maxDepth) {
          linksFromHtml(body,url,cr.domain).forEach(link=>{
            if(!seen.has(link)&&cr.pages.size+cr.queue.length<cr.maxUrls*1.5)
              cr.queue.push({url:link,depth:depth+1});
          });
        }
      } else if(ct==='json') {
        // Flatten JSON keys as params
        try {
          const j=JSON.parse(body);
          const flatten=(obj,prefix='')=>{
            if(typeof obj!=='object'||!obj||Array.isArray(obj)) return;
            Object.keys(obj).forEach(k=>{
              params.push({name:prefix+k,val:'',src:'json'});
              flatten(obj[k],k+'.');
            });
          };
          flatten(j);
        }catch(e){}
      }

      cr.pages.set(url,{status,title,params:dedupeParams(params),depth,ms,ct,size:body.length,error:res.error||''});
      dedupeParams(params).forEach(p=>{
        if(!cr.allParams.has(p.name)) cr.allParams.set(p.name,new Set());
        cr.allParams.get(p.name).add(url);
      });
      scheduleUpdate();

      // Update badge
      const b=$('badge-crawler');
      if(b){b.textContent=cr.pages.size;b.classList.remove('hidden');}

    } catch(e){
      cr.pages.set(url,{status:0,title:'Error',params:[],depth,ms:Date.now()-t0,ct:'',error:String(e)});
    }

    if(cr.delay>0) await new Promise(r=>setTimeout(r,cr.delay));
  }

  cr.running=false;
  evalPage('delete window._cwR');
  renderCrawlerSidebar();
  updateCrawlerPane();
}

function stopCrawl() {
  S.crawl.running=false;
  renderCrawlerSidebar();
  updateCrawlerPane();
}

function selectCrawlUrl(url) {
  S.crawl.selectedUrl=url;
  updateCrawlerPane();
}

function openCrawlerPane() {
  const ex=S.tabs.find(t=>t.id==='crawler-main');
  if(ex){activateTab(ex.paneId);return;}
  openTab('crawler-main','Site Crawler','🕷', pane=>{ pane.id=pane.id; updateCrawlerPane(pane); });
}

function updateCrawlerPane(paneArg) {
  const ex=S.tabs.find(t=>t.id==='crawler-main');
  const pane=paneArg||(ex?$(ex.paneId):null);
  if(!pane) return;
  const cr=S.crawl;
  const statusRank = s => s>=200&&s<300?0:s>=300&&s<400?1:s>=400&&s<500?2:s>=500?3:4;
  const allPages=[...cr.pages.entries()].sort((a,b)=>{
    const rA=statusRank(a[1].status),rB=statusRank(b[1].status);
    if(rA!==rB) return rA-rB;
    return a[0].localeCompare(b[0]);
  });
  const sf=cr.statusFilter||'all';
  const pages=allPages.filter(([,p])=>{
    if(sf==='all') return true;
    if(sf==='2xx') return p.status>=200&&p.status<300;
    if(sf==='3xx') return p.status>=300&&p.status<400;
    if(sf==='4xx') return p.status>=400&&p.status<500;
    if(sf==='5xx') return p.status>=500;
    if(sf==='err') return p.status===0;
    return true;
  });
  const cnt2=allPages.filter(([,p])=>p.status>=200&&p.status<300).length;
  const cnt3=allPages.filter(([,p])=>p.status>=300&&p.status<400).length;
  const cnt4=allPages.filter(([,p])=>p.status>=400&&p.status<500).length;
  const cnt5=allPages.filter(([,p])=>p.status>=500).length;
  const cntE=allPages.filter(([,p])=>p.status===0).length;
  const SENSITIVE=['.env','admin','config','swagger','openapi','graphql','wp-json','api-docs','.git','debug','phpinfo','server-status','elmah','trace.axd'];
  const totalParams=cr.allParams.size;
  const wordlist=[...cr.allParams.keys()].sort().join('\n');
  const selPage=cr.selectedUrl?cr.pages.get(cr.selectedUrl):null;

  pane.innerHTML=`<div class="cw-layout">
    <div class="cw-left">
      <div class="cw-left-toolbar">
        ${cr.running
          ? `<button class="toolbar-btn danger" data-act="crawl-stop">⏹ Stop</button><span class="spin" style="font-size:11px;color:var(--text3)">⬡</span><span style="font-size:11px;color:var(--text3)">Crawling… ${cr.pages.size} pages</span>`
          : `<button class="action-btn primary" data-act="crawl-start" style="font-size:11px;padding:3px 10px">▶ Start</button><span style="font-size:11px;color:var(--text3)">${cr.pages.size} pages · ${totalParams} params</span>`}
        <span class="spacer"></span>
        <button class="toolbar-btn" data-act="crawl-copy" title="Copy full wordlist">⎘ Wordlist</button>
        <button class="toolbar-btn" data-act="crawl-dl" title="Download wordlist">⬇</button>
      </div>
      <div class="cw-filter-bar">
        <button class="cw-filt${sf==='all'?' active':''}" data-act="crawl-filter" data-sf="all">All ${allPages.length}</button>
        ${cnt2?`<button class="cw-filt cw-filt-ok${sf==='2xx'?' active':''}" data-act="crawl-filter" data-sf="2xx">2xx ${cnt2}</button>`:''}
        ${cnt3?`<button class="cw-filt cw-filt-redir${sf==='3xx'?' active':''}" data-act="crawl-filter" data-sf="3xx">3xx ${cnt3}</button>`:''}
        ${cnt4?`<button class="cw-filt cw-filt-err${sf==='4xx'?' active':''}" data-act="crawl-filter" data-sf="4xx">4xx ${cnt4}</button>`:''}
        ${cnt5?`<button class="cw-filt cw-filt-srv${sf==='5xx'?' active':''}" data-act="crawl-filter" data-sf="5xx">5xx ${cnt5}</button>`:''}
        ${cntE?`<button class="cw-filt cw-filt-dead${sf==='err'?' active':''}" data-act="crawl-filter" data-sf="err">ERR ${cntE}</button>`:''}
      </div>
      <div class="scroll cw-url-list" id="cw-url-list">
        ${pages.length===0
          ? `<div class="empty-state"><div class="empty-ico">🕷</div><div class="empty-sub">${allPages.length?'No URLs match this filter':'Click Start to begin crawling'}</div></div>`
          : pages.map(([url,p])=>{
              const sc=p.status;
              const cls=sc>=500?'sc-5xx':sc>=400?'sc-4xx':sc>=300?'sc-3xx':sc>=200?'sc-2xx':'sc-0';
              const active=cr.selectedUrl===url?' cw-url-active':'';
              const short=url.replace(/^https?:\/\/[^/]+/,'').slice(0,60)||'/';
              const statusTxt=sc>0?sc:'ERR';
              const isSensitive=sc>=200&&sc<300&&SENSITIVE.some(s=>short.toLowerCase().includes(s));
              const isServerErr=sc>=500;
              return`<div class="cw-url-item${active}${isSensitive?' cw-url-hot':''}" data-act="crawl-url" data-url="${esc(url)}">
                <span class="cw-sc ${cls}">${statusTxt}</span>
                <span class="cw-path" title="${esc(url)}">${esc(short)}</span>
                ${isSensitive?'<span class="cw-alert" title="Sensitive path responding!">!</span>':''}
                ${isServerErr?'<span class="cw-alert cw-alert-srv" title="Server error">⚠</span>':''}
                ${p.params.length?`<span class="cw-pcount">${p.params.length}p</span>`:''}
              </div>`;
            }).join('')}
      </div>
    </div>
    <div class="cw-right">
      <div class="cw-right-top">
        ${selPage
          ? `<div class="cw-page-header">
              <div class="cw-page-title">${esc(selPage.title||cr.selectedUrl||'')} <span class="cw-sc ${selPage.status>=500?'sc-5xx':selPage.status>=400?'sc-4xx':selPage.status>=300?'sc-3xx':selPage.status>=200?'sc-2xx':'sc-0'}">${selPage.status>0?selPage.status:'ERR'}</span></div>
              <div class="cw-page-url">${esc(cr.selectedUrl||'')}</div>
              <div style="font-size:10px;color:var(--text3);margin-top:2px">${selPage.params.length} params · ${selPage.ms}ms · depth ${selPage.depth} · ${fmtBytes(selPage.size||0)}${selPage.error?' · <span style="color:var(--red)">'+esc(selPage.error)+'</span>':''}</div>
            </div>
            <div class="scroll" style="flex:1">
              ${selPage.params.length
                ? `<table class="params-table"><thead><tr><th>#</th><th>Parameter</th><th>Type</th><th>Sample</th></tr></thead><tbody>${
                    selPage.params.map((p,i)=>`<tr><td style="color:var(--text3);text-align:right">${i+1}</td><td class="pm-name"><span class="pm-name-text">${esc(p.name)}</span>${p.src==='hidden'?'<span class="pm-tag pm-tag-hidden">hidden</span>':''}</td><td><span class="pm-type pm-type-${p.src.replace('-','_')}">${p.src}</span></td><td class="pm-val">${esc((p.val||'').slice(0,50))}</td></tr>`).join('')
                  }</tbody></table>`
                : `<div class="empty-state"><div class="empty-sub">No params on this page</div></div>`}
            </div>`
          : `<div class="empty-state"><div class="empty-ico">👆</div><div class="empty-sub">Click a URL to see its params</div></div>`}
      </div>
      <div class="cw-wordlist-panel">
        <div class="pm-wl-header">
          GLOBAL WORDLIST — ${totalParams} unique params
          <div style="display:flex;gap:4px">
            <button class="svb-copy" data-act="crawl-copy" style="position:static">⎘ Copy</button>
            <button class="svb-copy" data-act="crawl-dl" style="position:static">⬇ .txt</button>
          </div>
        </div>
        <pre class="pm-wl-body scroll" style="flex:1">${esc(wordlist)||'<empty — run crawler first>'}</pre>
      </div>
    </div>
  </div>`;
}

function copyCrawlWordlist() {
  const wl=[...S.crawl.allParams.keys()].sort().join('\n');
  copyText(wl);
  const btn=qs('[data-act="crawl-copy"]');
  if(btn) flash(btn,'✅ Copied!');
}

function downloadCrawlWordlist() {
  const wl=[...S.crawl.allParams.keys()].sort().join('\n');
  if(!wl) return;
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([wl],{type:'text/plain'}));
  a.download='params-wordlist-'+(S.crawl.domain||'site')+'.txt';
  a.click();
}

// ══════════════════════════════════════════════
// INIT
// ══════════════════════════════════════════════
(async ()=>{
  const url=await evalPage('location.href');
  const st=$('st-url');
  if(st&&url) st.textContent=(()=>{try{return new URL(url).hostname;}catch(e){return url;}})();
  setTimeout(runScan, 600);
})();
