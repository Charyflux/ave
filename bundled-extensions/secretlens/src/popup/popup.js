let allFindings = [];
let currentFilter = 'all';
let currentTabId = null;

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// IDs com verificador real no background (src/background/worker.js VERIFIERS).
// Mantido em espelho manual (mesmo padrão de PATTERNS duplicado entre
// scanner.js/patterns.js neste projeto — arquivos aqui não importam uns dos
// outros). Fora desta lista cai no fallback "copiar curl".
const LIVE_VERIFY_IDS = new Set([
  'github-pat-classic', 'github-fine-grained', 'github-oauth', 'github-actions',
  'openai-key', 'anthropic-key', 'stripe-secret-live', 'stripe-secret-test',
  'sendgrid', 'npm-token', 'huggingface-token', 'heroku-api-key',
  'netlify-token', 'vercel-token', 'notion-secret', 'slack-bot-token',
  'slack-user-token', 'discord-bot-token', 'discord-webhook', 'telegram-bot-token',
  'mailgun', 'mailchimp', 'mapbox-secret-token', 'aws-access-key',
  'supabase-publishable', 'supabase-anon-key', 'supabase-service-role', 'supabase-secret-key',
]);

// Padrões SEM serviço identificado — não há endpoint universal pra testar
// (qualquer string pode ser "secret=..."). Em vez de deixar o card sem ação
// nenhuma, oferece um template de curl pra testar contra a própria origem da
// página onde o segredo apareceu (é o alvo mais provável).
const GENERIC_PROBE_IDS = new Set(['generic-secret', 'hex-secret', 'bearer-token', 'basic-auth']);
let currentOrigin = '';

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab.id;
  try { currentOrigin = new URL(tab.url).origin; } catch (e) { currentOrigin = ''; }

  const manifest = chrome.runtime.getManifest();
  document.getElementById('ext-version').textContent = `v${manifest.version}`;

  await loadFindings();
  setupListeners();
}

async function loadFindings() {
  const raw = await msg('GET_FINDINGS', { tabId: currentTabId });
  allFindings = (raw || []).sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  renderStats();
  renderFindings();

  const statusEl = document.getElementById('scan-status');
  if (!allFindings.length) {
    statusEl.textContent = 'No findings';
    statusEl.style.color = '';
  } else {
    const crit = allFindings.filter(f => f.severity === 'critical').length;
    const high = allFindings.filter(f => f.severity === 'high').length;
    statusEl.textContent = `${allFindings.length} secret${allFindings.length !== 1 ? 's' : ''} found`;
    statusEl.style.color = crit > 0 ? '#d63031' : high > 0 ? '#e17055' : '#fdcb6e';
  }
}

function renderStats() {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of allFindings) if (counts[f.severity] !== undefined) counts[f.severity]++;
  for (const [sev, n] of Object.entries(counts)) {
    const el = document.querySelector(`#stat-${sev} .n`);
    if (el) el.textContent = n;
  }
}

function renderFindings() {
  const list = document.getElementById('findings-list');
  const empty = document.getElementById('empty-state');

  const filtered = currentFilter === 'all'
    ? allFindings
    : allFindings.filter(f => f.severity === currentFilter);

  list.querySelectorAll('.finding-card').forEach(c => c.remove());

  if (!filtered.length) {
    empty.classList.remove('hidden');
    return;
  }

  empty.classList.add('hidden');
  for (const f of filtered) list.appendChild(buildCard(f));
}

// ── Verificação Live por tipo de token ──────────────────────────────────────
function getLiveVerifyButton(f) {
  const id = f.patternId;
  const v  = encodeURIComponent(f.value);
  const curlMap = {
    'aws-access-key':   `curl -s "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15" --aws-sigv4 "aws:amz:us-east-1:sts" --user "${f.value}:SECRET"`,
    'github-pat-classic': `curl -s -H "Authorization: Bearer ${f.value}" https://api.github.com/user`,
    'github-fine-grained': `curl -s -H "Authorization: Bearer ${f.value}" https://api.github.com/user`,
    'openai-key':       `curl -s -H "Authorization: Bearer ${f.value}" https://api.openai.com/v1/models`,
    'anthropic-key':    `curl -s -H "x-api-key: ${f.value}" -H "anthropic-version: 2023-06-01" https://api.anthropic.com/v1/models`,
    'stripe-secret-live': `curl -s -H "Authorization: Bearer ${f.value}" https://api.stripe.com/v1/balance`,
    'stripe-secret-test': `curl -s -H "Authorization: Bearer ${f.value}" https://api.stripe.com/v1/balance`,
    'supabase-publishable': `curl -s "${f.value.replace(/sb_publishable_.*/, '')}rest/v1/profiles?select=*" -H "apikey: ${f.value}"`,
    'slack-bot-token':  `curl -s -H "Authorization: Bearer ${f.value}" https://slack.com/api/auth.test`,
    'sendgrid':         `curl -s -H "Authorization: Bearer ${f.value}" https://api.sendgrid.com/v3/user/profile`,
    'npm-token':        `curl -s -H "Authorization: Bearer ${f.value}" https://registry.npmjs.org/-/whoami`,
    'huggingface-token':`curl -s -H "Authorization: Bearer ${f.value}" https://huggingface.co/api/whoami`,
    'github-oauth':     `curl -s -H "Authorization: Bearer ${f.value}" https://api.github.com/user`,
  };
  const docsMap = {
    'aws-access-key':   'https://docs.aws.amazon.com/cli/latest/reference/sts/get-caller-identity.html',
    'stripe-secret-live': 'https://stripe.com/docs/api/balance/balance_retrieve',
    'supabase-publishable': 'https://supabase.com/docs/reference/javascript/introduction',
    'openai-key':       'https://platform.openai.com/docs/api-reference/models/list',
    'anthropic-key':    'https://docs.anthropic.com/en/api/models-list',
  };

  let html = '';
  if (LIVE_VERIFY_IDS.has(id)) {
    // Botão de verificação AO VIVO — faz o request de verdade no background
    // e troca o próprio botão pelo resultado (✅ válida / ❌ morta / ⚠️ erro).
    html += `<button class="verify-btn verify-live-btn" data-pattern="${escAttr(id)}" data-value="${escAttr(f.value)}">⚡ Verificar agora</button>`;
    html += `<span class="verify-result" aria-live="polite"></span>`;
  } else if (curlMap[id]) {
    html += `<button class="verify-btn" data-curl="${escAttr(curlMap[id])}">📋 Copiar curl</button>`;
  } else if (GENERIC_PROBE_IDS.has(id) && currentOrigin) {
    // Serviço não identificado — não existe endpoint universal pra confirmar
    // isto automaticamente. Em vez de deixar o card sem ação nenhuma, oferece
    // um template de curl pra testar manualmente contra a própria origem da
    // página onde o segredo apareceu (o alvo mais provável de uso real).
    const probe = [
      `# SecretLens não identificou o serviço — teste manual contra a própria origem:`,
      `curl -s -H "Authorization: Bearer ${f.value}" ${currentOrigin}/api/me`,
      `curl -s -H "X-API-Key: ${f.value}" ${currentOrigin}/api/me`,
      `curl -s -u "${f.value}:" ${currentOrigin}/api/me   # Basic, secret como usuário`,
      `# Ajuste /api/me para um endpoint autenticado real do site.`,
    ].join('\n');
    html += `<button class="verify-btn" data-curl="${escAttr(probe)}">🧪 Copiar curl de teste</button>`;
  }
  if (docsMap[id]) {
    html += `<a class="action-link" href="${escAttr(docsMap[id])}" target="_blank">📖 Docs →</a>`;
  }
  return html;
}

// Dispara a verificação ao vivo via background e atualiza o card com o
// resultado. Alguns tipos precisam de um SEGUNDO achado pareado da mesma aba
// pra verificar (AWS Access Key precisa do Secret Key; qualquer chave Supabase
// precisa da Project URL) — procura entre os findings atuais antes de chamar.
async function runLiveVerify(btn, resultEl) {
  const patternId = btn.dataset.pattern;
  const value      = btn.dataset.value;

  let pairedSecret;
  if (patternId === 'aws-access-key') {
    const secretRe = /(?:aws[_\-. ]?secret|secret[_\-. ]?access[_\-. ]?key)\s*[=:]\s*["']?([A-Za-z0-9/+]{40})/i;
    const pair = allFindings.find(x => x.patternId === 'aws-secret');
    if (pair) {
      const m = secretRe.exec(pair.context || '');
      pairedSecret = m ? m[1] : pair.value;
    }
  } else if (patternId.startsWith('supabase-')) {
    const pair = allFindings.find(x => x.patternId === 'supabase-url');
    if (pair) pairedSecret = pair.value;
  }

  btn.disabled = true;
  btn.textContent = '⏳ Verificando…';
  resultEl.textContent = '';
  resultEl.className = 'verify-result';

  const res = await msg('VERIFY_KEY', { patternId, value, pairedSecret });

  btn.disabled = false;
  btn.textContent = '⚡ Verificar de novo';

  const labels = {
    valid:       '✅ VÁLIDA — chave ativa',
    invalid:     '❌ Inválida/revogada',
    unknown:     `⚠️ Inconclusivo (HTTP ${res.httpStatus ?? '?'})`,
    error:       `⚠️ ${res.detail || 'Erro ao verificar'}`,
    unsupported: 'Verificação não disponível p/ este tipo',
  };
  resultEl.textContent = labels[res.status] || 'Resultado desconhecido';
  resultEl.className = `verify-result vr-${res.status}`;
  if (res.detail && res.status === 'valid') {
    resultEl.title = res.detail;
  }
}

function buildCard(f) {
  const card = document.createElement('div');
  card.className = 'finding-card';
  card.style.borderLeft = `3px solid ${f.color}`;

  // Gerar botões de verificação live por tipo de token
  const verifyBtn = getLiveVerifyButton(f);

  card.innerHTML = `
    <div class="card-header">
      <span class="sev-badge sev-${f.severity}">${f.severity}</span>
      <span class="card-name">${esc(f.name)}</span>
      <button class="copy-btn" title="Copy value" data-v="${escAttr(f.value)}">⎘</button>
    </div>
    <div class="card-val" title="${escAttr(f.value)}">${esc(f.value)}</div>
    <div class="card-detail">
      <div class="dr"><span class="dl">Category</span><span class="dv">${esc(f.category)}</span></div>
      <div class="dr"><span class="dl">Source</span><span class="dv mono" title="${escAttr(f.source)}">${esc(trunc(f.source, 45))}</span></div>
      <div class="dr"><span class="dl">Full value</span><span class="dv mono break">${esc(f.value)}</span></div>
      <div class="tip">💡 ${esc(f.tip)}</div>
      <div class="action-row">
        ${f.patternId === 'jwt' ? `<a class="action-link" href="https://jwt.io/#debugger-io?token=${encodeURIComponent(f.value)}" target="_blank">🔍 Decode JWT →</a>` : ''}
        ${verifyBtn}
      </div>
    </div>`;

  card.querySelector('.card-header').addEventListener('click', () => {
    card.classList.toggle('expanded');
  });

  card.querySelector('.copy-btn').addEventListener('click', e => {
    e.stopPropagation();
    const btn = e.currentTarget;
    navigator.clipboard.writeText(btn.dataset.v).then(() => {
      btn.textContent = '✓';
      setTimeout(() => { btn.textContent = '⎘'; }, 1200);
    });
  });

  const liveBtn = card.querySelector('.verify-live-btn');
  if (liveBtn) {
    liveBtn.addEventListener('click', e => {
      e.stopPropagation();
      runLiveVerify(liveBtn, card.querySelector('.verify-result'));
    });
  } else {
    const vBtn = card.querySelector('.verify-btn');
    if (vBtn) {
      vBtn.addEventListener('click', e => {
        e.stopPropagation();
        navigator.clipboard.writeText(vBtn.dataset.curl).then(() => {
          vBtn.textContent = '✅ Copiado!';
          setTimeout(() => { vBtn.textContent = '📋 Copiar curl'; }, 2000);
        });
      });
    }
  }

  return card;
}

function setupListeners() {
  // Filter tabs
  document.querySelectorAll('.ftab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.ftab').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentFilter = btn.dataset.filter;
      renderFindings();
    });
  });

  // Stat click = filter
  ['critical','high','medium','low','info'].forEach(sev => {
    document.getElementById(`stat-${sev}`)?.addEventListener('click', () => {
      document.querySelectorAll('.ftab').forEach(b => b.classList.remove('active'));
      const tab = document.querySelector(`.ftab[data-filter="${sev}"]`);
      if (tab) tab.classList.add('active');
      currentFilter = sev;
      renderFindings();
    });
  });

  // Export dropdown
  const exportBtn = document.getElementById('btn-export');
  const exportMenu = document.getElementById('export-menu');
  exportBtn.addEventListener('click', e => {
    e.stopPropagation();
    exportMenu.classList.toggle('hidden');
  });
  document.addEventListener('click', () => exportMenu.classList.add('hidden'));
  exportMenu.querySelectorAll('button[data-fmt]').forEach(btn => {
    btn.addEventListener('click', () => {
      const content = btn.dataset.fmt === 'json'
        ? exportJSON()
        : exportMarkdown();
      downloadText(content, btn.dataset.fmt === 'json' ? 'json' : 'md');
    });
  });

  // Clear
  document.getElementById('btn-clear').addEventListener('click', async () => {
    await msg('CLEAR_FINDINGS', { tabId: currentTabId });
    allFindings = [];
    renderStats();
    renderFindings();
    document.getElementById('scan-status').textContent = 'Cleared';
    document.getElementById('scan-status').style.color = '';
  });
}

function exportJSON() {
  return JSON.stringify(allFindings, null, 2);
}

function exportMarkdown() {
  const lines = [
    `# SecretLens Report`,
    `**URL:** ${location?.href || 'unknown'}`,
    `**Date:** ${new Date().toISOString()}`,
    `**Total findings:** ${allFindings.length}`,
    '',
  ];
  for (const f of allFindings) {
    lines.push(`## [${f.severity.toUpperCase()}] ${f.name}`);
    lines.push(`- **Category:** ${f.category}`);
    lines.push(`- **Description:** ${f.description}`);
    lines.push(`- **Value:** \`${f.value}\``);
    lines.push(`- **Source:** ${f.source}`);
    lines.push(`- **Tip:** ${f.tip}`);
    lines.push('');
  }
  return lines.join('\n');
}

function downloadText(content, ext) {
  const blob = new Blob([content], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `secretlens-${Date.now()}.${ext}`;
  a.click();
  URL.revokeObjectURL(url);
}

function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function escAttr(s) {
  return String(s || '').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
function trunc(s, max) {
  if (!s || s.length <= max) return s;
  return '…' + s.slice(-(max - 1));
}

function msg(type, extra = {}) {
  return new Promise(r => chrome.runtime.sendMessage({ type, ...extra }, r));
}

init();
