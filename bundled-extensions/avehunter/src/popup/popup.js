import { severityScore } from '../shared/utils.js';

let allFindings = [];
let currentFilter = 'all';
let currentTabId = null;
let pollTimer = null;

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab.id;

  // Show real version from manifest
  const manifest = chrome.runtime.getManifest();
  document.getElementById('ext-version').textContent = `v${manifest.version}`;

  await checkScope(tab.url);
  await loadFindings();
  setupEventListeners();

  // Poll every 1.5s while popup is open — catches async scan results
  pollTimer = setInterval(loadFindings, 1500);
}

async function checkScope(url) {
  const scope = await msg('GET_SCOPE');
  if (!scope.enabled || !scope.domains.length) return;
  try {
    const hostname = new URL(url).hostname;
    const inScope = scope.domains.some(d => hostname === d || hostname.endsWith('.' + d));
    if (!inScope) document.getElementById('scope-warning').classList.remove('hidden');
  } catch {}
}

async function loadFindings() {
  const findings = await msg('GET_FINDINGS', { tabId: currentTabId });

  // Don't re-render if nothing changed
  if (JSON.stringify(findings) === JSON.stringify(allFindings)) return;

  allFindings = findings.sort((a, b) => severityScore(b.severity) - severityScore(a.severity));
  renderSummary();
  renderFindings();

  const vulnCount = findings.filter(f => f.severity !== 'info').length;
  const infoCount = findings.filter(f => f.severity === 'info').length;
  const statusEl = document.getElementById('scan-status');

  if (!findings.length) {
    statusEl.textContent = 'Scanning…';
  } else if (vulnCount) {
    statusEl.textContent = `${vulnCount} vulnerability${vulnCount !== 1 ? 'ies' : ''} found`;
    statusEl.style.color = '#e17055';
  } else {
    statusEl.textContent = `${infoCount} library detected`;
    statusEl.style.color = '#a29bfe';
  }
}

function renderSummary() {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of allFindings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }
  for (const [sev, n] of Object.entries(counts)) {
    const el = document.querySelector(`#stat-${sev} .count`);
    if (el) el.textContent = n;
  }
}

function renderFindings() {
  const list = document.getElementById('findings-list');
  const empty = document.getElementById('empty-state');

  const filtered = currentFilter === 'all'
    ? allFindings
    : allFindings.filter(f => f.severity === currentFilter);

  if (!filtered.length) {
    empty.classList.remove('hidden');
    list.querySelectorAll('.finding-card').forEach(c => c.remove());
    empty.querySelector('.empty-subtitle').textContent = 'Scanning in progress…';
    return;
  }

  empty.classList.add('hidden');
  list.querySelectorAll('.finding-card').forEach(c => c.remove());

  for (const finding of filtered) {
    list.appendChild(buildCard(finding));
  }
}

function buildCard(f) {
  const card = document.createElement('div');
  card.className = 'finding-card';

  const cveList = (f.cve || []).slice(0, 2).join(', ');
  const fnTags = (f.functions || []).slice(0, 5)
    .map(fn => `<span class="fn-tag">${fn}()</span>`).join('');

  const nvdLinks = (f.cve || []).map(c =>
    `<a href="https://nvd.nist.gov/vuln/detail/${c}" target="_blank">${c}</a>`
  ).join(', ');

  const ghsaLink = f.ghsa
    ? `<a href="https://github.com/advisories/${f.ghsa}" target="_blank">${f.ghsa}</a>`
    : 'N/A';

  const versionDisplay = f.version === 'scanning...'
    ? `<span style="color:#636e72;font-style:italic">scanning…</span>`
    : `v${f.version}`;

  // Só mostra o selo de confiança quando existe uma função vulnerável
  // conhecida pra checar (achados info/sem `functions` não têm o que confirmar).
  const confidenceBadge = f.confidence === 'low' || (f.functions && f.functions.length && !f.confirmed)
    ? `<span class="confidence-badge unconfirmed" title="A versão coincide com uma faixa vulnerável, mas a aplicabilidade/uso não foi confirmado nesta página. Severidade potencial: ${f.potentialSeverity || f.severity}.">? candidato</span>`
    : (f.confirmed || f.confidence === 'high')
      ? `<span class="confidence-badge confirmed" title="Evidência adicional de uso foi encontrada no código da página.">✓ evidência</span>`
      : '';

  card.innerHTML = `
    <div class="finding-header">
      <span class="severity-badge ${f.severity}">${f.severity}</span>
      ${confidenceBadge}
      <span class="finding-lib">${f.library}</span>
      <span class="finding-version">${versionDisplay}</span>
      <span class="finding-cve">${cveList || ''}</span>
    </div>
    <div class="finding-info">${f.info}</div>
    <div class="finding-details">
      <div class="finding-detail-row">
        <span class="detail-label">CVE</span>
        <span class="detail-value">${nvdLinks || 'N/A'}</span>
      </div>
      <div class="finding-detail-row">
        <span class="detail-label">GHSA</span>
        <span class="detail-value">${ghsaLink}</span>
      </div>
      <div class="finding-detail-row">
        <span class="detail-label">Detected via</span>
        <span class="detail-value">${f.detectionMethod}</span>
      </div>
      <div class="finding-detail-row">
        <span class="detail-label">Source</span>
        <span class="detail-value" title="${f.source}">${truncate(f.source, 55)}</span>
      </div>
      ${fnTags ? `<div class="finding-functions">${fnTags}</div>` : ''}
    </div>
  `;

  card.addEventListener('click', () => card.classList.toggle('expanded'));
  return card;
}

function truncate(str, max) {
  if (!str || str.length <= max) return str;
  return '…' + str.slice(-(max - 1));
}

function setupEventListeners() {
  document.querySelectorAll('.filter-tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentFilter = btn.dataset.filter;
      renderFindings();
    });
  });

  ['critical', 'high', 'medium', 'low', 'info'].forEach(sev => {
    const el = document.getElementById(`stat-${sev}`);
    if (!el) return;
    el.addEventListener('click', () => {
      document.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
      const tab = document.querySelector(`.filter-tab[data-filter="${sev}"]`);
      if (tab) tab.classList.add('active');
      currentFilter = sev;
      renderFindings();
    });
  });

  const exportBtn = document.getElementById('btn-export');
  const exportMenu = document.getElementById('export-menu');
  exportBtn.addEventListener('click', e => {
    e.stopPropagation();
    exportMenu.classList.toggle('hidden');
  });
  document.addEventListener('click', () => exportMenu.classList.add('hidden'));

  exportMenu.querySelectorAll('button[data-format]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const content = await msg('EXPORT', { tabId: currentTabId, format: btn.dataset.format });
      if (content) downloadText(content, btn.dataset.format);
    });
  });

  document.getElementById('btn-refresh').addEventListener('click', async () => {
    clearInterval(pollTimer);
    await msg('CLEAR_FINDINGS', { tabId: currentTabId });
    chrome.tabs.reload(currentTabId);
    window.close();
  });

  document.getElementById('btn-settings').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('open-options').addEventListener('click', e => {
    e.preventDefault();
    chrome.runtime.openOptionsPage();
  });

  // Stop polling when popup closes
  window.addEventListener('unload', () => clearInterval(pollTimer));
}

function downloadText(content, format) {
  const ext = format === 'json' ? 'json' : 'md';
  const blob = new Blob([content], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `avehunter-report-${Date.now()}.${ext}`;
  a.click();
  URL.revokeObjectURL(url);
}

function msg(type, extra = {}) {
  return new Promise(resolve => chrome.runtime.sendMessage({ type, ...extra }, resolve));
}

init();
