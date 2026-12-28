(() => {
'use strict';

let currentTabId = null;
let refreshTimer = null;

function esc(s) {
  if (s == null) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function truncUrl(url) {
  if (!url) return '';
  try {
    const u = new URL(url);
    const p = u.pathname + (u.search.length > 20 ? u.search.slice(0,20)+'…' : u.search);
    return p;
  } catch(e) { return url.slice(0,50); }
}

function levelColor(level) {
  return {critical:'#ff4444', high:'#ff8800', medium:'#ffcc00', low:'#00ccff', clean:'#3fb950', pending:'#8b949e'}[level] || '#8b949e';
}
function levelBg(level) {
  return {
    critical:'rgba(255,68,68,.18)', high:'rgba(255,136,0,.15)',
    medium:'rgba(255,204,0,.14)', low:'rgba(0,204,255,.1)',
    clean:'rgba(63,185,80,.1)', pending:'rgba(255,255,255,.05)'
  }[level] || 'rgba(255,255,255,.04)';
}

function render(data) {
  if (!data || data.total === 0) {
    document.getElementById('top-badge').textContent = data ? (data.total === 0 ? 'Browsing…' : 'No data') : 'No data';
    document.getElementById('top-badge').className = 'header-badge';
    document.getElementById('n-critical').textContent = 0;
    document.getElementById('n-high').textContent = 0;
    document.getElementById('n-medium').textContent = 0;
    document.getElementById('n-total').textContent = data?.total || 0;
    document.getElementById('finding-list').innerHTML =
      '<div class="no-data">Open DevTools (F12) → "IDOR Hunter" tab<br>Browse the target site to capture traffic</div>';
    return;
  }

  const { critical=0, high=0, medium=0, low=0, total=0, findings=[] } = data;
  document.getElementById('n-critical').textContent = critical;
  document.getElementById('n-high').textContent = high;
  document.getElementById('n-medium').textContent = medium;
  document.getElementById('n-total').textContent = total;

  const count = critical + high + medium;
  const badge = document.getElementById('top-badge');
  if (critical > 0) {
    badge.textContent = '⚠ ' + count + ' CRITICAL'; badge.className = 'header-badge crit';
  } else if (high > 0) {
    badge.textContent = '⚡ ' + count + ' HIGH'; badge.className = 'header-badge high';
  } else if (medium > 0) {
    badge.textContent = count + ' MEDIUM'; badge.className = 'header-badge high';
  } else if (total > 0) {
    badge.textContent = '✓ Clean (' + total + ' tested)'; badge.className = 'header-badge clean';
  } else {
    badge.textContent = 'No data'; badge.className = 'header-badge';
  }

  const list = document.getElementById('finding-list');
  const interesting = (findings || []).filter(f => ['critical','high','medium','low'].includes(f.level))
    .sort((a,b) => {
      const order = {critical:0,high:1,medium:2,low:3};
      return (order[a.level]||3) - (order[b.level]||3);
    });

  if (interesting.length === 0) {
    list.innerHTML = `<div class="no-data" style="color:#3fb950">
      ✓ ${total} request${total!==1?'s':''} tested — no IDOR found<br>
      <span style="font-size:10px;color:#484f58">Access controls appear to be working</span>
    </div>`;
  } else {
    list.innerHTML = interesting.map(f => `
      <div class="finding-item">
        <div class="fi-top">
          <span class="fi-badge" style="background:${levelBg(f.level)};color:${levelColor(f.level)}">${f.level.toUpperCase()}</span>
          <span class="fi-method">${esc(f.method)}</span>
          <span class="fi-url" title="${esc(f.url)}">${esc(truncUrl(f.url))}</span>
          <span class="fi-score">${f.score}/100</span>
        </div>
      </div>`).join('');
  }
}

function loadForActiveTab() {
  chrome.tabs.query({ active:true, currentWindow:true }, tabs => {
    if (!tabs[0]) return;
    const tabId = tabs[0].id;
    currentTabId = tabId;

    chrome.storage.local.get(['idorSessB', 'tab_'+tabId], data => {
      const sessB = data.idorSessB;
      const tabData = data['tab_'+tabId] || null;

      const dot = document.getElementById('dot-b');
      const val = document.getElementById('sessb-val');
      if (sessB) {
        dot.className = 'sess-dot cfg';
        const label = sessB.type === 'bearer' ? 'Bearer token'
          : sessB.type === 'cookie' ? 'Cookie configured'
          : sessB.type === 'apikey' ? (sessB.key || 'API key')
          : sessB.custom?.length + ' custom headers';
        val.textContent = label;
        val.style.color = 'var(--acc2)';
        document.getElementById('auto-pill').className = 'auto-pill';
        document.getElementById('auto-pill').textContent = '⚡ AUTO ON';
      } else {
        dot.className = 'sess-dot';
        val.textContent = 'Not configured — open DevTools';
        val.style.color = '';
        document.getElementById('auto-pill').className = 'auto-pill off';
        document.getElementById('auto-pill').textContent = 'AUTO OFF';
      }

      render(tabData);
    });
  });
}

// Live refresh every 1.5s while popup is open
function startRefresh() {
  loadForActiveTab();
  refreshTimer = setInterval(loadForActiveTab, 1500);
}

function stopRefresh() {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
}

document.getElementById('btn-devtools').addEventListener('click', () => {
  document.getElementById('howto-overlay').classList.remove('hidden');
});

document.getElementById('howto-close').addEventListener('click', () => {
  document.getElementById('howto-overlay').classList.add('hidden');
});

document.getElementById('btn-clear').addEventListener('click', () => {
  chrome.tabs.query({ active:true, currentWindow:true }, tabs => {
    if (!tabs[0]) return;
    chrome.runtime.sendMessage({ type:'idor-clear', tabId: tabs[0].id }).catch(() => {});
    chrome.storage.local.remove('tab_' + tabs[0].id);
    render(null);
  });
});

window.addEventListener('unload', stopRefresh);

startRefresh();

})();
