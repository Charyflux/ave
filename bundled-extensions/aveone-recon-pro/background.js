// AveOne Recon Pro v2 — Background Service Worker
// Autor: AndréV AveOne — aveone.com.br
// Captura response headers, detecta WAF e actualiza badge.

(() => {
  const _setBadgeText = chrome.action.setBadgeText.bind(chrome.action);
  chrome.action.setBadgeText = (details) => {
    try {
      console.log(
        "__AVE_ALERT__" +
          JSON.stringify({
            tabId:
              details && typeof details.tabId === "number"
                ? details.tabId
                : null,
            text: (details && details.text) || "",
          }),
      );
    } catch {}
    return _setBadgeText(details);
  };
})();

const headerStore = {};   // hostname → { securityHeaders, serverInfo, waf, status, ts }
const WAF_SIGNATURES = {
  cloudflare:  ['cf-ray', 'cf-cache-status'],
  akamai:      ['x-akamai-transformed', 'x-akamai-request-id'],
  fastly:      ['x-fastly-request-id', 'fastly-restarts'],
  imperva:     ['x-cdn', 'x-iinfo'],
  sucuri:      ['x-sucuri-id', 'x-sucuri-cache'],
  awswaf:      ['x-amzn-requestid'],
  f5bigip:     ['x-wa-info', 'x-cnection'],
  barracuda:   ['barra_counter_session'],
};

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.type !== 'main_frame') return;

    const hostname = new URL(details.url).hostname;
    const headers  = {};
    for (const h of details.responseHeaders || []) {
      headers[h.name.toLowerCase()] = h.value;
    }

    const securityHeaders = {
      'content-security-policy':      { present: !!headers['content-security-policy'],      value: headers['content-security-policy']      || null },
      'strict-transport-security':    { present: !!headers['strict-transport-security'],    value: headers['strict-transport-security']    || null },
      'x-frame-options':              { present: !!headers['x-frame-options'],              value: headers['x-frame-options']              || null },
      'x-content-type-options':       { present: !!headers['x-content-type-options'],       value: headers['x-content-type-options']       || null },
      'referrer-policy':              { present: !!headers['referrer-policy'],              value: headers['referrer-policy']              || null },
      'permissions-policy':           { present: !!headers['permissions-policy'],           value: headers['permissions-policy']           || null },
      'cross-origin-opener-policy':   { present: !!headers['cross-origin-opener-policy'],   value: headers['cross-origin-opener-policy']   || null },
      'cross-origin-embedder-policy': { present: !!headers['cross-origin-embedder-policy'], value: headers['cross-origin-embedder-policy'] || null },
      'cross-origin-resource-policy': { present: !!headers['cross-origin-resource-policy'], value: headers['cross-origin-resource-policy'] || null },
    };

    const serverInfo = {
      server:        headers['server']                      || null,
      poweredBy:     headers['x-powered-by']               || null,
      via:           headers['via']                        || null,
      cfRay:         headers['cf-ray']                     || null,
      cfCacheStatus: headers['cf-cache-status']            || null,
      cors:          headers['access-control-allow-origin'] || null,
    };

    // WAF detection via response headers
    let detectedWAF = null;
    for (const [waf, sigs] of Object.entries(WAF_SIGNATURES)) {
      if (sigs.some(s => headers[s] !== undefined)) { detectedWAF = waf; break; }
    }

    // CORS misconfiguration: wildcard + credentials
    const corsOrigin = headers['access-control-allow-origin'];
    const corsCredentials = headers['access-control-allow-credentials'];
    const corsMisc = corsOrigin === '*' && corsCredentials === 'true';

    headerStore[hostname] = { securityHeaders, serverInfo, waf: detectedWAF, corsMisc, status: details.statusCode, ts: Date.now() };
    chrome.storage.local.set({ [`headers_${hostname}`]: headerStore[hostname] });
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

const REQUIRED_HDRS = [
  'content-security-policy', 'strict-transport-security',
  'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy',
];

function updateBadge(tabId, data, hdrs) {
  let count = 0;
  count += (data.jqVulns   || []).length;
  count += (data.secrets    || []).length;
  count += (data.badCookies || []).length;
  count += (data.wafFound   || []).length;
  if (hdrs?.securityHeaders) {
    count += REQUIRED_HDRS.filter(k => !hdrs.securityHeaders[k]?.present).length;
  }
  if (hdrs?.corsMisc) count += 1;

  if (count === 0) {
    chrome.action.setBadgeText({ text: '✓', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#00c853', tabId });
  } else if (count < 10) {
    chrome.action.setBadgeText({ text: String(count), tabId });
    chrome.action.setBadgeBackgroundColor({ color: count >= 5 ? '#ff3355' : '#ff9900', tabId });
  } else {
    chrome.action.setBadgeText({ text: '9+', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#ff3355', tabId });
  }

  const lines = [];
  if ((data.jqVulns   || []).length) lines.push(`⚠️ ${data.jqVulns.length} jQuery XSS`);
  if ((data.secrets    || []).length) lines.push(`🔑 ${data.secrets.length} secret(s)`);
  if ((data.badCookies || []).length) lines.push(`🍪 ${data.badCookies.length} cookie inseguro`);
  if ((data.wafFound   || []).length) lines.push(`🛡️ WAF: ${data.wafFound[0]}`);
  if (hdrs?.corsMisc)                 lines.push('🔓 CORS wildcard+credentials');
  const missingHdrs = hdrs?.securityHeaders
    ? REQUIRED_HDRS.filter(k => !hdrs.securityHeaders[k]?.present).length : 0;
  if (missingHdrs) lines.push(`🔐 ${missingHdrs} header(s) ausente(s)`);

  chrome.action.setTitle({
    title: lines.length ? `AveOne Recon Pro — ${count} achado(s)\n${lines.join('\n')}` : 'AveOne Recon Pro — Limpa ✓',
    tabId,
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'SCAN_RESULT') {
    const hostname = new URL(msg.data.url).hostname;
    chrome.storage.local.set({ [`scan_${hostname}`]: msg.data });
    const hdrs = headerStore[hostname] || null;
    if (sender.tab?.id) updateBadge(sender.tab.id, msg.data, hdrs);
  }
  if (msg.type === 'GET_HEADERS') {
    sendResponse(headerStore[msg.hostname] || null);
  }
  return true;
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url?.startsWith('http')) return;
  const hostname = new URL(tab.url).hostname;
  chrome.action.setBadgeText({ text: '…', tabId });
  chrome.action.setBadgeBackgroundColor({ color: '#334155', tabId });
  let attempts = 0;
  const check = setInterval(async () => {
    attempts++;
    const stored = await chrome.storage.local.get([`scan_${hostname}`, `headers_${hostname}`]);
    const scan = stored[`scan_${hostname}`];
    const hdrs = stored[`headers_${hostname}`] || headerStore[hostname];
    if (scan || attempts > 10) {
      clearInterval(check);
      if (scan) updateBadge(tabId, scan, hdrs);
      else chrome.action.setBadgeText({ text: '', tabId });
    }
  }, 500);
});
