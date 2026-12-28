// AveOne XSS Hunter — background service worker
importScripts("waf.js");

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

const findingsByTab = new Map();
const wafByTab = new Map();
const notified = new Set();

function updateBadge(tabId) {
  const findings = findingsByTab.get(tabId) || [];
  const high = findings.filter(f => f.severity === "high").length;
  const text = findings.length ? String(findings.length) : "";
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: high ? "#f85149" : "#d29922" });
}

function notifyHigh(tabId, finding) {
  const key = `${tabId}:${finding.title}:${finding.detail || ""}`;
  if (notified.has(key)) return;
  notified.add(key);
  if (chrome.notifications?.create)
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: "AveOne XSS Hunter — ALERTA",
      message: `${finding.title}\n${(finding.detail || "").slice(0, 120)}`,
      priority: 2
    });
}

function saveHistory(url, findings) {
  try {
    const host = new URL(url).host;
    chrome.storage.local.get("history", (data) => {
      const history = data.history || {};
      history[host] = {
        total: findings.length,
        high: findings.filter(f => f.severity === "high").length,
        last: Date.now()
      };
      chrome.storage.local.set({ history });
    });
  } catch (e) {}
}

// fingerprint de WAF pelos headers da resposta principal
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    const waf = self.AVEONE_WAF.detectWaf(details.responseHeaders);
    if (waf && details.tabId >= 0) wafByTab.set(details.tabId, waf);
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
  ["responseHeaders"]
);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "findings") {
    const tabId = sender.tab?.id;
    if (tabId == null) return;
    const existing = findingsByTab.get(tabId) || [];
    const seen = new Set(existing.map(f => f.dedupeKey || (f.title + "|" + (f.detail || ""))));
    for (const f of msg.findings) {
      const k = f.dedupeKey || (f.title + "|" + (f.detail || ""));
      if (!seen.has(k)) {
        existing.push(f);
        if (f.severity === "high") notifyHigh(tabId, f);
      }
    }
    findingsByTab.set(tabId, existing);
    updateBadge(tabId);
    if (sender.tab?.url) saveHistory(sender.tab.url, existing);
    return;
  }

  if (msg.type === "getFindings") {
    sendResponse({
      findings: findingsByTab.get(msg.tabId) || [],
      waf: wafByTab.get(msg.tabId) || null
    });
    return;
  }

  if (msg.type === "clear") {
    findingsByTab.delete(msg.tabId);
    updateBadge(msg.tabId);
    sendResponse({ ok: true });
    return;
  }

  if (msg.type === "command") {
    chrome.tabs.sendMessage(msg.tabId, { type: msg.command }, (resp) => {
      if (chrome.runtime.lastError) {
        sendResponse({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        sendResponse(resp);
      }
    });
    return true;
  }
});

chrome.tabs.onRemoved.addListener(tabId => {
  findingsByTab.delete(tabId);
  wafByTab.delete(tabId);
});
