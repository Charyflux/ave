// Background service worker — manages badge + stores findings for popup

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

const tabState = new Map(); // tabId → { critical, high, medium, low, total, findings[] }

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'idor-update') {
    const { tabId, critical, high, medium, low, total, findings } = msg;
    tabState.set(tabId, { critical, high, medium, low, total, findings, ts: Date.now() });
    chrome.storage.local.set({ [`tab_${tabId}`]: tabState.get(tabId) });

    const count = critical + high + medium;
    if (count > 0) {
      const text = count > 99 ? '99+' : String(count);
      const color = critical > 0 ? '#ff4444' : high > 0 ? '#ff8800' : '#ffcc00';
      chrome.action.setBadgeText({ text, tabId });
      chrome.action.setBadgeBackgroundColor({ color, tabId });
      // Pulse animation not available, but title gives context
      const label = `IDOR Hunter — ${critical > 0 ? '⚠ CRITICAL' : high > 0 ? '⚡ HIGH' : '⚡ MEDIUM'}: ${count} finding${count !== 1 ? 's' : ''}`;
      chrome.action.setTitle({ title: label, tabId });
    } else if (total > 0) {
      chrome.action.setBadgeText({ text: '✓', tabId });
      chrome.action.setBadgeBackgroundColor({ color: '#3fb950', tabId });
      chrome.action.setTitle({ title: 'IDOR Hunter — ' + total + ' tested, no issues', tabId });
    } else {
      chrome.action.setBadgeText({ text: '', tabId });
      chrome.action.setTitle({ title: 'IDOR Hunter — OWASP A01 Detector', tabId });
    }
    sendResponse({ ok: true });
  }

  if (msg.type === 'idor-clear') {
    const { tabId } = msg;
    tabState.delete(tabId);
    chrome.storage.local.remove(`tab_${tabId}`);
    chrome.action.setBadgeText({ text: '', tabId });
    chrome.action.setTitle({ title: 'IDOR Hunter — OWASP A01 Detector', tabId });
    sendResponse({ ok: true });
  }

  if (msg.type === 'idor-get') {
    const data = tabState.get(msg.tabId) || null;
    sendResponse({ data });
  }

  return true; // keep channel open for async
});

// Clear badge when tab navigates away
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading') {
    chrome.action.setBadgeText({ text: '', tabId });
  }
});
