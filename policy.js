const blocked = [
  "bat.bing.com",
  "analytics.tiktok.com",
  "snap.licdn.com",
  "static.ads-twitter.com",
  "clarity.ms",
  "pixel.quantserve.com",
  "ads.pubmatic.com",
  "criteo.net",
  "taboola.com",
  "outbrain.com",
  "doubleclick.net",
  "googlesyndication.com",
  "google-analytics.com",
  "googletagmanager.com",
  "adnxs.com",
  "scorecardresearch.com",
  "connect.facebook.net",
  "adsrvr.org",
  "hotjar.com",
  "amazon-adsystem.com",
];
function web(value) {
  try {
    const u = new URL(value);
    return (
      ["http:", "https:"].includes(u.protocol) && !u.username && !u.password
    );
  } catch {
    return false;
  }
}
function address(input) {
  const q = input.trim();
  if (!q) return "";
  if (/^https?:\/\//i.test(q)) return web(q) ? new URL(q).href : "";
  if (
    /^(localhost|\[[\da-f:]+\]|[^\s/:@]+\.[^\s/:@]+)(:\d+)?([/?#]\S*)?$/i.test(
      q,
    )
  ) {
    const url = "https://" + q;
    return web(url) ? new URL(url).href : "";
  }
  if (/^[a-z][\w+.-]*:/i.test(q)) return "";
  return "https://www.google.com/search?q=" + encodeURIComponent(q);
}
function tracker(url) {
  try {
    const host = new URL(url).hostname.replace(/\.$/, "");
    return blocked.some((d) => host === d || host.endsWith("." + d));
  } catch {
    return false;
  }
}
module.exports = { address, web, tracker };
