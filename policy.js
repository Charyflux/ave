const blocked = [
  "ads.linkedin.com",
  "ads.twitter.com",
  "analytics.pinterest.com",
  "ct.pinterest.com",
  "stats.g.doubleclick.net",
  "pubmatic.com",
  "rubiconproject.com",
  "openx.net",
  "casalemedia.com",
  "quantserve.com",
  "mouseflow.com",
  "fullstory.com",
  "tracking.tradedoubler.com",
  "cdn.segment.com",
  "api.segment.io",
  "adsystem.com",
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
function address(input, search = true) {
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
  if (!search) return "";
  return "https://duckduckgo.com/?q=" + encodeURIComponent(q);
}
function tracker(url, extra) {
  return !!ruleFor(url, extra);
}
function ruleFor(url, extra = []) {
  try {
    const host = new URL(url).hostname.replace(/\.$/, "");
    const matches = (d) => host === d || host.endsWith("." + d);
    return blocked.find(matches) || extra.find(matches);
  } catch {
    return false;
  }
}

// Preserve the original bytes of all retained parameters and fragments.
function cleanLink(url) {
  if (!web(url)) return url;
  const hash = url.indexOf("#"),
    end = hash < 0 ? url.length : hash;
  const start = url.indexOf("?");
  if (start < 0 || start >= end) return url;
  const parts = url.slice(start + 1, end).split("&");
  const keys = parts.map((part) => part.split("=")[0]);
  if (
    keys.some((k) =>
      /signature|^sig$|token|^state$|^code$|^oauth|^x-amz-|^x-goog-|^hmac$|^policy$|%/i.test(
        k,
      ),
    )
  )
    return url;
  const kept = parts.filter(
    (_, i) =>
      !/^(utm_(source|medium|campaign|term|content|id)|gclid|fbclid|msclkid|dclid|ttclid|gbraid|wbraid)$/i.test(
        keys[i],
      ),
  );
  return (
    url.slice(0, start) +
    (kept.length ? "?" + kept.join("&") : "") +
    url.slice(end)
  );
}
function target(url, clean = true) {
  if (!web(url)) return url;
  const u = new URL(url);
  const local = /^(localhost|127(?:\.\d+){3}|\[::1\])$/.test(u.hostname);
  if (u.protocol === "http:" && !local) u.protocol = "https:";
  return clean ? cleanLink(u.href) : u.href;
}
function origin(url) {
  return web(url) ? new URL(url).origin : "";
}
function external(url, top, type) {
  if (type === "mainFrame") return false;
  if (!web(top)) return true;
  try {
    return new URL(url).hostname !== new URL(top).hostname;
  } catch {
    return true;
  }
}
function strip(headers, name) {
  const out = { ...headers };
  for (const k of Object.keys(out)) if (k.toLowerCase() === name) delete out[k];
  return out;
}
function idleStatus(minutes, seconds, latched) {
  if (
    ![5, 15, 30, 60].includes(minutes) ||
    !Number.isFinite(seconds) ||
    seconds < 0
  )
    return { latched: false, reset: false, warning: 0 };
  const left = minutes * 60 - seconds;
  return {
    latched: left <= 0,
    reset: left <= 0 && !latched,
    warning: left > 0 && left <= 30 ? left : 0,
  };
}
module.exports = {
  idleStatus,
  ruleFor,
  address,
  web,
  tracker,
  cleanLink,
  target,
  origin,
  external,
  strip,
};

// Session presets. All profiles keep the built-in cookie filter.
const profiles = Object.freeze({
  standard: { label: "Padrão", media: true, location: true, services: "allow", dev: true },
  private: { label: "Privado", media: true, location: false, services: "ask", dev: false },
  strict: { label: "Restrito", media: false, location: false, services: "deny", dev: false },
  amnesic: { label: "Amnésico", media: false, location: false, services: "deny", dev: false },
});
function profileFor(key) {
  return typeof key === "string" && Object.hasOwn(profiles, key)
    ? profiles[key] : null;
}
function canRequest(key, type) {
  const profile = profileFor(key);
  return !!profile && ((type === "media" && profile.media) ||
    (type === "geolocation" && profile.location));
}
function localRules(input) {
  if (typeof input !== "string" || input.length > 24000) return null;
  const hosts = [...new Set(input.toLowerCase().split(/\s+/).filter(Boolean))];
  if (hosts.length > 300 || hosts.some(host =>
    host.length > 253 || !host.includes(".") ||
    !host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )) return null;
  return hosts;
}
Object.assign(module.exports, { profileFor, canRequest, localRules, builtInCount: blocked.length });
