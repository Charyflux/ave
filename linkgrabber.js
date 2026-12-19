"use strict";
// Link Grabber nativo — AveBrowser Lite
// Extrai todos os links da página atual e permite filtrar por domínio.
// Equivalente à extensão "Link Grabber" do Chrome Web Store, mas nativo.

function normalizeUrl(href, base) {
  if (!href) return null;
  const trimmed = String(href).trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("javascript:") || trimmed.startsWith("data:") || trimmed.startsWith("mailto:") || trimmed.startsWith("tel:")) return null;
  try {
    return new URL(trimmed, base).href;
  } catch {
    return null;
  }
}

function extractLinks({ html, location, baseURI }) {
  const base = baseURI || location || "about:blank";
  const found = new Map();
  const hrefRe = /href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  const srcRe = /src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  const actionRe = /<form[^>]*action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let m;
  while ((m = hrefRe.exec(html)) !== null) {
    const u = normalizeUrl(m[1] || m[2] || m[3], base);
    if (u) found.set(u, { url: u, kind: "link" });
  }
  while ((m = srcRe.exec(html)) !== null) {
    const u = normalizeUrl(m[1] || m[2] || m[3], base);
    if (u) found.set(u, { url: u, kind: "resource" });
  }
  while ((m = actionRe.exec(html)) !== null) {
    const u = normalizeUrl(m[1] || m[2] || m[3], base);
    if (u) found.set(u, { url: u, kind: "form" });
  }
  return [...found.values()];
}

function groupByHost(links) {
  const groups = new Map();
  for (const link of links) {
    let host = "";
    try { host = new URL(link.url).host; } catch {}
    if (!host) continue;
    if (!groups.has(host)) groups.set(host, []);
    groups.get(host).push(link);
  }
  return [...groups.entries()]
    .map(([host, items]) => ({ host, items, count: items.length }))
    .sort((a, b) => b.count - a.count);
}

function filterLinks(links, blockedDomains, options = {}) {
  const { keepForms = true, keepResources = false, onlyExternal = false, currentHost = "" } = options;
  const blocked = new Set((blockedDomains || []).map((d) => d.toLowerCase().trim()).filter(Boolean));
  return links.filter((link) => {
    if (keepForms === false && link.kind === "form") return false;
    if (keepResources === false && link.kind === "resource") return false;
    let host = "";
    try { host = new URL(link.url).host.toLowerCase(); } catch {}
    if (blocked.has(host)) return false;
    if (onlyExternal && currentHost && host === currentHost) return false;
    return true;
  });
}

function asText(links) {
  return links.map((l) => l.url).join("\n");
}

module.exports = { extractLinks, groupByHost, filterLinks, asText, normalizeUrl };
