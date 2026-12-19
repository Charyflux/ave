"use strict";
// Link Grabber nativo — AveBrowser Lite
// Extrai todos os links da página atual, agrupa por host/subdomínio,
// permite filtrar/bloquear domínios. Equivalente à extensão "Link Grabber"
// do Chrome Web Store, mas nativo e mais completo (subdomínios, classificação).

function normalizeUrl(href, base) {
  if (!href) return null;
  const trimmed = String(href).trim();
  if (!trimmed) return null;
  if (
    trimmed.startsWith("javascript:") ||
    trimmed.startsWith("data:") ||
    trimmed.startsWith("mailto:") ||
    trimmed.startsWith("tel:") ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("blob:") ||
    trimmed.startsWith("file:")
  ) return null;
  try {
    return new URL(trimmed, base).href;
  } catch {
    return null;
  }
}

// Extrai todos os links do HTML (incluindo href, src, action, srcset, link rel).
function extractLinks({ html, location, baseURI }) {
  const base = baseURI || location || "about:blank";
  const found = new Map();
  const linkPatterns = [
    { regex: /<a[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "link", baseType: "link" },
    { regex: /<area[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "link", baseType: "link" },
    { regex: /<form[^>]+action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "form", baseType: "form" },
    { regex: /<iframe[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "embed", baseType: "resource" },
    { regex: /<script[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "script", baseType: "resource" },
    { regex: /<link[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "link", baseType: "resource" },
    { regex: /<img[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "image", baseType: "resource" },
    { regex: /<img[^>]+srcset\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi, kind: "image", baseType: "resource" },
    { regex: /<source[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "media", baseType: "resource" },
    { regex: /<source[^>]+srcset\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi, kind: "media", baseType: "resource" },
    { regex: /<video[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "media", baseType: "resource" },
    { regex: /<video[^>]+poster\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "image", baseType: "resource" },
    { regex: /<audio[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "media", baseType: "resource" },
    { regex: /<track[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "media", baseType: "resource" },
    { regex: /<embed[^>]+src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "embed", baseType: "resource" },
    { regex: /<object[^>]+data\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi, kind: "embed", baseType: "resource" },
  ];
  const extraPatterns = [
    { regex: /["'](https?:\/\/[^"'\s]+(?:\?|&)(?:url|redirect|next|return|to|dest)=https?:\/\/[^"'\s]+)["']/gi, kind: "redirect" },
    { regex: /["'](https?:\/\/[^"'\\,\s]{10,})["']/gi, kind: "inline" },
    { regex: /<!--[^>]*?(https?:\/\/\S+)[^>]*?-->/gi, kind: "comment" },
  ];
  for (const pat of linkPatterns) {
    let m;
    while ((m = pat.regex.exec(html)) !== null) {
      const raw = m[1] || m[2] || m[3];
      if (!raw) continue;
      const u = normalizeUrl(raw, base);
      if (u) found.set(u, { url: u, kind: pat.kind, baseType: pat.baseType });
    }
  }
  for (const pat of extraPatterns) {
    let m;
    let count = 0;
    while ((m = pat.regex.exec(html)) !== null && count < 50) {
      const u = normalizeUrl(m[1], base);
      if (u && !found.has(u)) found.set(u, { url: u, kind: pat.kind, baseType: "redirect" });
      count++;
    }
  }
  return [...found.values()];
}

// Classifica uma URL em relação ao site atual (currentHost).
// Retorna: "internal" (mesmo host), "subdomain" (subdomínio diferente),
// "external" (domínio totalmente diferente), "asset" (recurso do mesmo site).
function classifyLink(linkUrl, currentHost) {
  let host = "";
  try { host = new URL(linkUrl).host.toLowerCase(); } catch { return "unknown"; }
  if (!host) return "unknown";
  if (!currentHost) return "external";
  if (host === currentHost.toLowerCase()) return "internal";
  function baseDomain(h) {
    const parts = h.split(".");
    if (parts.length <= 2) return h;
    const compoundTLDs = ["co.uk", "co.jp", "co.kr", "co.in", "co.nz", "com.br", "com.au", "com.cn", "org.uk", "gov.uk"];
    const last2 = parts.slice(-2).join(".");
    if (compoundTLDs.includes(last2) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return last2;
  }
  const linkBase = baseDomain(host);
  const currentBase = baseDomain(currentHost);
  if (linkBase === currentBase) return "subdomain";
  return "external";
}

// Extrai todos os subdomínios únicos encontrados nos links.
function extractSubdomains(links) {
  const subs = new Map();
  for (const link of links) {
    let host = "";
    try { host = new URL(link.url).host.toLowerCase(); } catch { continue; }
    if (!host) continue;
    const parts = host.split(".");
    if (parts.length < 3) continue;
    const sub = parts[0];
    if (!subs.has(sub)) subs.set(sub, new Set());
    subs.get(sub).add(host);
  }
  return [...subs.entries()]
    .map(([sub, hosts]) => ({ subdomain: sub, hosts: [...hosts], count: hosts.length }))
    .sort((a, b) => b.count - a.count);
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
  const { keepForms = true, keepResources = true, onlyExternal = false, currentHost = "", keepSubdomains = true } = options;
  const blocked = new Set((blockedDomains || []).map((d) => d.toLowerCase().trim()).filter(Boolean));
  return links.filter((link) => {
    if (keepForms === false && link.kind === "form") return false;
    if (keepResources === false && link.baseType === "resource") return false;
    let host = "";
    try { host = new URL(link.url).host.toLowerCase(); } catch {}
    if (!host) return true;
    if (blocked.has(host)) return false;
    if (!keepSubdomains && currentHost) {
      const cls = classifyLink(link.url, currentHost);
      if (cls === "subdomain") return false;
    }
    if (onlyExternal && currentHost && host === currentHost.toLowerCase()) return false;
    return true;
  });
}

function asText(links) {
  return links.map((l) => l.url).join("\n");
}

function stats(links, currentHost) {
  const all = links.length;
  let internal = 0, external = 0, subdomain = 0, assets = 0, forms = 0, redirects = 0;
  const hosts = new Set();
  const subs = new Set();
  for (const link of links) {
    let host = "";
    try { host = new URL(link.url).host.toLowerCase(); } catch { continue; }
    if (host) {
      hosts.add(host);
      const sub = host.split(".")[0];
      if (sub && sub !== host) subs.add(sub);
    }
    const cls = classifyLink(link.url, currentHost);
    if (cls === "internal") internal++;
    else if (cls === "external") external++;
    else if (cls === "subdomain") subdomain++;
    if (link.baseType === "resource") assets++;
    if (link.kind === "form") forms++;
    if (link.kind === "redirect") redirects++;
  }
  return {
    all,
    internal,
    external,
    subdomain,
    assets,
    forms,
    redirects,
    uniqueHosts: hosts.size,
    uniqueSubdomains: subs.size,
  };
}

module.exports = {
  extractLinks,
  groupByHost,
  filterLinks,
  asText,
  classifyLink,
  extractSubdomains,
  stats,
  normalizeUrl,
};
