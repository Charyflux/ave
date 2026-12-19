"use strict";
// CVE Scanner nativo — AveBrowser Lite
// Detecta tecnologias a partir de HTML/headers e consulta a API pública do NVD.

const https = require("node:https");

const TECH_PATTERNS = [
  { name: "jQuery", match: /jquery[/-]([\d.]+)/i, vendor: "jquery" },
  { name: "jQuery UI", match: /jquery[/-]ui[/-]([\d.]+)/i, vendor: "jquery-ui" },
  { name: "AngularJS", match: /angular(?:\.min)?\.js[^"]*"[^>]*v=([\d.]+)|angular[/-]@?([\d.]+)/i, vendor: "angularjs" },
  { name: "Angular", match: /angular[/-]@?([\d.]+)|"@angular\/core"[ ]?[":=] ?"([\d.]+)"/i, vendor: "angular" },
  { name: "React", match: /react[/-]@?([\d.]+)|"react" *: *"([\^~]?[\d.]+)"/i, vendor: "react" },
  { name: "Vue.js", match: /vue(?:\.runtime)?[/-]@?([\d.]+)|"vue" *: *"([\^~]?[\d.]+)"/i, vendor: "vue" },
  { name: "Bootstrap", match: /bootstrap[/-]([\d.]+)/i, vendor: "bootstrap" },
  { name: "WordPress", match: /wp-content\/[^"]*ver=([\d.]+)|"generator"[^>]*WordPress\s*([\d.]+)/i, vendor: "wordpress" },
  { name: "Drupal", match: /Drupal\s*([\d.]+)|drupal[/-]([\d.]+)/i, vendor: "drupal" },
  { name: "PHP", match: /X-Powered-By[^>]*PHP\/([\d.]+)|php\/([\d.]+)/i, vendor: "php" },
  { name: "PHP (versão no cookie PHPSESSID)", match: /Set-Cookie[^;]*PHPSESSID[^;]*;\s*Path=/i, vendor: "php" },
  { name: "Apache", match: /Server[^>]*Apache\/([\d.]+)|apache\/([\d.]+)/i, vendor: "apache" },
  { name: "nginx", match: /Server[^>]*nginx\/([\d.]+)|nginx\/([\d.]+)/i, vendor: "nginx" },
  { name: "IIS", match: /Server[^>]*IIS\/([\d.]+)|IIS\/([\d.]+)/i, vendor: "iis" },
  { name: "Express", match: /X-Powered-By[^>]*Express|"express" *: *"[\^~]?([\d.]+)"/i, vendor: "express" },
  { name: "Next.js", match: /next[/-]@?([\d.]+)|_next\/static\/chunks[^\)]*"next"\s*:\s*"([\d.]+)"/i, vendor: "nextjs" },
  { name: "Laravel", match: /laravel[/-]([\d.]+)|X-Powered-By[^>]*Laravel/i, vendor: "laravel" },
  { name: "Django", match: /csrfmiddlewaretoken[^>]*django|Set-Cookie[^;]*; *SameSite=django/i, vendor: "django" },
  { name: "Spring", match: /"spring-boot" *: *"[\^~]?([\d.]+)|Spring[ -]?Boot[ ]?([\d.]+)/i, vendor: "spring" },
  { name: "ASP.NET", match: /X-AspNet-Version[^>]*([\d.]+)|X-Powered-By[^>]*ASP\.NET/i, vendor: "aspnet" },
  { name: "Tomcat", match: /Server[^>]*Apache-Coyote|Apache Tomcat\/([\d.]+)/i, vendor: "tomcat" },
];
function detectTechnologies(text, headers) {
  const found = new Map();
  const haystack = (text || "").slice(0, 500000) + JSON.stringify(headers || {});
  for (const pat of TECH_PATTERNS) {
    if (found.has(pat.name)) continue;
    const m = pat.match.exec(haystack);
    if (!m) continue;
    const version = (m[1] || m[2] || "").trim();
    if (!version || !/^\d+(\.\d+){0,3}/.test(version)) continue;
    found.set(pat.name, { name: pat.name, version: version.slice(0, 20), vendor: pat.vendor });
  }
  return [...found.values()];
}

const NVD_API = "services.nvd.nist.gov";
const CACHE_TTL = 1000 * 60 * 60 * 6;
const cache = new Map();

function nvdFetch(path) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      { host: NVD_API, path, method: "GET", headers: { "User-Agent": "AveBrowser-Lite/1.2" } },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error("NVD " + res.statusCode));
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch (e) {
            reject(e);
          }
        });
      },
    );
    req.on("error", reject);
    req.setTimeout(8000, () => req.destroy(new Error("NVD timeout")));
  });
}

async function queryVendor(vendor, version) {
  const key = vendor + "@" + version;
  const now = Date.now();
  const hit = cache.get(key);
  if (hit && now - hit.t < CACHE_TTL) return hit.cves;
  try {
    const path =
      `/rest/json/cves/2.0?cpeName=cpe:2.3:a:${vendor}:${vendor}:${version}:*:*:*:*:*:*:*&resultsPerPage=10`;
    const data = await nvdFetch(path);
    const items = (data.vulnerabilities || []).map((v) => normalizeCve(v.cve)).filter(Boolean);
    cache.set(key, { t: now, cves: items });
    return items;
  } catch {
    return [];
  }
}

function normalizeCve(cve) {
  if (!cve) return null;
  const metrics = cve.metrics?.cvssMetricV31?.[0]?.cvssData || cve.metrics?.cvssMetricV30?.[0]?.cvssData;
  const score = metrics?.baseScore || 0;
  let severity = (metrics?.baseSeverity || "UNKNOWN").toLowerCase();
  if (!severity || severity === "unknown") {
    if (score >= 9) severity = "critical";
    else if (score >= 7) severity = "high";
    else if (score >= 4) severity = "medium";
    else severity = "low";
  }
  return {
    id: cve.id,
    score,
    severity,
    description: (cve.descriptions?.find((d) => d.lang === "en")?.value || "").slice(0, 500),
    url: "https://nvd.nist.gov/vuln/detail/" + cve.id,
    published: cve.published,
  };
}

async function scanPage(text, headers) {
  const technologies = detectTechnologies(text, headers);
  if (!technologies.length) return { technologies: [], cves: [], grouped: [] };
  const limited = technologies.slice(0, 6);
  const lists = await Promise.all(limited.map((t) => queryVendor(t.vendor, t.version).catch(() => [])));
  const grouped = limited.map((tech, i) => ({ ...tech, cves: lists[i] })).filter((g) => g.cves.length);
  const cves = grouped.flatMap((g) => g.cves);
  return { technologies: limited, cves, grouped };
}

function summarize(grouped) {
  let count = 0, critical = 0, high = 0;
  for (const g of grouped || []) {
    for (const c of g.cves || []) {
      count++;
      if (c.severity === "critical") critical++;
      else if (c.severity === "high") high++;
    }
  }
  return { count, critical, high };
}

function severityLevel(cves) {
  if (!cves || !cves.length) return "green";
  if (cves.some((c) => c.severity === "critical")) return "red";
  if (cves.some((c) => c.severity === "high")) return "red";
  if (cves.some((c) => c.severity === "medium")) return "yellow";
  return "green";
}

// Ultimas CVEs publicadas no NVD (independente do site atual).
// Util para manter o usuario informado sobre ameacas recentes.
async function getRecentCves({ days = 30, limit = 20 } = {}) {
  const cacheKey = "recent@" + days + "d@" + limit;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.t < CACHE_TTL) return hit.cves;
  try {
    const now = new Date();
    const pubStart = new Date(now.getTime() - days * 24 * 60 * 60 * 1000);
    const fmt = (d) => d.toISOString().replace(/\.\d+Z$/, ".000Z");
    const path =
      `/rest/json/cves/2.0?lastModStartDate=${encodeURIComponent(fmt(pubStart))}` +
      `&lastModEndDate=${encodeURIComponent(fmt(now))}` +
      `&resultsPerPage=${limit}&cvssV3Severity=CRITICAL`;
    const data = await nvdFetch(path);
    const items = (data.vulnerabilities || []).map((v) => normalizeCve(v.cve)).filter(Boolean);
    cache.set(cacheKey, { t: Date.now(), cves: items });
    return items;
  } catch {
    return [];
  }
}

// CVEs especificas de PHP. Retorna as CVEs mais recentes conhecidas para PHP.
async function getPhpCves({ limit = 20 } = {}) {
  return getLatestByVendor("php", limit);
}

// CVEs mais recentes para um vendor qualquer.
async function getLatestByVendor(vendor, limit = 20) {
  const cacheKey = "latest@" + vendor + "@" + limit;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.t < CACHE_TTL) return hit.cves;
  try {
    const path =
      `/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(vendor)}` +
      `&resultsPerPage=${limit}&cvssV3Severity=CRITICAL`;
    const data = await nvdFetch(path);
    const items = (data.vulnerabilities || []).map((v) => normalizeCve(v.cve)).filter(Boolean);
    cache.set(cacheKey, { t: Date.now(), cves: items });
    return items;
  } catch {
    return [];
  }
}

module.exports = { scanPage, summarize, severityLevel, detectTechnologies, getRecentCves, getPhpCves, getLatestByVendor, _clearCache: () => cache.clear() };
