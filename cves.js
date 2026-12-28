"use strict";
// CVE Scanner nativo — AveBrowser Lite
// Detecta tecnologias a partir de HTML/headers/cookies/scripts e consulta a API pública do NVD.


// Padroes expandidos de deteccao de tecnologias.
// Cada pattern pode ter varios regex para pegar versoes em diferentes formatos.
const TECH_PATTERNS = [
  {
    name: "jQuery",
    vendor: "jquery",
    patterns: [
      /jquery[/-]([\d.]+\.\d+)/i,
      /jquery\.js\?v=([\d.]+)/i,
      /"jquery"\s*:\s*"\^?~?([\d.]+)"/i,
      /jquery@([\d.]+)/i,
    ],
  },
  {
    name: "jQuery UI",
    vendor: "jquery-ui",
    patterns: [/\/jquery-ui[/-]([\d.]+)/i, /jquery-ui[/-]([\d.]+)\.custom/i],
  },
  {
    name: "jQuery Migrate",
    vendor: "jquery",
    patterns: [/jquery[/-]migrate[/-]([\d.]+)/i],
  },
  {
    name: "AngularJS",
    vendor: "angularjs",
    patterns: [/angular(?:\.min)?\.js\?v=([\d.]+)/i, /angular[/-]@([\d.]+)/i],
  },
  {
    name: "Angular",
    vendor: "angular",
    patterns: [/angular[/-]@([\d.]+)/i, /"@angular\/core"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "React",
    vendor: "react",
    patterns: [
      /react[/-]@?([\d.]+)/i,
      /"react"\s*:\s*"\^?~?([\d.]+)"/i,
      /React\.version\s*[=:]\s*["']([\d.]+)/i,
    ],
  },
  {
    name: "Vue.js",
    vendor: "vue",
    patterns: [/vue[/-]@?([\d.]+)/i, /"vue"\s*:\s*"\^?~?([\d.]+)"/i, /Vue\.version\s*[=:]\s*["']([\d.]+)/i],
  },
  {
    name: "Bootstrap",
    vendor: "bootstrap",
    patterns: [/bootstrap[/-]([\d.]+)/i, /bootstrap@([\d.]+)/i, /"bootstrap"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "WordPress",
    vendor: "wordpress",
    patterns: [
      /wp-content\/[^"']*?ver=([\d.]+)/i,
      /<meta\s+name=["']generator["']\s+content=["']WordPress\s+([\d.]+)/i,
      /wp-includes\/[^"']*?ver=([\d.]+)/i,
    ],
  },
  {
    name: "Drupal",
    vendor: "drupal",
    patterns: [
      /<meta\s+name=["']generator["']\s+content=["']Drupal\s+([\d.]+)/i,
      /drupal[/-]([\d.]+)/i,
      /sites\/all\/themes/i,
    ],
  },
  {
    name: "Joomla",
    vendor: "joomla",
    patterns: [/<meta\s+name=["']generator["']\s+content=["']Joomla!?\s*([\d.]+)/i],
  },
  {
    name: "Magento",
    vendor: "magento",
    patterns: [/<meta\s+name=["']generator["']\s+content=["']Magento/i, /\/skin\/frontend\//i],
  },
  {
    name: "PHP",
    vendor: "php",
    patterns: [
      /X-Powered-By[^>]*?PHP\/([\d.]+)/i,
      /Server[^>]*?PHP\/([\d.]+)/i,
      /\bphp[/-]([\d.]+)/i,
    ],
  },
  {
    name: "Apache",
    vendor: "apache",
    patterns: [/Server[^>]*?Apache\/([\d.]+)/i, /\bapache[/-]([\d.]+)/i],
  },
  {
    name: "nginx",
    vendor: "nginx",
    patterns: [/Server[^>]*?nginx\/([\d.]+)/i, /\bnginx[/-]([\d.]+)/i],
  },
  {
    name: "IIS",
    vendor: "iis",
    patterns: [/Server[^>]*?IIS\/([\d.]+)/i, /X-Powered-By[^>]*?ASP\.NET/],
  },
  {
    name: "Express",
    vendor: "express",
    patterns: [/X-Powered-By[^>]*?Express/i, /"express"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "Next.js",
    vendor: "nextjs",
    patterns: [
      /next[/-]@?([\d.]+)/i,
      /\/_next\/static\/chunks/,
      /"next"\s*:\s*"\^?~?([\d.]+)"/i,
    ],
  },
  {
    name: "Laravel",
    vendor: "laravel",
    patterns: [/X-Powered-By[^>]*?Laravel/i, /laravel[/-]([\d.]+)/i, /"laravel\/framework"\s*:\s*"[\^~]?([\d.]+)"/i],
  },
  {
    name: "Django",
    vendor: "django",
    patterns: [/csrfmiddlewaretoken/i, /Set-Cookie[^;]*sessionid/i],
  },
  {
    name: "Spring",
    vendor: "spring",
    patterns: [/X-Application-Context[^>]*?([\d.]+)/i, /"spring-boot"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "ASP.NET",
    vendor: "aspnet",
    patterns: [/X-AspNet-Version[^>]*?([\d.]+)/i, /X-Powered-By[^>]*?ASP\.NET/],
  },
  {
    name: "Tomcat",
    vendor: "tomcat",
    patterns: [/Server[^>]*?Apache-Coyote/i, /Apache Tomcat\/([\d.]+)/i],
  },
  {
    name: "Cloudflare",
    vendor: "cloudflare",
    patterns: [/Server[^>]*?cloudflare/i, /__cfduid/i],
  },
  {
    name: "Litespeed",
    vendor: "litespeed",
    patterns: [/Server[^>]*?LiteSpeed/i],
  },
  {
    name: "Varnish",
    vendor: "varnish",
    patterns: [/Via[^>]*?varnish/i, /X-Varnish/i],
  },
  {
    name: "HAProxy",
    vendor: "haproxy",
    patterns: [/Server[^>]*?HAProxy/i],
  },
  {
    name: "TomEE",
    vendor: "tomee",
    patterns: [/Server[^>]*?TomEE/i],
  },
  {
    name: "Jetty",
    vendor: "jetty",
    patterns: [/Server[^>]*?Jetty/i],
  },
  {
    name: "Undertow",
    vendor: "undertow",
    patterns: [/Server[^>]*?Undertow/i],
  },
  // Bibliotecas JS comuns em sites modernos (para analise de versao quando
  // expostas em URLs/CDNs/scripts inlineminified).
  {
    name: "Lodash",
    vendor: "lodash",
    patterns: [/lodash(?:\.min)?\.js\?v=([\d.]+)/i, /lodash[/-]([\d.]+\.\d+)/i, /lodash@([\d.]+)/i, /"lodash"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "Moment.js",
    vendor: "moment",
    patterns: [/moment(?:\.min)?\.js[^"']*?v=([\d.]+)/i, /moment@([\d.]+)/i],
  },
  {
    name: "Axios",
    vendor: "axios",
    patterns: [/axios(?:\.min)?\.js\?v=([\d.]+)/i, /axios@([\d.]+)/i, /"axios"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "Lodash Template",
    vendor: "lodash",
    patterns: [/lodash\.template/i],
  },
  {
    name: "Handlebars",
    vendor: "handlebars",
    patterns: [/handlebars(?:\.min)?\.js[^"']*?v=([\d.]+)/i, /handlebars@([\d.]+)/i],
  },
  {
    name: "Backbone.js",
    vendor: "backbone",
    patterns: [/backbone(?:\.min)?\.js\?v=([\d.]+)/i, /backbone@([\d.]+)/i],
  },
  {
    name: "Underscore.js",
    vendor: "underscore",
    patterns: [/underscore(?:\.min)?\.js\?v=([\d.]+)/i, /underscore@([\d.]+)/i],
  },
  {
    name: "Ember.js",
    vendor: "ember",
    patterns: [/ember(?:\.min)?\.js\?v=([\d.]+)/i, /ember@([\d.]+)/i, /Ember\.VERSION\s*=\s*["']([\d.]+)/i],
  },
  {
    name: "D3.js",
    vendor: "d3",
    patterns: [/d3(?:\.min)?\.js\?v=([\d.]+)/i, /d3@([\d.]+)/i],
  },
  {
    name: "Chart.js",
    vendor: "chartjs",
    patterns: [/chart(?:\.min)?\.js\?v=([\d.]+)/i, /chart\.js@([\d.]+)/i, /"chart\.js"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "Font Awesome",
    vendor: "font_awesome",
    patterns: [/font-?awesome[/-]([\d.]+)/i, /fontawesome[/-]([\d.]+)/i, /"@fortawesome\/[^"]*"\s*:\s*"\^?~?([\d.]+)"/i],
  },
  {
    name: "CKEditor",
    vendor: "ckeditor",
    patterns: [/ckeditor[/-]([\d.]+)/i, /CKEDITOR\.version\s*=\s*["']([\d.]+)/i],
  },
  {
    name: "TinyMCE",
    vendor: "tinymce",
    patterns: [/tinymce(?:\.min)?\.js\?v=([\d.]+)/i, /tinymce@([\d.]+)/i, /tinymce\.majorVersion\s*=\s*["']([\d.]+)/i],
  },
  {
    name: "MathJax",
    vendor: "mathjax",
    patterns: [/mathjax@?([\d.]+)/i, /MathJax\.version\s*=\s*["']?([\d.]+)/i],
  },
  // Analytics e tracking (informational - nao consulta CVE mas conta como tecnologia)
  {
    name: "Google Analytics",
    vendor: "google_analytics",
    patterns: [/google-analytics\.com\/analytics\.js/i, /gtag\(\)/i, /ga\(['"]create['"]/i],
  },
  {
    name: "Google Tag Manager",
    vendor: "google_tag_manager",
    patterns: [/googletagmanager\.com\/gtm\.js/i, /GTM-/],
  },
  {
    name: "Facebook Pixel",
    vendor: "facebook_pixel",
    patterns: [/connect\.facebook\.net\/[^"']*?fbevents\.js/i, /fbq\(['"]init['"]/i],
  },
  {
    name: "Hotjar",
    vendor: "hotjar",
    patterns: [/static\.hotjar\.com\/c\.hotjar\.js/i, /hj\(/i],
  },
  // Payment SDKs (com CVEs conhecidos historicamente)
  {
    name: "Stripe.js",
    vendor: "stripe",
    patterns: [/js\.stripe\.com\/v([\d]+)/i, /stripe@([\d.]+)/i],
  },
  {
    name: "PayPal SDK",
    vendor: "paypal",
    patterns: [/www\.paypalobjects\.com\/[^"']*?sdk/i],
  },
  {
    name: "Braintree SDK",
    vendor: "braintree",
    patterns: [/braintree(?:\.min)?\.js\?v=([\d.]+)/i, /braintree@([\d.]+)/i],
  },
  // Captcha (usado para identificar tecnologia de seguranca do site)
  {
    name: "reCAPTCHA",
    vendor: "recaptcha",
    patterns: [/google\.com\/recaptcha\//i, /grecaptcha\.render/i, /class=["']g-recaptcha["']/i, /["']6L[0-9A-Za-z_-]{20,}["']/i],
  },
  {
    name: "hCaptcha",
    vendor: "hcaptcha",
    patterns: [/hcaptcha\.com\/1\/api\.js/i, /js\.hcaptcha\.com\/1\/api\.js/i, /hcaptcha\.render/i],
  },
  // Web servers
  {
    name: "Caddy",
    vendor: "caddy",
    patterns: [/Server[^>]*?Caddy/i],
  },
  {
    name: "Lighttpd",
    vendor: "lighttpd",
    patterns: [/Server[^>]*?lighttpd/i],
  },
  // CMS adicionais
  {
    name: "Shopify",
    vendor: "shopify",
    patterns: [/cdn\.shopify\.com\/[^"']*?shopify/i, /Shopify\.theme\s*=\s*\{[^}]*"version"\s*:\s*["']([\d.]+)/i],
  },
  {
    name: "PrestaShop",
    vendor: "prestashop",
    patterns: [/<meta\s+name=["']generator["']\s+content=["']PrestaShop/i],
  },
  {
    name: "OpenCart",
    vendor: "opencart",
    patterns: [/<meta\s+name=["']generator["']\s+content=["']OpenCart/i],
  },
  // PHP frameworks adicionais
  {
    name: "Symfony",
    vendor: "symfony",
    patterns: [/X-Debug-Token[^>]*?\d+/i, /Symfony\.Kernel/i],
  },
  {
    name: "CodeIgniter",
    vendor: "codeigniter",
    patterns: [/<meta\s+name=["']generator["']\s+content=["']CodeIgniter/i],
  },
  {
    name: "Yii",
    vendor: "yii",
    patterns: [/<meta\s+name=["']generator["']\s+content=["']Yii Framework/i],
  },
  // JavaScript build artifacts (info sobre o site)
  {
    name: "Webpack",
    vendor: "webpack",
    patterns: [/\/\* webpack/i, /webpack-runtime/i],
  },
  {
    name: "Vite",
    vendor: "vite",
    patterns: [/@vite\//i, /\/@id\//i],
  },
];
function detectTechnologies(text, headers) {
  const found = new Map();
  const haystack = (text || "").slice(0, 800000) + "\n" + JSON.stringify(headers || {});
  for (const tech of TECH_PATTERNS) {
    if (found.has(tech.name)) continue;
    for (const pat of tech.patterns) {
      const m = pat.exec(haystack);
      if (!m) continue;
      const version = (m[1] || "").trim();
      // Versao pode estar vazia (ex: tecnologia detectada sem versao)
      const validVersion = version && /^\d+(\.\d+){0,3}/.test(version);
      found.set(tech.name, {
        name: tech.name,
        version: validVersion ? version.slice(0, 20) : "unknown",
        vendor: tech.vendor,
      });
      break;
    }
  }
  return [...found.values()];
}

// Each browsing generation owns its transport and cache. No Node HTTP fallback.
const CACHE_TTL = 1000 * 60 * 60 * 6;
function createClient(transport) {
  const cache = new Map();
  const inFlight = new Map();
  const nvdFetch = path => {
    if (typeof transport !== "function") return Promise.reject(Error("Consulta externa desativada"));
    if (!inFlight.has(path)) inFlight.set(path, Promise.resolve().then(() => transport(path)).finally(() => inFlight.delete(path)));
    return inFlight.get(path);
  };
// Busca CVEs para um vendor+versao.
// - Se tem versao: consulta via cpeName (especifico, alta precisao)
// - Se nao tem versao: consulta por keyword (mais amplo, filtrado por relevancia)
async function queryVendor(vendor, version) {
  const key = vendor + "@" + (version || "any");
  const now = Date.now();
  const hit = cache.get(key);
  if (hit && now - hit.t < CACHE_TTL) return hit.cves;
  try {
    let path;
    let extraFilter = null;
    if (version && version !== "unknown") {
      // CPE exato - pega ate 30 resultados para nao perder CVEs antigos
      path =
        `/rest/json/cves/2.0?cpeName=cpe:2.3:a:${vendor}:${vendor}:${version}:*:*:*:*:*:*:*&resultsPerPage=30`;
    } else {
      // Sem versao: busca por keyword + filtro por vendor na descricao
      path = `/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(vendor)}&resultsPerPage=30`;
      extraFilter = (c) => {
        const desc = (c.description || "").toLowerCase();
        const v = vendor.toLowerCase();
        return desc.includes(v) || (c.id || "").toLowerCase().includes(v);
      };
    }
    const data = await nvdFetch(path);
    let items = (data.vulnerabilities || []).map((v) => normalizeCve(v.cve)).filter(Boolean);
    if (extraFilter) items = items.filter(extraFilter).slice(0, 15);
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
  const known = technologies.filter(t => t.version !== "unknown").slice(0, 10);
  // No generic CVEs for unidentified software. Matches are candidates, not proof.
  const lists = await Promise.all(known.map(t => queryVendor(t.vendor, t.version).catch(() => [])));
  const grouped = known.map((tech, i) => ({ ...tech, cves: lists[i] })).filter(g => g.cves.length);
  return {
    technologies, cves: grouped.flatMap(g => g.cves), grouped,
    scanInfo: { htmlLength: (text || "").length, headerCount: Object.keys(headers || {}).length,
      withVersion: known.length, withoutVersion: technologies.length - known.length }
  };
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

return { scanPage, getRecentCves, getPhpCves, getLatestByVendor, clear: () => cache.clear() };
}
// Offline import: an exact vulnerable CPE version is a candidate only;
// complex configurations, wildcards, and version ranges are intentionally omitted.
function normalizeLocal(data) {
  if (!data || !Array.isArray(data.vulnerabilities) || data.vulnerabilities.length > 20000)
    throw Error("Importe um JSON NVD 2.0 com até 20 000 registos.");
  const byKey = new Map(), ids = new Set();
  for (const entry of data.vulnerabilities) {
    const cve = entry?.cve;
    if (!cve || !/^CVE-\d{4}-\d{4,}$/.test(cve.id || "")) continue;
    const stack = [...(Array.isArray(cve.configurations) ? cve.configurations : [])];
    let steps = 0;
    while (stack.length && ++steps <= 10000) {
      const node = stack.pop();
      if (!node || typeof node !== "object" || node.negate === true) continue;
      for (const child of (Array.isArray(node.nodes) ? node.nodes : [])) stack.push(child);
      for (const match of (Array.isArray(node.cpeMatch) ? node.cpeMatch : [])) {
        if (match?.vulnerable !== true || typeof match.criteria !== "string" ||
            match.versionStartIncluding || match.versionStartExcluding || match.versionEndIncluding || match.versionEndExcluding) continue;
        const parts = match.criteria.split(":");
        if (parts.length !== 13 || parts[0] !== "cpe" || parts[1] !== "2.3" ||
            !["a","o","h"].includes(parts[2]) || !/^[a-z0-9._-]+$/i.test(parts[3]) ||
            !/^[a-z0-9._-]+$/i.test(parts[4]) || !/^[0-9][a-z0-9._-]*$/i.test(parts[5])) continue;
        const key = parts[3].toLowerCase() + ":" + parts[4].toLowerCase() + ":" + parts[5].toLowerCase();
        if (!byKey.has(key)) byKey.set(key, new Map());
        byKey.get(key).set(cve.id, cve);
        ids.add(cve.id);
      }
    }
  }
  return { byKey, count: ids.size };
}
function createOfflineClient(index) {
  // Reuse normalizer via a local transport that only answers exact CPE lookups.
  // Never perform network requests from this transport.
  return createClient(async path => {
    const url = new URL(path, "https://local.invalid");
    const cpe = url.searchParams.get("cpeName");
    if (!cpe) return { vulnerabilities: [] };
    const pieces = cpe.split(":");
    const key = pieces.slice(3, 6).join(":").toLowerCase();
    return { vulnerabilities: [...(index?.byKey?.get(key)?.values() || [])].map(cve => ({ cve })) };
  });
}
function summarize(grouped) {
  let count = 0, critical = 0, high = 0;
  for (const g of grouped || []) for (const c of g.cves || []) {
    count++;
    if (c.severity === "critical") critical++;
    else if (c.severity === "high") high++;
  }
  return { count, critical, high };
}
function severityLevel(cves) {
  if (!cves?.length) return "green";
  if (cves.some(c => ["critical", "high"].includes(c.severity))) return "red";
  if (cves.some(c => c.severity === "medium")) return "yellow";
  return "green";
}
module.exports = { createClient, createOfflineClient, normalizeLocal, summarize, severityLevel, detectTechnologies };
