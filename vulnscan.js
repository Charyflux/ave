"use strict";
// VulnScan nativo — AveBrowser Lite
// Analise defensiva em profundidade (CVEs + EOL + secrets + headers + endpoints + query strings).

// Banco de dados de versoes EOL / desatualizadas com notas explicativas.
const EOL_DATABASE = {
  jquery: { min: "3.5.0", note: "jQuery 3.5+ corrige CVE-2020-11022/11023 (XSS via htmlPrefilter)" },
  "jquery-ui": { min: "1.13.0", note: "jQuery UI 1.13+ corrige CVE-2021-49184 (XSS em dialog)" },
  bootstrap: { min: "5.3.0", note: "Bootstrap 5.3+ removeu dependencia jQuery" },
  angularjs: { max: "1.8.3", note: "AngularJS 1.x atingiu EOL em Jan/2022 — sem patches de seguranca" },
  angular: { min: "17.0.0", note: "Angular 17+ ainda recebe atualizacoes de seguranca" },
  react: { min: "17.0.0", note: "React 17+ ainda recebe patches; <16 nao recebe mais updates" },
  vue: { min: "3.4.0", note: "Vue 2 atingiu EOL em Dez/2023; use Vue 3.4+" },
  wordpress: { min: "6.4.0", note: "WordPress 6.4+ recomendado; <6.0 sem updates recentes" },
  drupal: { min: "10.0.0", note: "Drupal 7 EOL em Jan/2025; Drupal 9 EOL em Nov/2023" },
  joomla: { min: "5.0.0", note: "Joomla 3.x atingiu EOL em Out/2024" },
  php: { min: "8.1.0", note: "PHP 7.4 EOL em Nov/2022; PHP 8.0 EOL em Nov/2023" },
  apache: { min: "2.4.50", note: "Apache <2.4.50 possui CVE-2021-41773 (path traversal)" },
  nginx: { min: "1.20.0", note: "nginx <1.20.0 pode ter issues de HTTP smuggling" },
  iis: { min: "10.0", note: "IIS 7.5/8.0/8.5 fora de suporte; recomendado 10.0+" },
  express: { min: "4.18.0", note: "Express 4.18+ corrige varios bugs; <4.17 desatualizado" },
  nextjs: { min: "13.4.1", note: "Next.js <13.4.1 tem CVE-2023-32986 (path traversal) e CVE-2024-34351 (SSRF)" },
  laravel: { min: "10.0.0", note: "Laravel 8 EOL em Mar/2023; 9 EOL em Feb/2024" },
  django: { min: "4.2.0", note: "Django 3.2 EOL em Abr/2024; 4.0/4.1 EOL em Ago/2024" },
  spring: { min: "6.0.0", note: "Spring Boot 2.x EOL; CVE-2022-22965 (Spring4Shell)" },
  aspnet: { min: "4.8", note: "ASP.NET <4.8 sem patches de seguranca" },
  tomcat: { min: "10.0.0", note: "Tomcat 8.5/9.0 ainda recebem patches mas 10.0+ recomendado" },
};

function compareVersions(a, b) {
  const pa = String(a).split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da < db) return -1;
    if (da > db) return 1;
  }
  return 0;
}

function isEOL(vendor, version) {
  if (!version || version === "unknown") return null;
  const entry = EOL_DATABASE[vendor];
  if (!entry) return null;
  if (entry.min && compareVersions(version, entry.min) < 0) {
    return { severity: "high", type: "eol", message: entry.note, currentVersion: version, recommendedVersion: entry.min };
  }
  if (entry.max && compareVersions(version, entry.max) > 0) {
    return { severity: "critical", type: "eol", message: entry.note, currentVersion: version, recommendedVersion: "(atualize para versao suportada)" };
  }
  return null;
}

// Padroes de secrets/credenciais expostas.
const SECRET_PATTERNS = [
  { name: "AWS Access Key", match: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, severity: "critical", category: "cloud" },
  { name: "Google API Key", match: /\bAIza[0-9A-Za-z\-_]{35}\b/, severity: "high", category: "cloud" },
  { name: "GitHub Token (classic)", match: /\bghp_[A-Za-z0-9]{36}\b/, severity: "critical", category: "dev" },
  { name: "GitHub Token (fine-grained)", match: /\bgithub_pat_[A-Za-z0-9_]{82}\b/, severity: "critical", category: "dev" },
  { name: "GitHub OAuth", match: /\bgho_[A-Za-z0-9]{36}\b/, severity: "critical", category: "dev" },
  { name: "Stripe Live Key", match: /\b(pk_live|sk_live|rk_live)_[A-Za-z0-9]{24,99}\b/, severity: "critical", category: "payment" },
  { name: "Stripe Test Key", match: /\b(pk_test|sk_test|rk_test)_[A-Za-z0-9]{24,99}\b/, severity: "medium", category: "payment" },
  { name: "Slack Token", match: /\bxox[baprs]-[A-Za-z0-9-]{10,48}\b/, severity: "high", category: "dev" },
  { name: "Discord Webhook", match: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_\-]+/i, severity: "medium", category: "dev" },
  { name: "JWT Token", match: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/, severity: "medium", category: "auth" },
  { name: "RSA Private Key", match: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/i, severity: "critical", category: "auth" },
  { name: "MongoDB URI", match: /\bmongodb(\+srv)?:\/\/[^\s"']+/i, severity: "high", category: "db" },
  { name: "Postgres URI", match: /\bpostgres(ql)?:\/\/[^\s"']+/i, severity: "high", category: "db" },
  { name: "MySQL URI", match: /\bmysql:\/\/[^\s"']+/i, severity: "high", category: "db" },
  { name: "Generic API Key", match: /\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token)\s*[=:]\s*["']?([A-Za-z0-9_\-]{20,})["']?/i, severity: "medium", category: "generic", captureGroup: 2 },
  { name: "Bearer Token in URL", match: /[?&](access_token|token|api_key|apikey)=([A-Za-z0-9_\-]{16,})/i, severity: "high", category: "auth", captureGroup: 2 },
];

function redactSecret(value) {
  if (!value || value.length < 12) return value.slice(0, 4) + "***";
  return value.slice(0, 6) + "..." + value.slice(-4);
}

function scanSecretsInText(text) {
  if (!text) return [];
  const findings = [];
  for (const pat of SECRET_PATTERNS) {
    const flags = pat.match.flags.includes("g") ? pat.match.flags : pat.match.flags + "g";
    const re = new RegExp(pat.match.source, flags);
    const matches = [];
    let m;
    let count = 0;
    while ((m = re.exec(text)) !== null && count < 10) {
      const value = pat.captureGroup ? m[pat.captureGroup] : m[0];
      matches.push({ name: pat.name, severity: pat.severity, category: pat.category, redacted: redactSecret(value) });
      count++;
      if (m.index === re.lastIndex) re.lastIndex++;
    }
    if (matches.length) {
      findings.push({ pattern: pat.name, severity: pat.severity, category: pat.category, count: matches.length, samples: matches.slice(0, 3) });
    }
  }
  return findings;
}

// Headers de segurança HTTP - avaliação do que está presente e problemas.
const SECURITY_HEADERS = [
  {
    name: "Content-Security-Policy",
    severity: "high",
    missingNote: "Sem CSP — permite injecao de scripts arbitrarios (XSS)",
    evaluate: (v) => {
      const issues = [];
      if (!/default-src/i.test(v)) issues.push("'default-src' nao definido");
      if (/unsafe-inline/i.test(v)) issues.push("'unsafe-inline' permitido");
      if (/unsafe-eval/i.test(v)) issues.push("'unsafe-eval' permitido");
      if (/['"]\*['"]/.test(v)) issues.push("wildcard (*) presente");
      return issues;
    },
  },
  {
    name: "Strict-Transport-Security",
    severity: "high",
    missingNote: "Sem HSTS — conexao pode ser rebaixada",
    evaluate: (v) => {
      const issues = [];
      const m = /max-age=(\d+)/i.exec(v);
      if (!m || parseInt(m[1], 10) < 31536000) issues.push("max-age < 1 ano");
      if (!/includeSubDomains/i.test(v)) issues.push("'includeSubDomains' ausente");
      return issues;
    },
  },
  {
    name: "X-Frame-Options",
    severity: "medium",
    missingNote: "Sem X-Frame-Options — vulneravel a clickjacking",
    evaluate: (v) => (/DENY|SAMEORIGIN/i.test(v) ? [] : ["nao e DENY/SAMEORIGIN"]),
  },
  {
    name: "X-Content-Type-Options",
    severity: "medium",
    missingNote: "Sem X-Content-Type-Options: nosniff",
    evaluate: (v) => (/nosniff/i.test(v) ? [] : ["nao e 'nosniff'"]),
  },
  {
    name: "Referrer-Policy",
    severity: "low",
    missingNote: "Sem Referrer-Policy",
    evaluate: () => [],
  },
  {
    name: "Permissions-Policy",
    severity: "low",
    missingNote: "Sem Permissions-Policy",
    evaluate: () => [],
  },
  {
    name: "Cross-Origin-Opener-Policy",
    severity: "low",
    missingNote: "Sem COOP — vulneravel a side-channel attacks",
    evaluate: () => [],
  },
];

function analyzeSecurityHeaders(headers) {
  const issues = [];
  const lower = {};
  for (const k of Object.keys(headers || {})) lower[k.toLowerCase()] = headers[k];
  for (const check of SECURITY_HEADERS) {
    const value = headers[check.name] || lower[check.name.toLowerCase()];
    if (!value) {
      issues.push({ header: check.name, severity: check.severity, present: false, note: check.missingNote });
      continue;
    }
    const problems = check.evaluate(value);
    issues.push({
      header: check.name,
      severity: problems.length ? check.severity : "info",
      present: true,
      problems,
    });
  }
  return issues;
}

// Indicadores no HTML que sugerem exposicao ou detalhes tecnicos.
const EXPOSED_INDICATORS = [
  { pattern: /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i, kind: "cms_generator", severity: "info" },
  { pattern: /<!--\s*(PHP|generated|debug|info|stack)[^>]*?-->/i, kind: "html_comment_debug", severity: "low" },
  { pattern: /<link[^>]+href=["']https?:\/\/[^\/]*?\/(wp-content|wp-includes|administrator|admin)/i, kind: "admin_path_hint", severity: "low" },
  { pattern: /<script[^>]+src=["'][^"']*?(phpmyadmin|adminer|phpinfo)/i, kind: "admin_tool_hint", severity: "high" },
  { pattern: /"(https?:\/\/[^"\s]+?\.(php|aspx|jsp|cgi)(\?[^"\s]*)?)"/gi, kind: "dynamic_endpoint", severity: "info" },
  { pattern: /<input[^>]+type=["']hidden["'][^>]+name=["'](csrf[_-]?token|authenticity[_-]?token|_token|nonce)/i, kind: "csrf_token_form", severity: "info" },
  { pattern: /<input[^>]+type=["']password["']/i, kind: "password_input", severity: "info" },
];

function detectExposedIndicators(html) {
  if (!html) return [];
  const findings = [];
  for (const ind of EXPOSED_INDICATORS) {
    const flags = ind.pattern.flags.includes("g") ? ind.pattern.flags : ind.pattern.flags + "g";
    const re = new RegExp(ind.pattern.source, flags);
    const matches = [];
    let m;
    let count = 0;
    while ((m = re.exec(html)) !== null && count < 5) {
      matches.push({ kind: ind.kind, severity: ind.severity, sample: (m[0] || "").slice(0, 150) });
      count++;
      if (m.index === re.lastIndex) re.lastIndex++;
    }
    if (matches.length) {
      findings.push({ pattern: ind.kind, severity: ind.severity, count: matches.length, samples: matches.slice(0, 2) });
    }
  }
  return findings;
}

// Parametros de query string que historicamente sao vetores de ataque.
const SUSPICIOUS_PARAMS = {
  sqli: ["id", "user_id", "uid", "userid", "pid", "product_id", "cat", "category", "page", "file", "path", "dir", "table", "from", "where", "sort", "order", "limit"],
  xss: ["q", "query", "search", "s", "keyword", "name", "comment", "message", "text", "body", "title", "subject", "redirect", "url", "return", "next"],
  idor: ["account", "org_id", "organization_id", "company_id", "workspace_id", "team_id", "project_id", "doc_id", "order_id"],
  rce: ["cmd", "exec", "command", "run", "eval", "code", "script"],
  path: ["file", "path", "dir", "folder", "prefix", "include", "template"],
};

function analyzeQueryString(url) {
  try {
    const u = new URL(url);
    const params = [...u.searchParams.keys()];
    const findings = [];
    for (const p of params) {
      const lp = p.toLowerCase();
      for (const [cat, list] of Object.entries(SUSPICIOUS_PARAMS)) {
        if (list.includes(lp)) {
          findings.push({ param: p, category: cat, severity: cat === "rce" ? "high" : "info" });
          break;
        }
      }
    }
    return findings;
  } catch {
    return [];
  }
}

// Calcula score consolidado baseado em severidade.
function severityWeight(sev) {
  return { critical: 10, high: 6, medium: 3, low: 1, info: 0 }[sev] || 0;
}

function calcRiskScore(items) {
  if (!Array.isArray(items)) return 0;
  let score = 0;
  for (const item of items) {
    const count = item.count || 1;
    score += severityWeight(item.severity) * count;
  }
  return score;
}

module.exports = {
  scanSecretsInText,
  analyzeSecurityHeaders,
  detectExposedIndicators,
  analyzeQueryString,
  isEOL,
  compareVersions,
  redactSecret,
  calcRiskScore,
  severityWeight,
  EOL_DATABASE,
  SECURITY_HEADERS,
  SUSPICIOUS_PARAMS,
};
