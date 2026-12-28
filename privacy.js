"use strict";

// The application guard is not an operating-system firewall. Do not equate
// a configured proxy, or a successful connectivity check, with anonymity.
const PROXY = "127.0.0.1:9050";
const PROXY_URL = "socks5://" + PROXY;
const NVD_ORIGIN = "https://services.nvd.nist.gov";
const TOR_CHECK = "https://check.torproject.org/api/ip";
const TEST_URLS = ["https://example.com/", "http://example.com/", "wss://example.com/", "http://localhost/"];

function proxyConfig(required) {
  return required
    ? { mode: "fixed_servers", proxyRules: PROXY_URL, proxyBypassRules: "<-loopback>" }
    : { mode: "system" };
}
function isRequiredProxy(value) {
  // Reject DIRECT, multiple alternatives, unknown schemes and other endpoints.
  return typeof value === "string" && /^SOCKS5\s+127\.0\.0\.1:9050$/i.test(value.trim());
}
function requestURL(value) {
  if (typeof value !== "string") return null;
  try {
    const u = new URL(value.startsWith("view-source:") ? value.slice(12) : value);
    return ["http:", "https:", "ws:", "wss:"].includes(u.protocol) && !u.username && !u.password ? u : null;
  } catch { return null; }
}
async function routeAllowed(ses, required, value) {
  const url = requestURL(value);
  // Only network schemes are checked by this guard; existing navigation rules
  // separately restrict top-level navigation, including file://.
  if (!url) return !/^(?:view-source:)?(?:https?|wss?):/i.test(String(value));
  if (!required) return true;
  try { return isRequiredProxy(await ses.resolveProxy(url.href)); }
  catch { return false; }
}
async function inspectRoutes(ses, required) {
  const checks = await Promise.all(TEST_URLS.map(async url => ({
    url, ok: await routeAllowed(ses, required, url)
  })));
  return { required, checks, ok: required && checks.every(c => c.ok) };
}
function allowsOnlineCves(profile, required) {
  // No background NVD requests in any private profile or proxy-required mode.
  return profile === "standard" && !required;
}
function hardened(profile) { return profile === "amnesic"; }
function isolated(profile, required) { return hardened(profile) || required; }
function sensitivePrefs(profile, required) {
  return {
    javascript: !hardened(profile),
    webgl: !hardened(profile),
    spellcheck: false,
    devTools: !hardened(profile) && !required,
    v8CacheOptions: "none"
  };
}
async function boundedJSON(response, max = 8 * 1024 * 1024) {
  if (!response.ok) throw Error("HTTP " + response.status);
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > max) throw Error("Resposta demasiado grande");
  if (!response.body) throw Error("Resposta vazia");
  const reader = response.body.getReader();
  const parts = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > max) throw Error("Resposta demasiado grande");
      parts.push(Buffer.from(value));
    }
  } finally { await reader.cancel().catch(() => {}); }
  return JSON.parse(Buffer.concat(parts, length).toString("utf8"));
}
async function nvdRequest(ses, path, signal) {
  const url = new URL(path, NVD_ORIGIN);
  if (url.origin !== NVD_ORIGIN || url.pathname !== "/rest/json/cves/2.0")
    throw Error("Destino NVD inválido");
  if (signal?.aborted) throw Error("Sessão encerrada");
  const response = await ses.fetch(url.href, {
    credentials: "omit", redirect: "error", cache: "no-store",
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(10000)]) : AbortSignal.timeout(10000),
    headers: { Accept: "application/json" }
  });
  return boundedJSON(response);
}
module.exports = {
  PROXY, TOR_CHECK, proxyConfig, isRequiredProxy, routeAllowed, inspectRoutes,
  allowsOnlineCves, hardened, isolated, sensitivePrefs, boundedJSON, nvdRequest
};
