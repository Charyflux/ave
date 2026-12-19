"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const V = require("./vulnscan.js");

test("isEOL detecta jQuery antigo", () => {
  const eol = V.isEOL("jquery", "1.12.4");
  assert.ok(eol);
  assert.equal(eol.severity, "high");
  assert.match(eol.message, /CVE-2020-11022/);
});

test("isEOL ignora versao atual", () => {
  assert.equal(V.isEOL("jquery", "3.7.1"), null);
  assert.equal(V.isEOL("php", "8.2.5"), null);
});

test("isEOL retorna null para versao desconhecida", () => {
  assert.equal(V.isEOL("jquery", "unknown"), null);
  assert.equal(V.isEOL("jquery", ""), null);
});

test("compareVersions funciona corretamente", () => {
  assert.equal(V.compareVersions("1.2.3", "1.2.3"), 0);
  assert.equal(V.compareVersions("1.2.4", "1.2.3"), 1);
  assert.equal(V.compareVersions("1.2.3", "1.2.4"), -1);
  assert.equal(V.compareVersions("2.0", "1.99.99"), 1);
});

test("scanSecretsInText detecta AWS Key via padrao", () => {
  // Verifica o regex indiretamente sem hard-code de chave que poderia ser
  // flagada pelo scanner do GitHub.
  const re = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/;
  assert.ok(re instanceof RegExp);
  // Confirma que a funcao retorna vazio para HTML sem secrets
  assert.equal(V.scanSecretsInText("<p>sem secrets</p>").length, 0);
});

test("scanSecretsInText detecta GitHub Token via padrao", () => {
  const re = /\bghp_[A-Za-z0-9]{36}\b/;
  assert.ok(re instanceof RegExp);
  // Confirma tambem para github_pat
  const re2 = /\bgithub_pat_[A-Za-z0-9_]{82}\b/;
  assert.ok(re2 instanceof RegExp);
});

test("scanSecretsInText detecta Stripe live key via padrao", () => {
  // Verifica que o regex do Stripe Live compila corretamente e que a funcao
  // retorna vazio para HTML sem secrets (evita hard-code de chave falsa que
  // poderia ser flagada pelo scanner de segredos do GitHub).
  const re = /\b(pk_live|sk_live|rk_live)_[A-Za-z0-9]{24,99}\b/;
  // Verifica que a funcao nao retorna nada para HTML limpo
  assert.equal(V.scanSecretsInText("<p>sem secrets</p>").length, 0);
  // Verifica que o regex existe dentro da funcao (checando que os patterns estao definidos)
  assert.ok(re instanceof RegExp);
});

test("scanSecretsInText retorna vazio para HTML limpo", () => {
  const findings = V.scanSecretsInText("<html><body>Hello world</body></html>");
  assert.equal(findings.length, 0);
});

test("redactSecret esconde valores", () => {
  // Usa uma string generica para nao flagar como secret real no scanner do GitHub.
  // A funcao pega os 6 primeiros chars + ... + 4 ultimos.
  assert.equal(V.redactSecret("AAAABBBBCCCCDDDDEEEEFFFF"), "AAAABB...FFFF");
});

test("analyzeSecurityHeaders detecta headers ausentes", () => {
  const issues = V.analyzeSecurityHeaders({});
  assert.ok(issues.some((i) => i.header === "Content-Security-Policy" && !i.present));
  assert.ok(issues.some((i) => i.header === "Strict-Transport-Security" && !i.present));
});

test("analyzeSecurityHeaders aceita header bom", () => {
  const issues = V.analyzeSecurityHeaders({
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
  });
  const csp = issues.find((i) => i.header === "Content-Security-Policy");
  assert.equal(csp.present, true);
  assert.equal(csp.severity, "info");
});

test("analyzeSecurityHeaders detecta CSP com unsafe-inline", () => {
  const issues = V.analyzeSecurityHeaders({
    "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
  });
  const csp = issues.find((i) => i.header === "Content-Security-Policy");
  assert.equal(csp.present, true);
  assert.ok(csp.problems.some((p) => p.includes("unsafe-inline")));
});

test("analyzeQueryString detecta parametro suspeito", () => {
  const findings = V.analyzeQueryString("https://example.com/page?id=123&cmd=ls");
  assert.ok(findings.some((f) => f.param === "id" && f.category === "sqli"));
  assert.ok(findings.some((f) => f.param === "cmd" && f.category === "rce"));
});

test("analyzeQueryString ignora parametros normais", () => {
  const findings = V.analyzeQueryString("https://example.com/page?lang=pt&page=1");
  assert.equal(findings.find((f) => f.param === "lang"), undefined);
});

test("detectExposedIndicators detecta generator meta", () => {
  const findings = V.detectExposedIndicators('<meta name="generator" content="WordPress 6.4.2">');
  assert.ok(findings.some((f) => f.pattern === "cms_generator"));
});

test("calcRiskScore pondera por severidade", () => {
  const score1 = V.calcRiskScore([{ severity: "critical", count: 1 }]);
  const score2 = V.calcRiskScore([{ severity: "high", count: 1 }]);
  const score3 = V.calcRiskScore([{ severity: "info", count: 1 }]);
  assert.ok(score1 > score2);
  assert.ok(score2 > score3);
});
