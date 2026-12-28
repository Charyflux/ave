"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const P = require("./privacy");
const V = require("./vault");
const C = require("./cves");
const { profileFor, canRequest } = require("./policy");

test("proxy obrigatório elimina bypass implícito e não aceita alternativa direta", async () => {
  assert.deepEqual(P.proxyConfig(true), { mode: "fixed_servers", proxyRules: "socks5://127.0.0.1:9050", proxyBypassRules: "<-loopback>" });
  for (const route of ["DIRECT", "SOCKS5 127.0.0.1:9050; DIRECT", "PROXY 127.0.0.1:9050", "SOCKS5 127.0.0.1:9051", "", null]) {
    assert.equal(await P.routeAllowed({resolveProxy: async () => route}, true, "https://example.org/"), false);
  }
  assert.equal(await P.routeAllowed({resolveProxy: async () => "SOCKS5 127.0.0.1:9050"}, true, "https://example.org/"), true);
  assert.equal(await P.routeAllowed({resolveProxy: async () => { throw Error("offline"); }}, true, "http://localhost/"), false);
  assert.equal(await P.routeAllowed({resolveProxy: async () => "DIRECT"}, true, "view-source:https://example.org/"), false);
  assert.equal(await P.routeAllowed({resolveProxy: async () => "DIRECT"}, true, "wss://example.org/"), false);
});
test("rede normal não finge verificação do proxy", async () => {
  const ses = {resolveProxy: async () => {throw Error("unexpected");}};
  assert.equal(await P.routeAllowed(ses, false, "https://example.org"), true);
  assert.equal((await P.inspectRoutes(ses, false)).ok, false);
});
test("perfil amnésico desativa recursos e protege por aba", () => {
  assert.equal(profileFor("amnesic").services, "deny");
  assert.equal(canRequest("amnesic", "media"), false);
  assert.equal(canRequest("amnesic", "geolocation"), false);
  assert.equal(P.isolated("amnesic", false), true);
  assert.equal(P.isolated("standard", true), true);
  assert.equal(P.isolated("standard", false), false);
  assert.equal(P.sensitivePrefs("amnesic", false).javascript, false);
  assert.equal(P.sensitivePrefs("amnesic", false).webgl, false);
  assert.equal(P.sensitivePrefs("standard", false).javascript, true);
});
test("CVE online apenas no perfil padrão sem proxy obrigatório", () => {
  for (const profile of ["private", "strict", "amnesic"]) {
    assert.equal(P.allowsOnlineCves(profile, false), false);
    assert.equal(P.allowsOnlineCves(profile, true), false);
  }
  assert.equal(P.allowsOnlineCves("standard", true), false);
  assert.equal(P.allowsOnlineCves("standard", false), true);
});
test("transporte NVD usa sessão fornecida e limita destino, cookies e redirecionamentos", async () => {
  const calls = [];
  const ses = {fetch: async (url, opts) => { calls.push({url, opts}); return new Response('{"vulnerabilities":[]}'); }};
  assert.deepEqual(await P.nvdRequest(ses, "/rest/json/cves/2.0?resultsPerPage=1"), {vulnerabilities: []});
  assert.equal(calls[0].opts.credentials, "omit");
  assert.equal(calls[0].opts.redirect, "error");
  assert.equal(calls[0].opts.cache, "no-store");
  await assert.rejects(() => P.nvdRequest(ses, "https://example.org/rest/json/cves/2.0"));
  await assert.rejects(() => P.nvdRequest(ses, "/unapproved"));
  const c = new AbortController(); c.abort();
  await assert.rejects(() => P.nvdRequest(ses, "/rest/json/cves/2.0", c.signal));
  assert.equal(calls.length, 1);
});
test("respostas de rede têm limite real, não apenas Content-Length", async () => {
  await assert.rejects(() => P.boundedJSON(new Response("x".repeat(200)), 10));
  await assert.rejects(() => P.boundedJSON(new Response("{}", {status:500}), 10));
});
test("cliente CVE não procura vulnerabilidades genéricas sem versões", async () => {
  let calls = 0;
  const c = C.createClient(async () => {calls++; return {vulnerabilities: []};});
  const result = await c.scanPage("<p>site</p>", {});
  assert.equal(result.cves.length, 0);
  assert.equal(calls, 0);
  await c.scanPage('<script src="jquery-3.5.1.js"></script>', {});
  assert.equal(calls, 1);
});
test("CVE offline só consulta CPE exato e não usa rede", async () => {
  const sample = { vulnerabilities: [{cve: {
    id:"CVE-2025-12345", descriptions:[{lang:"en",value:"Synthetic unit test record"}], metrics:{}, published:"2025-01-01",
    configurations:[{nodes:[{cpeMatch:[{vulnerable:true,criteria:"cpe:2.3:a:jquery:jquery:3.5.1:*:*:*:*:*:*:*"}]}]}]
  }}]};
  const index = C.normalizeLocal(sample);
  assert.equal(index.count, 1);
  const c = C.createOfflineClient(index);
  const found = await c.scanPage('<script src="jquery-3.5.1.js"></script>', {});
  assert.equal(found.cves[0].id, "CVE-2025-12345");
  const other = await c.scanPage('<script src="jquery-3.6.1.js"></script>', {});
  assert.equal(other.cves.length,0);
  assert.throws(() => C.normalizeLocal({}));
});
test("cofre encripta/autentica e recupera, nunca reutilizando nonce", async () => {
  const original = Buffer.from("relatório de teste");
  const pass = "uma-palavra-passe-forte";
  const a = await V.seal(original, pass), b = await V.seal(original, pass);
  assert.notDeepEqual(a,b); assert.equal(a.includes(original),false);
  assert.deepEqual(await V.unseal(a, pass),original);
  await assert.rejects(() => V.unseal(a,"outra-palavra-passe"));
  const modified = Buffer.from(a); modified[modified.length-1] ^= 1;
  await assert.rejects(() => V.unseal(modified,pass));
  await assert.rejects(() => V.seal(original,"curta"));
  await assert.rejects(() => V.unseal(Buffer.from("invalid"), pass));
});
