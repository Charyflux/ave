const test = require("node:test");
const assert = require("node:assert/strict");
const { address, tracker, web } = require("./policy");
test("Endereços", () => {
  assert.equal(address(" example.org "), "https://example.org/");
  assert.equal(address("http://localhost:3000/"), "http://localhost:3000/");
  assert.equal(address(""), "");
});
test("Pesquisa", () =>
  assert.equal(
    address("café & chá"),
    "https://duckduckgo.com/?q=caf%C3%A9%20%26%20ch%C3%A1",
  ));
test("Protocolos e credenciais", () => {
  for (const url of [
    "file:///tmp",
    "javascript:alert(1)",
    "data:text/html,test",
    "https://a:b@example.org",
  ]) {
    assert.equal(web(url), false);
    assert.equal(address(url), "");
  }
});
test("Bloqueio por domínio", () => {
  assert.ok(tracker("https://a.doubleclick.net/ad"));
  assert.ok(!tracker("https://notdoubleclick.net"));
});

test("Bloqueio de rastreadores sem correspondência parcial", () => {
  assert.ok(tracker("https://bat.bing.com/action"));
  assert.ok(tracker("https://a.clarity.ms/collect"));
  assert.ok(!tracker("https://www.bing.com/"));
  assert.ok(!tracker("https://example.org/?q=clarity.ms"));
  assert.ok(!tracker("https://clarity.ms.example.org/"));
});

const { target, external, strip } = require("./policy");
test("HTTPS e parâmetros úteis", () => {
  assert.equal(
    target("http://example.org/a?utm_source=x&x=a%20b&x=1#c"),
    "https://example.org/a?x=a%20b&x=1#c",
  );
  assert.equal(
    target("http://127.0.0.1:8080/?fbclid=1"),
    "http://127.0.0.1:8080/",
  );
  for (const k of ["X-Amz-Signature", "sig", "token", "state", "code"]) {
    const u = "https://example.org/?utm_medium=a&" + k + "=1";
    assert.equal(target(u), u);
  }
});
test("Cookies de subrecursos", () => {
  assert.ok(external("https://b.org", "https://a.org", "image"));
  assert.ok(!external("https://b.org", "https://a.org", "mainFrame"));
  assert.ok(!external("https://a.org/i", "https://a.org", "image"));
  assert.deepEqual(
    strip({ "SeT-Cookie": ["a=1"], Other: ["x"] }, "set-cookie"),
    { Other: ["x"] },
  );
});
test("Filtro ampliado", () => assert.ok(tracker("https://cdn.segment.com/a")));
const { idleStatus, ruleFor } = require("./policy");
test("Temporizador desligado e intervalos inválidos não encerram a sessão", () => {
  for (const mins of [0, -5, 2, 12])
    assert.equal(idleStatus(mins, 7200, false).reset, false);
});
test("Avisa, limpa uma vez por pausa e rearma com atividade", () => {
  assert.equal(idleStatus(5, 270, false).warning, 30);
  assert.equal(idleStatus(5, 300, false).reset, true);
  assert.equal(idleStatus(5, 350, true).reset, false);
  assert.equal(idleStatus(5, 0, true).latched, false);
});
test("Relatório agrupa por regra sem guardar o caminho", () => {
  assert.equal(
    ruleFor("https://a.doubleclick.net/ad?request=1"),
    "doubleclick.net",
  );
});
test("Limpeza opcional mantém prioridade HTTPS", () => {
  assert.equal(
    target("http://example.org/?utm_medium=abc", false),
    "https://example.org/?utm_medium=abc",
  );
});

const { profileFor, canRequest, localRules } = require("./policy");
test("perfis recusam chaves inválidas e permissões desconhecidas", () => {
  for (const key of ["constructor", "__proto__", null, ["standard"]]) {
    assert.equal(profileFor(key), null);
    assert.equal(canRequest(key, "media"), false);
  }
  assert.equal(canRequest("standard", "notifications"), false);
});
test("limites de mídia e localização por perfil", () => {
  for (const [key, media, geo] of [
    ["standard", true, true], ["private", true, false], ["strict", false, false],
  ]) {
    assert.equal(canRequest(key, "media"), media);
    assert.equal(canRequest(key, "geolocation"), geo);
  }
});
test("serviços opcionais e extensões", () => {
  assert.deepEqual(["standard", "private", "strict"].map(k =>
    [profileFor(k).services, profileFor(k).dev]),
    [["allow", true], ["ask", false], ["deny", false]]);
});
test("endereço direto não envia texto ao buscador", () => {
  assert.equal(address("texto pessoal", false), "");
  assert.equal(address("example.org", false), "https://example.org/");
});
test("regras extras são locais e respeitam limites de domínio", () => {
  const rules = localRules("ExAmple.org\nexample.org");
  assert.deepEqual(rules, ["example.org"]);
  assert.equal(ruleFor("https://a.example.org", rules), "example.org");
  assert.ok(!tracker("https://badexample.org", rules));
  assert.ok(!tracker("https://a.example.org"));
  assert.ok(tracker("https://doubleclick.net", rules));
  assert.deepEqual(localRules(" "), []);
});
test("listas inválidas são rejeitadas por inteiro", () => {
  for (const input of ["a.com https://b.org", "*.com", "a..com", "x.org/path",
    "-bad.org", null, "a".repeat(24001), Array.from({length:301}, (_,i) => i+".org").join(" ")])
    assert.equal(localRules(input), null);
});
