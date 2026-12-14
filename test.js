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
