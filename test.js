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
    "https://www.google.com/search?q=caf%C3%A9%20%26%20ch%C3%A1",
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
