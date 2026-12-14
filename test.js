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

const { observe } = require("./vpn");
test("AveVPN retorna apenas um estado local", () => {
  assert.equal(
    observe(() => ({ Outra: [{ internal: false }] })),
    "absent",
  );
  assert.equal(
    observe(() => ({ AveVPN: [{ internal: true }] })),
    "absent",
  );
  assert.equal(
    observe(() => ({ AveVPN: [{ internal: false }] })),
    "present",
  );
  assert.equal(
    observe(() => {
      throw Error();
    }),
    "unknown",
  );
});
