const test = require("node:test"),
  assert = require("node:assert/strict"),
  mask = require("./guard.core");
test("oculta linhas de contato e documentos", () =>
  assert.equal(mask("a@b.test\n123.456.789-00").count, 2));
test("preserva texto comum", () =>
  assert.deepEqual(mask("olá\ncor"), { text: "olá\ncor", count: 0 }));
test("suprime toda a linha marcada", () =>
  assert.equal(mask('senha: "exemplo"').text.includes("exemplo"), false));
