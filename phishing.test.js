const test = require("node:test"),
  assert = require("node:assert/strict");
const { inspect } = require("./safety");
test("domínios e subdomínios legítimos", () => {
  for (const url of [
    "https://accounts.google.com/",
    "https://example.org/google.com",
    "http://localhost:3000/",
  ])
    assert.equal(inspect(url).flags.length, 0);
});
test("nome conhecido fora do domínio correto", () => {
  assert.ok(inspect("https://google.com.example.org/").flags.length);
});
test("endereços que exigem conferência", () => {
  for (const url of [
    "https://192.0.2.1/",
    "https://exemplo@dominio.example",
    "https://bit.ly/",
    "https://café.example",
  ])
    assert.ok(inspect(url).flags.length);
});
test("grafias parecidas em rótulos de domínio", () => {
  for (const h of ["g00gle.example", "paypa1.example", "micr0soft.example"])
    assert.match(inspect("https://" + h).flags.join(), /Grafia/);
  assert.equal(inspect("https://example.org/paypa1").flags.length, 0);
});
