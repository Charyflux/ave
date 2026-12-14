const test = require("node:test");
const assert = require("node:assert/strict");
const { parse, filter, serialize } = require("./viewer.links");
const data = [
  "https://example.org/a.pdf?x=1",
  "https://EXAMPLE.org/a.pdf#intro",
  "https://docs.example.org/b.html",
  "https://otherexample.org/a,b",
];
const { rows } = parse(data.join("\n"));
test("normalização e deduplicação reversível", () => {
  assert.equal(rows[0].url, "https://example.org/a.pdf");
  assert.equal(filter(rows).length, 3);
  assert.equal(filter(rows, { unique: false }).length, 4);
});
test("ignorar domínio respeita as fronteiras de nomes", () => {
  assert.deepEqual(
    filter(rows, { ignore: "EXAMPLE.org." }).map((r) => r.host),
    ["otherexample.org"],
  );
});
test("filtrar por extensão e texto", () => {
  assert.equal(filter(rows, { query: "DOCS", ext: ".html" }).length, 1);
  assert.equal(filter(rows, { query: "DOCS", ext: ".pdf" }).length, 0);
});
test("somente endereços HTTP ou HTTPS sem credenciais", () => {
  const r = parse(
    [
      "file:///tmp",
      "texto",
      "https://user:pass@example.org",
      "https://example.org/ok",
    ].join("\n"),
  );
  assert.equal(r.invalid, 3);
  assert.equal(r.rows.length, 1);
});
test("limites e formatos inválidos", () => {
  assert.throws(() => parse("x".repeat(2097153)));
  assert.throws(() => parse("https://example.org\n".repeat(10001)));
  assert.throws(() => parse("{}", "json"));
});
for (const fmt of ["TXT", "CSV", "JSON"])
  test("reimportar " + fmt, () => {
    const text = serialize(rows, fmt);
    assert.deepEqual(parse(text, fmt.toLowerCase()).rows, rows);
  });
