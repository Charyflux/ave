const test = require("node:test"),
  assert = require("node:assert/strict");
const { parse, rows, output } = require("./viewer.inventory");
test("zona com origem e hierarquia", () => {
  const r = rows(
    parse(
      "$ORIGIN example.org.\n@ 300 IN A 192.0.2.1\ncdn IN CNAME other.example.\na.cdn IN AAAA ::1",
      "zone",
    ).map,
  );
  assert.deepEqual(
    r.map((x) => x.depth),
    [0, 1, 2],
  );
  assert.equal(r[2].name, "a.cdn.example.org");
});
test("normalização e conteúdo inválido", () => {
  const { map, rejected, duplicates } = parse(
    "Example.org.\nexample.ORG\n192.0.2.1\n=bad.example\n<img>",
    "txt",
  );
  assert.equal(map.size, 1);
  assert.equal(rejected, 3);
  assert.equal(duplicates, 1);
});
test("formatos de exportação", () => {
  const r = rows(
    parse(
      "tipo;nome\nA;www.example.org\nAAAA;www.example.org\nMX;example.org",
      "csv",
    ).map,
  );
  for (const ext of ["CSV", "JSON", "TXT"]) {
    const out = rows(parse(output(r, ext), ext.toLowerCase()).map);
    assert.deepEqual(
      out.map((i) => i.name),
      ["example.org", "www.example.org"],
    );
    if (ext !== "TXT") assert.deepEqual(out, r);
  }
});
test("preserva lista se JSON falhar", () => {
  const { map } = parse(
    '{"result":[{"name":"example.org","type":"TXT"}]}',
    "json",
  );
  assert.throws(() => parse("{", "json", map));
  assert.equal(map.size, 1);
});
