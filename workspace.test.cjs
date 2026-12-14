const test = require("node:test"),
  assert = require("node:assert/strict"),
  scope = require("./workspace.core");
test("sem listas", () =>
  assert.equal(scope("example.org", "", "").level, "gray"));
test("lista exata", () =>
  assert.equal(scope("example.org", "Example.org", "").level, "green"));
test("exclusões têm prioridade", () =>
  assert.equal(
    scope("example.org", "example.org", "example.org").level,
    "red",
  ));
test("não presume inclusão de subdomínios", () =>
  assert.equal(scope("a.example.org", "example.org", "").level, "yellow"));
