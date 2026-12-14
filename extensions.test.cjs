const test = require("node:test"),
  assert = require("node:assert/strict");
const { review, localPage } = require("./extensions");
const manifest = { name: "Exemplo", version: "1", manifest_version: 3 };
test("recusa manifesto incompleto", () => assert.throws(() => review({})));
test("mostra permissões e origens declaradas", () =>
  assert.equal(
    review({
      ...manifest,
      permissions: ["storage"],
      content_scripts: [{ matches: ["https://example.org/*"] }],
    }),
    "storage, https://example.org/*",
  ));
test("popup limitado à própria extensão", () => {
  const ext = {
    id: "abc",
    manifest: { action: { default_popup: "index.html" } },
  };
  assert.equal(localPage(ext, "popup"), "chrome-extension://abc/index.html");
  for (const bad of [
    "https://example.org",
    "chrome-extension://other/a",
    "file:///tmp/x",
    "javascript:alert(1)",
  ]) {
    ext.manifest.action.default_popup = bad;
    assert.equal(localPage(ext, "popup"), null);
  }
});
