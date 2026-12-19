"use strict";
const test = require("node:test");
const assert = require("node:assert");
const AveLinks = require("./linkgrabber.js");

test("extrai href, src e form action", () => {
  const html = `<a href="/about">x</a><img src="/logo.png"><script src="/app.js"></script><form action="/submit"></form>`;
  const links = AveLinks.extractLinks({ html, location: "https://site.com/page", baseURI: "https://site.com/page" });
  const urls = links.map((l) => l.url).sort();
  assert.ok(urls.includes("https://site.com/about"));
  assert.ok(urls.includes("https://site.com/logo.png"));
  assert.ok(urls.includes("https://site.com/app.js"));
  assert.ok(urls.includes("https://site.com/submit"));
});

test("ignora javascript:, data:, mailto: e tel:", () => {
  const html = `<a href="javascript:void(0)">x</a><a href="data:text/plain,foo">x</a><a href="mailto:a@b">x</a><a href="tel:123">x</a><a href="https://ok.com/">ok</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://x.com", baseURI: "https://x.com" });
  assert.strictEqual(links.length, 1);
  assert.strictEqual(links[0].url, "https://ok.com/");
});

test("resolve URLs relativas", () => {
  const html = `<a href="../../page2">x</a><a href="/abs">x</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://site.com/sub/dir/", baseURI: "https://site.com/sub/dir/" });
  assert.strictEqual(links.length, 2);
  assert.ok(links.find((l) => l.url === "https://site.com/page2"));
  assert.ok(links.find((l) => l.url === "https://site.com/abs"));
});

test("filtra por domínios bloqueados", () => {
  const html = `<a href="https://a.com/1">1</a><a href="https://b.com/2">2</a><a href="https://a.com/3">3</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://x.com", baseURI: "https://x.com" });
  const filtered = AveLinks.filterLinks(links, ["b.com"], { keepForms: false, keepResources: false });
  assert.strictEqual(filtered.length, 2);
  filtered.forEach((l) => assert.notStrictEqual(new URL(l.url).host, "b.com"));
});

test("agrupa por host e ordena por contagem", () => {
  const html = `<a href="https://a.com/1">1</a><a href="https://a.com/2">2</a><a href="https://b.com/3">3</a><a href="https://b.com/4">4</a><a href="https://b.com/5">5</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://x.com", baseURI: "https://x.com" });
  const groups = AveLinks.groupByHost(links);
  assert.strictEqual(groups[0].host, "b.com");
  assert.strictEqual(groups[0].count, 3);
  assert.strictEqual(groups[1].host, "a.com");
  assert.strictEqual(groups[1].count, 2);
});

test("asText retorna apenas URLs separadas por newline", () => {
  const html = `<a href="https://a.com/">a</a><a href="https://b.com/">b</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://x.com", baseURI: "https://x.com" });
  const txt = AveLinks.asText(links);
  assert.strictEqual(txt, "https://a.com/\nhttps://b.com/");
});

test("remove duplicatas", () => {
  const html = `<a href="/x">1</a><a href="/x">2</a><a href="https://a.com/">3</a><a href="https://a.com/">4</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://a.com/", baseURI: "https://a.com/" });
  assert.strictEqual(links.length, 2);
});

test("classifyLink detecta internal/subdomain/external", () => {
  assert.equal(AveLinks.classifyLink("https://example.com/page", "example.com"), "internal");
  assert.equal(AveLinks.classifyLink("https://www.example.com/page", "example.com"), "subdomain");
  assert.equal(AveLinks.classifyLink("https://api.example.com/x", "example.com"), "subdomain");
  assert.equal(AveLinks.classifyLink("https://google.com/", "example.com"), "external");
});

test("classifyLink lida com TLDs compostos (com.br)", () => {
  assert.equal(AveLinks.classifyLink("https://www.multiplan.com.br/x", "multiplan.com.br"), "subdomain");
  assert.equal(AveLinks.classifyLink("https://static.multiplan.com.br/y", "www.multiplan.com.br"), "subdomain");
  assert.equal(AveLinks.classifyLink("https://google.com/", "multiplan.com.br"), "external");
});

test("extractSubdomains retorna lista unica", () => {
  const links = [
    { url: "https://www.x.com/a" },
    { url: "https://www.x.com/b" },
    { url: "https://static.x.com/c" },
    { url: "https://api.x.com/d" },
    { url: "https://external.com/" },
  ];
  const subs = AveLinks.extractSubdomains(links);
  assert.equal(subs.length, 3);
  const names = subs.map((s) => s.subdomain).sort();
  assert.deepEqual(names, ["api", "static", "www"]);
});

test("extractLinks detecta tags extras (iframe, img srcset)", () => {
  const html = `<iframe src="https://youtube.com/embed/abc"></iframe>
<img src="/img.jpg" srcset="/img1x.jpg 1x, /img2x.jpg 2x">
<video src="/v.mp4" poster="/poster.jpg"></video>
<source src="/audio.mp3">
<embed src="/plugin.swf">
<object data="/data.bin">`;
  const links = AveLinks.extractLinks({ html, location: "https://site.com/", baseURI: "https://site.com/" });
  assert.ok(links.length >= 7);
});

test("stats calcula corretamente", () => {
  const links = [
    { url: "https://x.com/a", kind: "link", baseType: "link" },
    { url: "https://www.x.com/b", kind: "link", baseType: "link" },
    { url: "https://api.x.com/c", kind: "link", baseType: "link" },
    { url: "https://google.com/", kind: "link", baseType: "link" },
    { url: "https://x.com/script.js", kind: "script", baseType: "resource" },
    { url: "https://x.com/img.png", kind: "image", baseType: "resource" },
  ];
  const stats = AveLinks.stats(links, "x.com");
  assert.equal(stats.all, 6);
  assert.equal(stats.uniqueHosts, 4);
  assert.ok(stats.assets >= 2);
  assert.ok(stats.subdomain >= 2);
  assert.ok(stats.external >= 1);
  assert.ok(stats.internal >= 1);
});

test("extractLinks ignora javascript:, data:, mailto:, tel:, #", () => {
  const html = `<a href="javascript:void(0)">x</a><a href="data:text/plain,foo">x</a><a href="mailto:a@b">x</a><a href="tel:123">x</a><a href="#anchor">x</a><a href="https://ok.com/">ok</a>`;
  const links = AveLinks.extractLinks({ html, location: "https://x.com", baseURI: "https://x.com" });
  assert.equal(links.length, 1);
  assert.equal(links[0].url, "https://ok.com/");
});
