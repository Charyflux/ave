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
