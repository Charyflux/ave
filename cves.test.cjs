"use strict";
const test = require("node:test");
const assert = require("node:assert");
const C = require("./cves.js");

test("detecta jQuery com versao", () => {
  const techs = C.detectTechnologies('<script src="jquery-3.5.1.min.js"></script>', {});
  assert.ok(techs.find((t) => t.name === "jQuery" && t.version === "3.5.1"));
});

test("detecta multiplas bibliotecas JS modernas", () => {
  const html = `<script src="jquery-3.6.0.min.js"></script>
<script src="bootstrap-5.3.0.bundle.min.js"></script>
<script src="lodash-4.17.21.min.js"></script>
<meta name="generator" content="WordPress 5.8" />`;
  const techs = C.detectTechnologies(html, {});
  const names = techs.map((t) => t.name);
  assert.ok(names.includes("jQuery"));
  assert.ok(names.includes("Bootstrap"));
  assert.ok(names.includes("Lodash"));
  assert.ok(names.includes("WordPress"));
});

test("detecta analytics e captcha", () => {
  const html = `<script src="https://www.google-analytics.com/analytics.js"></script>
<div class="g-recaptcha" data-sitekey="abc"></div>
<script src="https://js.hcaptcha.com/1/api.js"></script>`;
  const techs = C.detectTechnologies(html, {});
  const names = techs.map((t) => t.name);
  assert.ok(names.includes("Google Analytics"));
  assert.ok(names.includes("reCAPTCHA"));
  assert.ok(names.includes("hCaptcha"));
});

test("detecta payment SDKs", () => {
  const html = '<script src="https://js.stripe.com/v3/"></script>';
  const techs = C.detectTechnologies(html, {});
  assert.ok(techs.find((t) => t.name === "Stripe.js"));
});

test("detecta web servers alternativos", () => {
  const headers = { Server: "Caddy" };
  const techs = C.detectTechnologies("", headers);
  assert.ok(techs.find((t) => t.name === "Caddy"));
});

test("detecta Varnish via X-Varnish", () => {
  const headers = { "X-Varnish": "12345" };
  const techs = C.detectTechnologies("", headers);
  assert.ok(techs.find((t) => t.name === "Varnish"));
});

test("deduplicacao funciona com 50+ match", () => {
  const html = '<script src="jquery-3.5.1.js"></script>'.repeat(20);
  const techs = C.detectTechnologies(html, {});
  const jquery = techs.filter((t) => t.name === "jQuery");
  assert.equal(jquery.length, 1);
});

test("detecta CMS modernos (Shopify)", () => {
  const html = '<script src="https://cdn.shopify.com/shopifycloud.js"></script>';
  const techs = C.detectTechnologies(html, {});
  assert.ok(techs.find((t) => t.name === "Shopify"));
});

test("detecta versao do PHP via X-Powered-By", () => {
  const headers = { "X-Powered-By": "PHP/7.4.33" };
  const techs = C.detectTechnologies("", headers);
  const php = techs.find((t) => t.name === "PHP");
  assert.ok(php);
  assert.equal(php.version, "7.4.33");
});

test("retorna array vazio para HTML sem tecnologia", () => {
  const techs = C.detectTechnologies("<p>Hello world</p>", {});
  assert.equal(techs.length, 0);
});
