// AveOne XSS Hunter — hook de DOM em world MAIN (instrumentação de sinks)
(() => {
  if (window.__aveoneDomHook) return;
  window.__aveoneDomHook = true;

  const SOURCES = () => [
    location.hash, location.search, document.referrer, window.name || ""
  ];

  function fromSource(s) {
    for (const src of SOURCES()) {
      if (!src || src.length < 5) continue;
      const frag = src.slice(0, 40);
      if (frag && s.includes(frag)) return true;
    }
    return /av3[a-z0-9]{5,}/.test(s); // nosso canário
  }

  function check(kind, value) {
    try {
      const s = String(value);
      if (!s || s.length > 50000) return;
      if (fromSource(s)) {
        window.postMessage({ __aveone: true, kind, snippet: s.slice(0, 200) }, "*");
      }
    } catch (e) {}
  }

  function wrapSetter(proto, prop) {
    const d = Object.getOwnPropertyDescriptor(proto, prop);
    if (d && d.set && d.configurable) {
      Object.defineProperty(proto, prop, {
        set(v) { check(prop, v); return d.set.call(this, v); },
        get: d.get,
        configurable: true
      });
    }
  }

  wrapSetter(Element.prototype, "innerHTML");
  wrapSetter(Element.prototype, "outerHTML");
  if (typeof ShadowRoot !== "undefined") wrapSetter(ShadowRoot.prototype, "innerHTML");

  const _iahtml = Element.prototype.insertAdjacentHTML;
  if (_iahtml) {
    Element.prototype.insertAdjacentHTML = function (pos, html) {
      check("insertAdjacentHTML", html);
      return _iahtml.call(this, pos, html);
    };
  }

  const _write = document.write;
  document.write = function (v) { check("document.write", v); return _write.apply(document, arguments); };
  const _writeln = document.writeln;
  document.writeln = function (v) { check("document.writeln", v); return _writeln.apply(document, arguments); };

  const _setTimeout = window.setTimeout;
  window.setTimeout = function (fn, t, ...rest) {
    if (typeof fn === "string") check("setTimeout(string)", fn);
    return _setTimeout.call(window, fn, t, ...rest);
  };
  const _setInterval = window.setInterval;
  window.setInterval = function (fn, t, ...rest) {
    if (typeof fn === "string") check("setInterval(string)", fn);
    return _setInterval.call(window, fn, t, ...rest);
  };
})();
