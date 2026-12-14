importScripts(
  "guard.core.js",
  "node_modules/prettier/standalone.js",
  "node_modules/prettier/plugins/babel.js",
  "node_modules/prettier/plugins/estree.js",
  "node_modules/prettier/plugins/postcss.js",
);
onmessage = async ({ data: { source, type } }) => {
  let formatted = source,
    failed = false;
  if (type !== "txt")
    try {
      if (type === "json") JSON.parse(source);
      formatted = await prettier.format(source, {
        parser: { js: "babel", css: "css", json: "json-stringify" }[type],
        plugins: [
          prettierPlugins.babel,
          prettierPlugins.estree,
          prettierPlugins.postcss,
        ],
      });
    } catch {
      failed = true;
    }
  if (formatted.length > 200000) return postMessage({ error: true });
  const result = protectText(formatted);
  const original = protectText(source);
  if (original.count && !result.count)
    return postMessage({ ...original, failed: true });
  postMessage({ ...result, failed });
};
