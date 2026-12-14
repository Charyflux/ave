importScripts(
  "node_modules/prettier/standalone.js",
  "node_modules/prettier/plugins/babel.js",
  "node_modules/prettier/plugins/estree.js",
);
onmessage = async ({ data: { source, type } }) => {
  try {
    if (type === "json") JSON.parse(source);
    const result = await prettier.format(source, {
      parser: type === "json" ? "json-stringify" : "babel",
      plugins: [prettierPlugins.babel, prettierPlugins.estree],
    });
    postMessage({ result });
  } catch (e) {
    postMessage({ error: String(e.message).split("\n")[0].slice(0, 160) });
  }
};
