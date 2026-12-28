const fs = require("node:fs/promises"),
  path = require("node:path"),
  { web } = require("./policy");

function resolveExtUrl(ext, file) {
  if (!file || typeof file !== "string") return null;
  try {
    const u = new URL(file, "chrome-extension://" + ext.id + "/");
    if (
      u.protocol === "chrome-extension:" &&
      u.hostname === ext.id &&
      !u.username &&
      !u.password
    )
      return u;
  } catch {}
  return null;
}
function localPage(ext, key) {
  const m = ext.manifest;
  const file =
    key === "popup"
      ? (m.action || m.browser_action || m.page_action)?.default_popup
      : m.options_ui?.page || m.options_page;
  return resolveExtUrl(ext, file)?.href || null;
}
function pickIconPath(m) {
  const sizePick = (map) => {
    const sizes = Object.keys(map)
      .map(Number)
      .filter((n) => Number.isFinite(n))
      .sort((a, b) => a - b);
    const pick = sizes.find((n) => n >= 32) ?? sizes[sizes.length - 1];
    return pick === undefined ? null : map[pick];
  };
  const act = m.action || m.browser_action || m.page_action;
  const di = act?.default_icon;
  if (typeof di === "string") return di;
  if (di && typeof di === "object") {
    const p = sizePick(di);
    if (p) return p;
  }
  if (m.icons && typeof m.icons === "object") {
    const p = sizePick(m.icons);
    if (p) return p;
  }
  return null;
}
const ICON_MIME = {
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".webp": "image/webp",
};
async function readIcon(ext) {
  try {
    const u = resolveExtUrl(ext, pickIconPath(ext.manifest));
    if (!u) return null;
    const file = path.join(ext.path, decodeURIComponent(u.pathname));
    const stat = await fs.stat(file);
    if (!stat.isFile() || stat.size > 262144) return null;
    const mime = ICON_MIME[path.extname(file).toLowerCase()];
    if (!mime) return null;
    const buf = await fs.readFile(file);
    return "data:" + mime + ";base64," + buf.toString("base64");
  } catch {
    return null;
  }
}
function review(m) {
  if (
    ![2, 3].includes(m.manifest_version) ||
    typeof m.name !== "string" ||
    !m.name.trim() ||
    typeof m.version !== "string"
  )
    throw Error("Manifesto inválido. Confira nome, versão e manifest_version.");
  const items = [
    m.permissions,
    m.optional_permissions,
    m.host_permissions,
    m.optional_host_permissions,
    ...(m.content_scripts || []).map((x) => x.matches),
  ]
    .flat()
    .filter((x) => typeof x === "string");
  return [...new Set(items)].join(", ") || "Nenhuma permissão listada";
}
function manager(win, available, tor, allowDev, notify) {
  const { BrowserWindow, ipcMain, dialog, session, Menu, app, screen } = require("electron");
  let dev,
    enabled = false,
    pending = false,
    epoch = 0;
  const windows = new Set();
  const icons = new Map();
  function closeWindows() {
    for (const w of windows) w.destroy();
    windows.clear();
  }
  async function reset() {
    epoch++;
    enabled = false;
    closeWindows();
    icons.clear();
    if (!dev) return;
    for (const e of dev.extensions.getAllExtensions())
      dev.extensions.removeExtension(e.id);
    await Promise.all([
      dev.clearStorageData(),
      dev.clearCache(),
      dev.clearAuthCache(),
      dev.closeAllConnections(),
    ]);
  }
  function bundledDir() {
    return app.isPackaged
      ? path.join(process.resourcesPath, "bundled-extensions")
      : path.join(__dirname, "bundled-extensions");
  }
  async function loadBundled() {
    const base = bundledDir();
    let names;
    try {
      names = await fs.readdir(base);
    } catch {
      return { loaded: 0, failed: [] };
    }
    const api = dev.extensions;
    let loaded = 0;
    const failed = [];
    for (const name of names.sort()) {
      const folder = path.join(base, name);
      try {
        const stat = await fs.stat(folder);
        if (!stat.isDirectory()) continue;
        await fs.access(path.join(folder, "manifest.json"));
        if (api.getAllExtensions().some((e) => e.path === folder)) continue;
        const e = await api.loadExtension(folder, { allowFileAccess: false });
        icons.set(e.id, await readIcon(e));
        loaded++;
      } catch {
        failed.push(name);
      }
    }
    return { loaded, failed };
  }
  function toolbar() {
    if (!enabled || !dev) return [];
    return dev.extensions.getAllExtensions().map((e) => ({
      id: e.id,
      name: e.name,
      icon: icons.get(e.id) || null,
      popup: !!localPage(e, "popup"),
    }));
  }
  function state(message = "") {
    return {
      enabled,
      message,
      items: enabled
        ? dev.extensions.getAllExtensions().map((e) => ({
            id: e.id,
            name: e.name,
            version: e.version,
            permissions: review(e.manifest),
            popup: !!localPage(e, "popup"),
            options: !!localPage(e, "options"),
          }))
        : [],
    };
  }
  function launch(url, ext, anchor) {
    const docked = !!(
      ext &&
      anchor &&
      Number.isFinite(anchor.x) &&
      Number.isFinite(anchor.y)
    );
    const width = docked ? 380 : ext ? 480 : 1080;
    const height = docked ? 560 : ext ? 620 : 750;
    const opts = {
      width,
      height,
      title: "Ave · Desenvolvimento",
      frame: !docked,
      resizable: !docked,
      movable: !docked,
      minimizable: !docked,
      maximizable: !docked,
      skipTaskbar: docked,
      show: !docked,
      webPreferences: {
        session: dev,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        disableDialogs: true,
      },
    };
    if (docked) {
      const display = screen.getDisplayNearestPoint({
        x: anchor.x,
        y: anchor.y,
      });
      const area = display.workArea;
      opts.x = Math.round(
        Math.min(Math.max(anchor.x - width, area.x), area.x + area.width - width),
      );
      opts.y = Math.round(
        Math.min(anchor.y, area.y + area.height - height),
      );
    }
    const w = new BrowserWindow(opts);
    windows.add(w);
    w.once("closed", () => windows.delete(w));
    const wc = w.webContents;
    wc.setWindowOpenHandler(() => ({ action: "deny" }));
    for (const name of ["will-navigate", "will-redirect"])
      wc.on(name, (event, target) => {
        if (
          ext
            ? !target.startsWith("chrome-extension://" + ext.id + "/")
            : !web(target)
        )
          event.preventDefault();
      });
    w.on("page-title-updated", (e) => e.preventDefault());
    if (docked) {
      w.once("ready-to-show", () => w.show());
      w.on("blur", () => {
        if (!w.webContents.isDevToolsOpened()) w.close();
      });
    } else {
      wc.on("did-navigate", (_, target) =>
        w.setTitle(
          "DEV · Perfil em disco · " + (ext ? ext.name : new URL(target).origin),
        ),
      );
      w.setMenu(
        Menu.buildFromTemplate([
          {
            label: "Desenvolvimento",
            submenu: [
              { label: "Recarregar", role: "reload" },
              { label: "Ferramentas do desenvolvedor", role: "toggleDevTools" },
              { label: "Fechar", role: "close" },
            ],
          },
          {
            label: "Editar",
            submenu: [
              { role: "cut" },
              { role: "copy" },
              { role: "paste" },
              { role: "selectAll" },
            ],
          },
          ...dev.extensions
            .getAllExtensions()
            .filter((e) => localPage(e, "popup"))
            .map((e) => ({
              label: e.name,
              click: () => launch(localPage(e, "popup"), e),
            })),
        ]),
      );
    }
    wc.loadURL(url).catch(() => {
      if (!w.isDestroyed()) w.setTitle("DEV · Falha ao abrir a página");
    });
  }
  ipcMain.handle("extensions", async (event, op, value) => {
    if (
      event.sender !== win.webContents ||
      event.senderFrame !== win.webContents.mainFrame ||
      !available()
    )
      throw Error("Indisponível");
    if (op === "list") return state();
    if (pending) return state("Aguarde a operação atual.");
    pending = true;
    const token = epoch;
    const valid = () => token === epoch && available();
    try {
      if (op === "disable") {
        await reset();
        notify?.();
        return state(
          "Modo desativado. Janelas fechadas e extensões descarregadas.",
        );
      }
      if (op === "enable") {
        if (!allowDev()) return state("Extensões disponíveis apenas no perfil Padrão sem --tor.");
        if (tor())
          return state(
            "Reabra sem --tor para usar o perfil de desenvolvimento.",
          );
        if (!enabled) {
          if (!dev) {
            dev = session.fromPartition("persist:ave-dev", { cache: false });
            dev.setPermissionRequestHandler((wc, p, cb) => cb(false));
            dev.setPermissionCheckHandler(() => false);
            dev.on("will-download", (e) => e.preventDefault());
          }
          await dev.clearStorageData();
          if (valid()) enabled = true;
        }
        if (!valid() || !enabled) return state();
        const { loaded, failed } = await loadBundled();
        if (!valid()) return state();
        let note = loaded
          ? loaded +
            (loaded === 1
              ? " extensão do AveBrowser carregada."
              : " extensões do AveBrowser carregadas.") +
            " Abra uma janela DEV para testar."
          : "Modo desenvolvedor ativo.";
        if (failed.length)
          note += " Falharam: " + failed.join(", ") + ".";
        notify?.();
        return state(note);
      }
      if (!enabled) return state("Ative o modo desenvolvedor.");
      if (op === "test") {
        if (!web(value) || value.length > 4096)
          return state(
            "Informe um endereço completo HTTP ou HTTPS sem credenciais.",
          );
        launch(value);
        return state("Página aberta no perfil de desenvolvimento.");
      }
      const extId = value && typeof value === "object" ? value.id : value;
      const api = dev.extensions,
        ext = api.getAllExtensions().find((e) => e.id === extId);
      if (op !== "load" && !ext) return state("Extensão não encontrada.");
      if (op === "remove") {
        closeWindows();
        api.removeExtension(ext.id);
        icons.delete(ext.id);
        notify?.();
        return state("Extensão removida. A pasta original foi preservada.");
      }
      if (["popup", "options"].includes(op)) {
        const url = localPage(ext, op);
        const anchor =
          op === "popup" && value && typeof value === "object"
            ? { x: value.x, y: value.y }
            : null;
        if (url) launch(url, ext, anchor);
        return state();
      }
      if (!["load", "reload"].includes(op)) return state();
      let folder = ext?.path;
      if (op === "load") {
        const result = await dialog.showOpenDialog(win, {
          title: "Selecione a pasta que contém manifest.json",
          properties: ["openDirectory"],
        });
        if (result.canceled || !valid()) return state();
        folder = result.filePaths[0];
        if (api.getAllExtensions().some((e) => e.path === folder))
          return state("Pasta já carregada. Use Recarregar.");
      }
      const file = path.join(folder, "manifest.json");
      const stat = await fs.lstat(file);
      if (!stat.isFile() || stat.size > 1048576)
        return state("Use um manifest.json regular de até 1 MiB.");
      const raw = await fs.readFile(file, "utf8");
      const manifest = JSON.parse(raw.replace(/^\uFEFF/, ""));
      const permissions = review(manifest);
      if (!valid()) return state();
      const { response } = await dialog.showMessageBox(win, {
        type: "warning",
        message: "Carregar código externo neste perfil?",
        detail:
          manifest.name +
          " · " +
          manifest.version +
          "\n" +
          folder +
          "\n\nPermissões e sites declarados\n" +
          permissions +
          "\n\nUse somente código confiável. A extensão pode ler ou alterar páginas de teste e enviar informações pela rede.",
        buttons: ["Cancelar", "Carregar"],
        cancelId: 0,
        defaultId: 0,
      });
      if (!response || !valid()) return state("Operação cancelada.");
      if (raw !== (await fs.readFile(file, "utf8")) || !valid())
        return state("Manifesto alterado. Selecione novamente.");
      if (ext) {
        closeWindows();
        api.removeExtension(ext.id);
        icons.delete(ext.id);
      }
      const loaded = await api.loadExtension(folder, {
        allowFileAccess: false,
      });
      if (token !== epoch) {
        api.removeExtension(loaded.id);
        return state();
      }
      icons.set(loaded.id, await readIcon(loaded));
      notify?.();
      return state("Extensão carregada. Abra uma nova janela de teste.");
    } catch (e) {
      return state(
        e.code === "ENOENT"
          ? "Não encontrei manifest.json. Escolha a pasta que contém esse arquivo."
          : e instanceof SyntaxError
            ? "JSON inválido no manifesto."
            : String(e.message).slice(0, 350),
      );
    } finally {
      pending = false;
    }
  });
  return { reset, toolbar };
}
module.exports = { manager, review, localPage };
