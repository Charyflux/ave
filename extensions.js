const fs = require("node:fs/promises"),
  path = require("node:path"),
  { web } = require("./policy");

function localPage(ext, key) {
  const m = ext.manifest;
  const file =
    key === "popup"
      ? (m.action || m.browser_action || m.page_action)?.default_popup
      : m.options_ui?.page || m.options_page;
  if (!file || typeof file !== "string") return null;
  try {
    const u = new URL(file, "chrome-extension://" + ext.id + "/");
    if (
      u.protocol === "chrome-extension:" &&
      u.hostname === ext.id &&
      !u.username &&
      !u.password
    )
      return u.href;
  } catch {}
  return null;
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
function manager(win, available, tor, allowDev) {
  const { BrowserWindow, ipcMain, dialog, session, Menu, app } = require("electron");
  let dev,
    enabled = false,
    pending = false,
    epoch = 0;
  const windows = new Set();
  function closeWindows() {
    for (const w of windows) w.destroy();
    windows.clear();
  }
  async function reset() {
    epoch++;
    enabled = false;
    closeWindows();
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
        await api.loadExtension(folder, { allowFileAccess: false });
        loaded++;
      } catch {
        failed.push(name);
      }
    }
    return { loaded, failed };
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
  function launch(url, ext) {
    const w = new BrowserWindow({
      width: ext ? 480 : 1080,
      height: ext ? 620 : 750,
      title: "Ave · Desenvolvimento",
      webPreferences: {
        session: dev,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        disableDialogs: true,
      },
    });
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
      const api = dev.extensions,
        ext = api.getAllExtensions().find((e) => e.id === value);
      if (op !== "load" && !ext) return state("Extensão não encontrada.");
      if (op === "remove") {
        closeWindows();
        api.removeExtension(ext.id);
        return state("Extensão removida. A pasta original foi preservada.");
      }
      if (["popup", "options"].includes(op)) {
        const url = localPage(ext, op);
        if (url) launch(url, ext);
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
      }
      const loaded = await api.loadExtension(folder, {
        allowFileAccess: false,
      });
      if (token !== epoch) {
        api.removeExtension(loaded.id);
        return state();
      }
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
  return { reset };
}
module.exports = { manager, review, localPage };
