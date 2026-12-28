const $ = (s) => document.querySelector(s);
const input = $("input");
let last = "",
  active,
  tabKey;
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-a]");
  if (b) ave.send(b.dataset.a, b.dataset.id ? Number(b.dataset.id) : undefined);
});
$("form").onsubmit = (e) => {
  e.preventDefault();
  if (input.value.trim()) {
    ave.send("go", input.value);
    input.blur();
  }
};
input.onkeydown = (e) => {
  if (e.key === "Escape") {
    input.value = last;
    input.select();
  }
};
const panel = $("dialog"),
  warning = $("#warning"),
  renew = $("#renew");
panel.oncancel = (e) => {
  e.preventDefault();
  ave.send("dismiss");
};
renew.onclick = () => {
  if (warning.hidden) {
    warning.hidden = false;
    renew.textContent = "Fechar abas e limpar";
    $("#done").textContent = "Cancelar";
    $("#done").focus();
  } else ave.send("renew");
};
for (const button of document.querySelectorAll("[data-profile]"))
  button.onclick = () => ave.send("profile", button.dataset.profile);
$("#routeMode").onclick = () => ave.send("routeMode", !window.__lastState?.tor);
$("#checkRoute").onclick = () => ave.send("checkRoute");
async function privacyAction(op, status, password) {
  const box = $(status);
  box.textContent = "Aguarde…";
  try {
    const result = await ave.privacy(op, password);
    box.textContent = result.message;
    box.dataset.state = result.ok ? "checked" : "warning";
  } catch { box.textContent = "Operação indisponível."; box.dataset.state = "warning"; }
}
$("#importCves").onclick = () => privacyAction("importCves", "#offlineMessage");
$("#clearCves").onclick = () => privacyAction("clearCves", "#offlineMessage");
function vaultAction(op) {
  const password = $("#vaultPassword").value;
  $("#vaultPassword").value = "";
  return privacyAction(op, "#vaultMessage", password);
}
$("#vaultEncrypt").onclick = () => vaultAction("encrypt");
$("#vaultDecrypt").onclick = () => vaultAction("decrypt");
$("#saveRules").onclick = () => ave.send("rules", $("#extraRules").value);
const permission = $("#permission");
permission.onclick = () => ave.send("permission", permission.dataset.origin);
$("#idle").onchange = (e) =>
  ave.send("settings", { minutes: Number(e.target.value) });
$("#keep").onchange = (e) =>
  ave.send("settings", { history: e.target.checked });
$("#clean").onchange = (e) => ave.send("settings", { clean: e.target.checked });
function listRows(id, data, empty, action) {
  const el = $(id),
    key = JSON.stringify(data);
  if (el.dataset.key === key) return;
  el.dataset.key = key;
  el.replaceChildren();
  if (!data.length) el.textContent = empty;
  for (const [name, value] of data) {
    const row = document.createElement("div"),
      label = document.createElement("span"),
      end = document.createElement(action ? "button" : "strong");
    label.textContent = name;
    end.textContent = value;
    if (action) end.onclick = () => ave.send(action, name);
    row.append(label, end);
    el.append(row);
  }
}
panel.addEventListener("close", () => {
  for (const id of ["#rules", "#sites"]) {
    $(id).replaceChildren();
    delete $(id).dataset.key;
  }
  $("#extraRules").value = "";
  $("#vaultPassword").value = "";
  $("#vaultMessage").textContent = "";
  $("#offlineMessage").textContent = "";
  $("#origin").textContent = "";
  delete permission.dataset.origin;
});
ave.listen((s) => {
  window.__lastState = s;
  const badge = $("#desk");
  badge.dataset.level = s.scope.level;
  badge.textContent = "◈ " + s.scope.label;
  badge.title = "AveWorkspace (Ctrl+Shift+K) · " + s.scope.tip;
  const labels = {
    gray: "Sem análise",
    green: "Nenhum sinal detectado",
    yellow: "Atenção",
    red: "Risco elevado",
  };
  const icon = $("[data-a=risk]");
  icon.dataset.level = s.risk.level;
  icon.title = "Proteção · " + labels[s.risk.level];
  icon.setAttribute("aria-label", icon.title);
  $("#status").textContent = labels[s.risk.level];
  $("#hostname").textContent = s.risk.host;
  $("#reasons").textContent =
    s.risk.flags.join(" ") || "As verificações locais são limitadas.";
  const secretBtn = $("#secretBtn");
  secretBtn.dataset.level = s.secrets.level;
  secretBtn.hidden = s.settings.profile !== "standard" || s.tor;
  $("#secretCount").textContent = s.secrets.count || "";
  const secretDot = $("#secretDot");
  secretDot.hidden = !(s.secrets.count > 0);
  secretDot.dataset.level = s.secrets.level;
  secretBtn.title = s.secrets.count
    ? `SecretLens — ${s.secrets.count} secret(s) detectados (${s.secrets.critical} críticos, ${s.secrets.high} altos)`
    : "SecretLens — nenhum secret detectado";
  const cveBtn = $("#cveBtn");
  const standardProfile = s.privacy.cveAvailable && !s.privacy.hardened;
  cveBtn.dataset.level = s.cves.level;
  cveBtn.hidden = !standardProfile;
  $("#cveCount").textContent = s.cves.count || "";
  const cveDot = $("#cveDot");
  cveDot.hidden = !(standardProfile && s.cves.count > 0);
  cveDot.dataset.level = s.cves.level === "red" ? "red" : "yellow";
  cveBtn.title = standardProfile
    ? (s.cves.count
      ? `CVE Scanner — ${s.cves.count} CVE(s) (${s.cves.critical} críticas, ${s.cves.high} altas)`
      : "CVE Scanner — nenhuma correspondência retornada")
    : "CVE Scanner — consulta indisponível neste perfil";
  const linkBtn = $("#linkBtn");
  linkBtn.dataset.level = s.links.all > 0 ? "yellow" : "gray";
  linkBtn.hidden = s.privacy.hardened;
  $("#linkCount").textContent = s.links.count || "";
  const linkDot = $("#linkDot");
  linkDot.hidden = !(s.links.all > 0);
  linkDot.dataset.level = "yellow";
  linkBtn.title = s.links.all
    ? `Link Grabber — ${s.links.count} link(s) extraído(s) de ${s.links.all} total`
    : "Link Grabber — abra uma página para extrair links";
  const scraperBtn = $("#scraperBtn");
  scraperBtn.disabled = !s.scraperEnabled || !s.url || !!s.error;
  scraperBtn.title = !s.scraperEnabled ? "Ave Data Scraper — indisponível neste perfil" : "Ave Data Scraper — recolher dados da página";
  const vulnBtn = $("#vulnBtn");
  vulnBtn.dataset.level = s.vuln.score > 30 ? "red" : s.vuln.score > 5 ? "yellow" : "green";
  vulnBtn.hidden = s.privacy.hardened;
  $("#vulnCount").textContent = s.vuln.score || "";
  const vulnDot = $("#vulnDot");
  vulnDot.hidden = !(s.vuln.score > 0);
  vulnDot.dataset.level = vulnBtn.dataset.level === "green" ? "yellow" : vulnBtn.dataset.level;
  vulnBtn.title = s.vuln.score
    ? `Vuln Scanner — score de risco ${s.vuln.score} (${s.vuln.secrets.length} secrets, ${s.vuln.eol.length} EOL, ${s.vuln.headerIssues.length} headers)`
    : "Vuln Scanner — análise defensiva profunda";
  renderExtBar(s.extensionsBar || []);
  const strict = ["strict", "amnesic"].includes(s.settings.profile) || s.tor;
  input.placeholder = strict ? "Digite o endereço do site" : "Pesquisar no DuckDuckGo ou digitar endereço";
  badge.disabled = s.privacy.hardened || s.tor;
  $("#appMenuBtn").disabled = !!(s.busy || s.panel || s.privacy.operation);
  $("[data-a=star]").disabled = s.privacy.hardened;
  $("#rep").disabled = !s.risk.host || strict;
  $("#rep").title = strict ? "Consulta desativada no perfil Restrito" : "";
  $("#rep").onclick = () => ave.send("reputation", s.risk.host);
  for (const id of ["risk", "info", "extensions", "secrets", "cves", "links", "vuln", "scraper"]) {
    const d = $("#" + id);
    if (s.panel === id && !d.open) {
      d.oncancel = panel.oncancel;
      d.showModal();
      if (id === "extensions") manageExt("list");
      if (id === "secrets") renderSecrets(s.secrets);
      if (id === "cves") renderCves({ ...s.cves, recentCves: s.recentCves || [], phpCves: s.phpCves || [] });
      if (id === "links") renderLinks(s.links);
      if (id === "vuln") renderVuln(s.vuln);
      d.scrollTop = 0;
    }
    if (s.panel !== id && d.open) {
      if (id === "extensions") {
        $("#testForm").reset();
        $("#extRows").replaceChildren();
        $("#extMessage").textContent = "";
        $("#devPanel").hidden = true;
      }
      d.close();
      for (const section of d.querySelectorAll("details")) section.open = false;
    }
  }
  const notice = s.idleError
    ? "Temporizador indisponível"
    : s.warningSeconds
      ? "Limpeza em " + s.warningSeconds + " s · mova o mouse para adiar"
      : "";
  $("#timerNotice").textContent =
    notice ||
    (s.settings.minutes
      ? "Limpeza automática após " + s.settings.minutes + " min de inatividade."
      : "");
  $("#mode").classList.toggle("attention", !!notice);
  if (s.panel === "privacy") {
    for (const b of document.querySelectorAll("[data-profile]")) {
      b.setAttribute("aria-pressed", String(b.dataset.profile === s.settings.profile));
      b.disabled = s.busy || s.privacy.operation;
    }
    $("#profileNote").textContent = {
      standard: "Permissões por site · Serviços externos disponíveis",
      private: "Localização bloqueada · Consultas externas com confirmação",
      strict: "Câmera, microfone e localização bloqueados · Consultas externas desativadas",
      amnesic: "Sessões independentes por aba · JavaScript e WebGL desativados · Downloads bloqueados",
    }[s.settings.profile];
    $("#ruleStatus").textContent = s.builtInCount + " regras internas · " +
      s.localRules.length + " extras ativas";
    if (!panel.open) $("#extraRules").value = s.localRules.join("\n");
    $("#keep").disabled = $("#clean").disabled = strict;
    $("#idle").value = String(s.settings.minutes);
    $("#keep").checked = s.settings.history;
    $("#clean").checked = s.settings.clean;
    listRows("#rules", s.report, "Nenhuma requisição bloqueada nesta sessão.");
    listRows(
      "#sites",
      s.exceptions.map((key) => [key, "Bloquear"]),
      "Nenhuma exceção nesta sessão.",
      "revoke",
    );
  }

  if (s.panel === "privacy") {
    $("#blocked").textContent = s.count;
    for (const key of ["denied", "visits", "saved", "filtered", "cleaned"])
      $("#" + key).textContent = s[key];
    permission.dataset.origin = s.site;
    permission.disabled = strict || s.busy || !s.site.startsWith("https://");
    $("#origin").textContent = strict ? "Permissões bloqueadas pelo perfil Restrito." : permission.disabled
      ? "Abra uma página HTTPS para configurar."
      : s.site;
    permission.textContent = s.asking
      ? "Perguntar · mudar para bloquear"
      : "Bloqueado · mudar para perguntar";
    const p = s.privacy;
    $("#privacyNetwork").textContent = s.tor ? "SOCKS5 obrigatório" : "Rede do sistema";
    $("#privacyNetworkHint").textContent = p.networkBlocked + " pedido(s) bloqueado(s) pela política";
    $("#privacyIsolation").textContent = p.isolated ? "Por aba" : "Por sessão";
    $("#privacyFingerprint").textContent = p.hardened ? "JavaScript e WebGL desligados" : "Proteção limitada";
    $("#privacyWebrtc").textContent = p.webrtc === "disable_non_proxied_udp" ? "WebRTC: UDP fora do proxy restringido" : "WebRTC: política padrão";
    $("#privacyCve").textContent = p.offlineLoaded ? "Base local" : p.onlineCves ? "NVD via sessão" : "Externa desativada";
    $("#privacyCveHint").textContent = p.offlineLoaded ? p.offlineCount + " CVEs com CPE exato" : p.onlineCves ? "Consultas automáticas sem cookies" : "Importação local opcional";
    $("#route").textContent = s.tor ? "127.0.0.1:9050 · sem alternativa direta configurada" : "Proxy obrigatório desligado";
    $("#routeBadge").textContent = p.ready ? (s.tor ? "Configurado" : "Sistema") : "Rede indisponível";
    $("#routeBadge").dataset.state = p.ready ? "checked" : "warning";
    $("#routeReport").textContent = p.report.message;
    $("#routeReport").dataset.state = p.report.status;
    $("#routeMode").textContent = s.tor ? "Voltar à rede do sistema" : "Exigir proxy local";
    for (const id of ["routeMode", "checkRoute", "importCves", "clearCves", "vaultEncrypt", "vaultDecrypt"])
      $("#" + id).disabled = s.busy || p.operation || (id === "clearCves" && !p.offlineLoaded);
    $("#vaultPassword").disabled = s.busy || p.operation;
    if (!panel.open) {
      for (const d of panel.querySelectorAll("details")) d.open = false;
      warning.hidden = true;
      renew.textContent = "Nova sessão";
      $("#done").textContent = "Voltar";
      panel.showModal();
    }
    renew.disabled = $("#done").disabled = s.busy || s.privacy.operation;
  } else if (panel.open) panel.close();
  if (s.panel === "cves" && $("#cves").open) renderCves({ ...s.cves, recentCves: s.recentCves || [], phpCves: s.phpCves || [] });
  const key = JSON.stringify([s.id, s.tabs]);
  if (key !== tabKey) {
    tabKey = key;
    $("#tabs").replaceChildren(
      ...s.tabs.map((t) => {
        const el = document.createElement("article");
        if (t.id === s.id) el.className = "active";
        for (const a of ["select", "close"]) {
          const b = document.createElement("button");
          b.textContent = a === "close" ? "×" : t.title;
          b.title = a === "close" ? "Fechar aba" : t.title;
          b.dataset.a = a;
          b.dataset.id = t.id;
          el.append(b);
        }
        return el;
      }),
    );
    $("article.active")?.scrollIntoView({
      block: "nearest",
      inline: "nearest",
    });
  }
  if (
    last !== s.url ||
    active !== s.id ||
    s.focus ||
    document.activeElement !== input
  )
    input.value = s.url;
  active = s.id;
  last = s.url;
  if (s.focus) {
    input.focus();
    input.select();
  }
  for (const a of ["back", "forward"]) $("[data-a=" + a + "]").disabled = !s[a];
  $("[data-a=star]").textContent = s.star ? "★" : "☆";
  $("#mode").textContent =
    notice ||
    s.profile.label + (s.tor ? " · Proxy exigido" : " · Rede do sistema");
  $("#shield").textContent = "Privacidade · " + s.count + " bloqueios";
  $("main").hidden = Boolean(s.url && !s.error);
  const message = s.error || "Navegação temporária com controlo explícito de privacidade.";
  if ($("#message").textContent !== message)
    $("#message").textContent = message;
});
let extBarKey = "";
function renderExtBar(list) {
  const bar = $("#extBar");
  const key = list
    .map((e) => e.id + ":" + (e.icon ? "1" : "0") + ":" + (e.alert || ""))
    .join(",");
  if (key === extBarKey) return;
  extBarKey = key;
  bar.replaceChildren();
  for (const e of list) {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("aria-label", e.name);
    if (e.icon) {
      const img = document.createElement("img");
      img.src = e.icon;
      img.alt = "";
      b.append(img);
    } else {
      const fb = document.createElement("span");
      fb.className = "extFallback";
      fb.textContent = (e.name || "?").trim().slice(0, 1);
      b.append(fb);
    }
    if (e.alert) {
      const badge = document.createElement("span");
      badge.className = "extAlert";
      badge.textContent = e.alert.slice(0, 4);
      b.append(badge);
      b.title = e.name + " — " + e.alert + " encontrado(s)";
    } else {
      b.title = e.name;
    }
    if (e.popup) {
      b.onclick = () => {
        const rect = b.getBoundingClientRect();
        ave.extensions("popup", {
          id: e.id,
          x: Math.round(window.screenX + rect.right),
          y: Math.round(window.screenY + rect.bottom + 4),
        });
      };
    } else {
      b.disabled = true;
      b.title = (e.alert ? b.title : e.name) + " — sem popup próprio";
    }
    bar.append(b);
  }
}
async function manageExt(op, value) {
  const box = $("#extensions");
  $("#extMessage").textContent =
    op === "enable" ? "Preparando perfil de desenvolvimento…" : "Aguarde…";
  const buttons = () => box.querySelectorAll("button,input");
  buttons().forEach((b) => (b.disabled = true));
  try {
    const data = await ave.extensions(op, value);
    if (!box.open) return;
    $("#devMode").checked = data.enabled;
    $("#devPanel").hidden = !data.enabled;
    $("#extMessage").textContent = data.message;
    const list = $("#extRows");
    list.replaceChildren();
    if (!data.items.length) list.textContent = "Nenhuma extensão carregada.";
    for (const e of data.items) {
      const row = document.createElement("div"),
        title = document.createElement("strong"),
        id = document.createElement("small");
      title.textContent =
        e.name + " · " + e.version + (e.source === "bundled" ? " · AveBrowser" : " · manual");
      id.textContent = e.id + " · Permissões declaradas e opcionais — " + e.permissions;
      row.append(title, id);
      const actions =
        e.source === "bundled"
          ? [
              ["popup", "Abrir popup"],
              ["options", "Opções"],
            ]
          : [
              ["popup", "Abrir popup"],
              ["options", "Opções"],
              ["reload", "Recarregar"],
              ["remove", "Remover"],
            ];
      for (const [key, label] of actions) {
        if (e[key] === false) continue;
        const b = document.createElement("button");
        b.textContent = label;
        b.onclick = () => manageExt(key, e.id);
        row.append(b);
      }
      list.append(row);
    }
  } catch {
    $("#extMessage").textContent = "Operação indisponível. Reabra o painel.";
  } finally {
    buttons().forEach((b) => (b.disabled = false));
  }
}
$("#devMode").onchange = (e) =>
  manageExt(e.target.checked ? "enable" : "disable");
$("#loadExt").onclick = () => manageExt("load");
$("#testForm").onsubmit = (e) => {
  e.preventDefault();
  manageExt("test", $("#testAddress").value.trim());
function renderAutoStatus() {
  const auto = window.__lastState?.autoStats;
  if (!auto) return null;
  const status = auto.status || "idle";
  const reason = auto.lastReason || "";
  const lastScan = auto.finishedAt ? new Date(auto.finishedAt).toLocaleTimeString("pt-BR") : "";
  const secondsAgo = auto.finishedAt ? Math.round((Date.now() - auto.finishedAt) / 1000) : null;
  const stats = [
    auto.linksCount !== undefined && `Link ${auto.linksCount}`,
    auto.cveCount !== undefined && `CVE ${auto.cveCount}`,
    auto.vulnScore !== undefined && `Vuln ${auto.vulnScore}`,
    auto.secretsCount !== undefined && `Secrets ${auto.secretsCount}`,
  ].filter(Boolean).join(", ");
  const color = {
    scanning: "#f39c12",
    queued: "#3498db",
    idle: "#2ecc71",
  }[status] || "#95a5a6";
  const statusMap = {
    scanning: "Varrendo",
    queued: "Na fila",
    idle: "Ocioso",
  };
  const box = document.createElement("div");
  box.style.cssText = "background:#1c1530;padding:10px 12px;border-radius:8px;margin:12px 0;font-size:12px;line-height:1.4;border-left:3px solid " + color;
  box.innerHTML = `
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span style="color:${color};font-weight:600">🤖 <strong>Auto‑Scan:</strong> ${statusMap[status] || status}</span>
      <small style="color:#aaa5c0;margin-left:auto">${stats}</small>
    </div>
    ${lastScan ? `<div style="font-size:11px;color:#b1a2d9;margin-top:4px;">Último scan: ${lastScan} (há ${secondsAgo}s)</div>` : ""}
    ${reason ? `<div style="font-size:11px;color:#aaa5c0;margin-top:2px;">Motivo: ${reason}</div>` : ""}
  `;
  return box;
}
};
function renderSecrets(secrets) {
  const stats = $("#secStats");
  const rows = $("#secRows");
  stats.replaceChildren();
  rows.replaceChildren();
  const autoBox = renderAutoStatus();
  if (autoBox) stats.append(autoBox);
  if (!secrets.count) {
    rows.textContent = "Nenhum secret detectado nesta página.";
    return;
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of secrets.items) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const colors = { critical: "#ff7675", high: "#fab1a0", medium: "#ffeaa7", low: "#74b9ff", info: "#b2bec3" };
  for (const [sev, n] of Object.entries(counts)) {
    if (!n) continue;
    const box = document.createElement("div");
    box.innerHTML = `<strong style="color:${colors[sev]}">${n}</strong> ${sev}`;
    stats.append(box);
  }
  stats.style.cssText = "display:flex;gap:16px;margin:12px 0;font-size:13px";
  for (const f of secrets.items) {
    const row = document.createElement("div");
    row.style.cssText = "background:#211c32;padding:12px;border-radius:12px;margin:8px 0;border-left:4px solid " + f.color;
    row.innerHTML = `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"><span style="font-size:10px;text-transform:uppercase;font-weight:700;color:${f.color};border:1px solid ${f.color};padding:2px 6px;border-radius:6px">${f.severity}</span><strong>${escapeHtml(f.name)}</strong><small style="color:#b1a2d9">${escapeHtml(f.category)}</small></div><code style="display:block;margin:8px 0;font-size:12px;word-break:break-all;color:#dfe6e9">${escapeHtml(f.redacted)}</code><p style="font-size:12px;color:#b1a2d9;margin:0">${escapeHtml(f.tip)}</p><p style="font-size:11px;color:#636e72;margin:6px 0 0">origem: ${escapeHtml(f.source)}</p>`;
    rows.append(row);
  }
}
let cveActiveTab = "page";
function renderCves(cves) {
  const stats = $("#cveStats");
  const techs = $("#cveTechs");
  const rows = $("#cveRows");
  const feed = $("#cveFeed");
  stats.replaceChildren();
  techs.replaceChildren();
  rows.replaceChildren();
  feed.replaceChildren();
  for (const tab of document.querySelectorAll(".cveTab")) {
    tab.classList.toggle("active", tab.dataset.tab === cveActiveTab);
    tab.onclick = () => {
      cveActiveTab = tab.dataset.tab;
      const s = JSON.parse(JSON.stringify(window.__lastState || {}));
      renderCves({
        ...s.cves,
        recentCves: s.recentCves || [],
        phpCves: s.phpCves || [],
      });
    };
  }
  if (cveActiveTab === "page") {
    feed.hidden = true;
    stats.hidden = false;
    techs.hidden = false;
    rows.hidden = false;
    renderPageCves(cves, stats, techs, rows);
  } else if (cveActiveTab === "php") {
    stats.hidden = true;
    techs.hidden = true;
    rows.hidden = true;
    feed.hidden = false;
    renderCveFeed(feed, cves.phpCves || [], "Feed PHP — CVEs críticas recentes publicadas no NVD");
  } else if (cveActiveTab === "recent") {
    stats.hidden = true;
    techs.hidden = true;
    rows.hidden = true;
    feed.hidden = false;
    renderCveFeed(feed, cves.recentCves || [], "Feed global — Últimas CVEs críticas publicadas no NVD (30 dias)");
  }
}
function renderPageCves(cves, stats, techs, rows) {
  const colors = { critical: "#ff7675", high: "#fab1a0", medium: "#fdcb6e", low: "#74b9ff", unknown: "#b2bec3" };

  // Status automático
  const autoBox = renderAutoStatus();
  if (autoBox) stats.append(autoBox);

  // Estatísticas no topo
  if (cves.count) {
    const box = document.createElement("div");
    box.style.cssText = "display:flex;gap:16px;margin:12px 0;font-size:13px;flex-wrap:wrap";
    box.innerHTML = `<div><strong style="color:${colors[cves.level] || '#dfe6e9'}">${cves.count}</strong> CVE(s) encontrada(s)</div><div><strong style="color:#ff7675">${cves.critical}</strong> crítica(s)</div><div><strong style="color:#fab1a0">${cves.high}</strong> alta(s)</div>`;
    stats.append(box);
  }

  // Tecnologias detectadas (sempre mostra mesmo se count = 0)
  if (cves.technologies?.length) {
    const tdiv = document.createElement("div");
    tdiv.style.cssText = "background:#211c32;padding:10px 12px;border-radius:10px;margin:10px 0;font-size:12px;line-height:1.6";
    const techList = cves.technologies.map((t) => {
      const ver = t.version === "unknown" ? "<em style=\"color:#b1a2d9\">(versão desconhecida)</em>" : `<code style=\"background:#1c1530;padding:1px 6px;border-radius:4px\">${escapeHtml(t.version)}</code>`;
      return `<span style="display:inline-block;margin:2px 6px 2px 0"><strong style="color:#ffebc5">${escapeHtml(t.name)}</strong> ${ver}</span>`;
    }).join("");
    tdiv.innerHTML = `<strong style="color:#aaa5c0;display:block;margin-bottom:6px">🔍 Tecnologias analisadas (${cves.technologies.length}):</strong>${techList}`;
    techs.append(tdiv);
  }

  if (!cves.count) {
    const empty = document.createElement("div");
    empty.style.cssText = "color:#b1a2d9;font-size:13px;padding:20px 0;text-align:center;line-height:1.6";
    if (!cves.technologies?.length) {
      empty.innerHTML = "ⓘ Nenhuma tecnologia detectada nesta página.<br><small>Abra um site que use frameworks como jQuery, WordPress, React, PHP, etc. para detecção.</small>";
    } else {
      empty.innerHTML = `Nenhuma correspondência exata retornada para as ${cves.technologies.length} tecnologia(s) detetada(s).<br><small>A consulta pode estar incompleta ou indisponível. Isto não confirma que o site esteja seguro.</small>`;
    }
    rows.append(empty);
    return;
  }

  for (const g of cves.grouped || []) {
    const group = document.createElement("div");
    group.style.cssText = "margin:14px 0;padding:12px;background:#1c1530;border-radius:10px;border-left:3px solid #5b3aa0";
    const verLabel = g.version === "unknown" ? "<em style=\"color:#b1a2d9\">versão desconhecida</em>" : `v${escapeHtml(g.version)}`;
    group.innerHTML = `<div style="font-weight:700;font-size:14px;color:#ffebc5;margin-bottom:8px">📦 ${escapeHtml(g.name)} ${verLabel} <span style="color:#b1a2d9;font-weight:400;font-size:12px">· ${g.cves.length} CVE(s) afetam esta versão</span></div>`;
    for (const c of g.cves) {
      const row = document.createElement("div");
      row.style.cssText = "background:#211c32;padding:10px 12px;border-radius:8px;margin:6px 0;border-left:3px solid " + (colors[c.severity] || "#dfe6e9");
      const dateStr = c.published ? new Date(c.published).toLocaleDateString("pt-BR") : "";
      row.innerHTML = `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"><span style="font-size:10px;text-transform:uppercase;font-weight:700;color:${colors[c.severity] || '#dfe6e9'};border:1px solid ${colors[c.severity] || '#dfe6e9'};padding:2px 6px;border-radius:6px">${escapeHtml(c.severity)} ${c.score ? c.score.toFixed(1) : ""}</span><strong style="color:#ffebc5">${escapeHtml(c.id)}</strong><span style="color:#636e72;font-size:11px;margin-left:auto">${escapeHtml(dateStr)}</span></div><p style="font-size:12px;color:#b1a2d9;margin:8px 0 0;line-height:1.4">${escapeHtml(c.description)}</p><a href="${escapeHtml(c.url)}" target="_blank" style="font-size:11px;color:#74b9ff">Ver detalhes no NVD →</a>`;
      group.append(row);
    }
    rows.append(group);
  }
}
function renderCveFeed(feed, items, title) {
  const h = document.createElement("div");
  h.style.cssText = "font-size:12px;color:#b1a2d9;margin:8px 0";
  h.textContent = title;
  feed.append(h);
  if (!items || !items.length) {
    const empty = document.createElement("div");
    empty.className = "cveFeedEmpty";
    empty.textContent = "Carregando feed do NVD ou nenhuma CVE crítica recente encontrada.";
    feed.append(empty);
    return;
  }
  for (const c of items) {
    const row = document.createElement("div");
    row.className = "cveFeedItem";
    row.dataset.severity = c.severity;
    const date = c.published ? new Date(c.published).toLocaleDateString("pt-BR") : "";
    row.innerHTML = `<div class="cveFeedHead"><span class="cveFeedId">${escapeHtml(c.id)}</span><span class="cveFeedBadge" data-severity="${escapeHtml(c.severity)}">${escapeHtml(c.severity)}</span><span class="cveFeedScore">CVSS ${c.score ? c.score.toFixed(1) : "?"}</span><span class="cveFeedDate">${escapeHtml(date)}</span></div><p class="cveFeedDesc">${escapeHtml((c.description || "").slice(0, 240))}</p><a class="cveFeedLink" href="${escapeHtml(c.url)}" target="_blank">Ver detalhes no NVD →</a>`;
    feed.append(row);
  }
}
let linkActiveTab = "hosts";
function renderLinks(links) {
  const stats = $("#linkStats");
  const blocked = $("#linkBlocked");
  const groupsEl = $("#linkGroups");
  const subsEl = $("#linkSubs");
  const rowsEl = $("#linkRows");
  stats.replaceChildren();
  blocked.replaceChildren();
  groupsEl.replaceChildren();
  subsEl.replaceChildren();
  rowsEl.replaceChildren();
  const autoBox = renderAutoStatus();
  if (autoBox) stats.append(autoBox);
  const box = document.createElement("div");
  box.style.cssText = "display:flex;gap:14px;margin:10px 0;font-size:12px;flex-wrap:wrap";
  const st = links.stats || { all: 0, internal: 0, external: 0, subdomain: 0, assets: 0, forms: 0, redirects: 0, uniqueHosts: 0, uniqueSubdomains: 0 };
  box.innerHTML = `
    <div><strong style="color:#ffebc5;font-size:14px">${links.count}</strong> visíveis</div>
    <div><strong style="color:#b1a2d9">${links.all}</strong> extraídos</div>
    <div><strong style="color:#74b9ff">${st.uniqueHosts || 0}</strong> hosts únicos</div>
    <div><strong style="color:#fab1a0">${st.uniqueSubdomains || 0}</strong> subdomínios</div>
    <div style="color:#2ecc71">${st.internal || 0} internos</div>
    <div style="color:#fab1a0">${st.subdomain || 0} sub</div>
    <div style="color:#74b9ff">${st.external || 0} externos</div>
  `;
  stats.append(box);
  if (links.blocked.length) {
    const list = document.createElement("div");
    list.className = "linkBlockedList";
    for (const d of links.blocked) {
      const chip = document.createElement("span");
      chip.className = "linkBlockedChip";
      chip.innerHTML = `<span>${escapeHtml(d)}</span><button aria-label="Desbloquear ${escapeHtml(d)}" data-host="${escapeHtml(d)}">✕</button>`;
      chip.querySelector("button").onclick = () => ave.send("unblockDomain", d);
      list.append(chip);
    }
    blocked.append(list);
  }
  $("#linkClearBtn").onclick = () => ave.send("clearBlocked");
  $("#linkCopyBtn").onclick = () => ave.send("copyLinks");
  $("#linkBlockBtn").onclick = () => {
    const v = $("#linkBlockInput").value.trim();
    if (v) ave.send("blockDomain", v);
    $("#linkBlockInput").value = "";
  };
  $("#linkBlockInput").onkeydown = (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      const v = e.target.value.trim();
      if (v) ave.send("blockDomain", v);
      e.target.value = "";
    }
  };
  if (!links.all) {
    const empty = document.createElement("div");
    empty.className = "linkEmpty";
    empty.textContent = "Abra uma página HTTP/HTTPS para extrair os links.";
    groupsEl.append(empty);
    return;
  }

  for (const tab of document.querySelectorAll("[data-ltab]")) {
    tab.classList.toggle("active", tab.dataset.ltab === linkActiveTab);
    tab.onclick = () => {
      linkActiveTab = tab.dataset.ltab;
      const st = JSON.parse(JSON.stringify(window.__lastState || {}));
      renderLinks(st.links || links);
    };
  }
  groupsEl.hidden = linkActiveTab !== "hosts";
  subsEl.hidden = linkActiveTab !== "subs";
  rowsEl.hidden = linkActiveTab !== "all";

  // Aba Hosts: agrupado por host
  if (linkActiveTab === "hosts") {
    if (!links.groups.length) {
      const empty = document.createElement("div");
      empty.className = "linkEmpty";
      empty.textContent = "Nenhum link visível após filtros.";
      groupsEl.append(empty);
    } else {
      for (const g of links.groups) {
        const group = document.createElement("div");
        group.className = "linkGroup";
        const head = document.createElement("div");
        head.className = "linkGroupHead";
        head.innerHTML = `<strong>${escapeHtml(g.host)}</strong><span>${g.count} link(s) · <button class="linkBlockBtn" data-host="${escapeHtml(g.host)}" style="background:transparent;border:0;color:#ff7675;font-size:11px;cursor:pointer">bloquear</button></span>`;
        const items = document.createElement("div");
        items.className = "linkGroupItems";
        for (const link of g.items) {
          const row = document.createElement("div");
          row.className = "linkItem";
          row.innerHTML = `<a href="${escapeHtml(link.url)}" target="_blank" rel="noopener">${escapeHtml(link.url)}</a>`;
          items.append(row);
        }
        head.querySelector(".linkBlockBtn").onclick = (e) => {
          e.stopPropagation();
          ave.send("blockDomain", g.host);
        };
        group.append(head);
        group.append(items);
        groupsEl.append(group);
      }
    }
  }

  // Aba Subdomínios: lista única de subdomínios
  if (linkActiveTab === "subs") {
    if (!links.subdomains.length) {
      const empty = document.createElement("div");
      empty.className = "linkEmpty";
      empty.textContent = "Nenhum subdomínio encontrado.";
      subsEl.append(empty);
    } else {
      const intro = document.createElement("div");
      intro.style.cssText = "background:#1c1530;padding:10px 12px;border-radius:10px;margin-bottom:10px;font-size:12px;color:#b1a2d9";
      intro.textContent = `${links.subdomains.length} subdomínio(s) único(s) detectado(s) — lista apenas subdomínios com hosts únicos`;
      subsEl.append(intro);
      for (const sub of links.subdomains) {
        const card = document.createElement("div");
        card.className = "vulnRow";
        card.dataset.severity = "info";
        card.innerHTML = `
          <div class="vulnRowHead">
            <strong>${escapeHtml(sub.subdomain)}</strong>
            <span class="vulnRowBadge" data-severity="info">subdomínio</span>
            <span style="color:#636e72;font-size:11px;margin-left:auto">${sub.count} host(s)</span>
          </div>
          <p class="vulnRowDesc">${sub.hosts.map((h) => `<span class="vulnRowCode">${escapeHtml(h)}</span>`).join(" ")}</p>
          <div style="margin-top:6px;display:flex;gap:8px">
            <button class="linkBlockBtn" data-host="${escapeHtml(sub.hosts[0] || "")}" style="background:#2c2440;color:#ffebc5;border:0;padding:4px 10px;border-radius:6px;font-size:11px;cursor:pointer">Bloquear este host</button>
          </div>
        `;
        const btn = card.querySelector("button");
        if (btn) btn.onclick = () => ave.send("blockDomain", btn.getAttribute("data-host"));
        subsEl.append(card);
      }
    }
  }

  // Aba Todos os links: lista flat
  if (linkActiveTab === "all") {
    if (!links.items.length) {
      const empty = document.createElement("div");
      empty.className = "linkEmpty";
      empty.textContent = "Nenhum link visível.";
      rowsEl.append(empty);
    } else {
      const allItems = document.createElement("div");
      for (const link of links.items) {
        const row = document.createElement("div");
        row.className = "linkItem";
        let host = "";
        try { host = new URL(link.url).host; } catch {}
        row.innerHTML = `<a href="${escapeHtml(link.url)}" target="_blank" rel="noopener">${escapeHtml(link.url)}</a><button class="linkBlockBtn" data-host="${escapeHtml(host)}" style="background:transparent;border:0;color:#ff7675;font-size:11px;cursor:pointer;margin-left:6px">bloquear ${escapeHtml(host)}</button>`;
        const btn = row.querySelector("button");
        btn.onclick = () => {
          const h = btn.getAttribute("data-host");
          if (h) ave.send("blockDomain", h);
        };
        allItems.append(row);
      }
      rowsEl.append(allItems);
    }
  }
}
let vulnActiveTab = "summary";
function renderVuln(vuln) {
  const score = vuln.score || 0;
  const level = score > 30 ? "red" : score > 5 ? "yellow" : "green";
  const verdict = score > 50 ? "🚨 CRÍTICO" : score > 30 ? "⚠️ ALTO RISCO" : score > 5 ? "Atenção" : "✅ Baixo risco";
  const scoreEl = $("#vulnScore");
  scoreEl.dataset.level = level;
  const scoreColor = level === "red" ? "#ff4757" : level === "yellow" ? "#ffd27c" : "#2ecc71";
  scoreEl.innerHTML = `<div class="vulnScoreNumber" style="color:${scoreColor}">${score}</div><div><div id="vulnScoreLabel">Risk Score</div><div id="vulnScoreVerdict">${verdict}</div></div>`;
  for (const tab of document.querySelectorAll("[data-vtab]")) {
    tab.classList.toggle("active", tab.dataset.vtab === vulnActiveTab);
    tab.onclick = () => {
      vulnActiveTab = tab.dataset.vtab;
      const s = JSON.parse(JSON.stringify(window.__lastState || {}));
      renderVuln(s.vuln || vuln);
    };
  }
  const summary = $("#vulnSummary");
  const secretsEl = $("#vulnSecrets");
  const eolEl = $("#vulnEol");
  const headersEl = $("#vulnHeaders");
  const exposedEl = $("#vulnExposed");
  const queryEl = $("#vulnQuery");
  summary.replaceChildren(); secretsEl.replaceChildren(); eolEl.replaceChildren();
  headersEl.replaceChildren(); exposedEl.replaceChildren(); queryEl.replaceChildren();
  summary.hidden = vulnActiveTab !== "summary";
  secretsEl.hidden = vulnActiveTab !== "secrets";
  eolEl.hidden = vulnActiveTab !== "eol";
  headersEl.hidden = vulnActiveTab !== "headers";
  exposedEl.hidden = vulnActiveTab !== "exposed";
  queryEl.hidden = vulnActiveTab !== "query";
  if (vulnActiveTab === "summary") return renderVulnSummary(vuln, summary);
  if (vulnActiveTab === "secrets") return renderVulnSecrets(vuln, secretsEl);
  if (vulnActiveTab === "eol") return renderVulnEol(vuln, eolEl);
  if (vulnActiveTab === "headers") return renderVulnHeaders(vuln, headersEl);
  if (vulnActiveTab === "exposed") return renderVulnExposed(vuln, exposedEl);
  if (vulnActiveTab === "query") return renderVulnQuery(vuln, queryEl);
}
function escapeHtml(str) {
  return String(str || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderVulnSummary(vuln, el) {
  const autoBox = renderAutoStatus();
  if (autoBox) el.append(autoBox);
  const counts = [
    { label: "Secrets expostos", value: vuln.secrets.length, severity: vuln.secrets.some((s) => s.severity === "critical") ? "critical" : vuln.secrets.length ? "high" : "info" },
    { label: "Versoes EOL/desatualizadas", value: vuln.eol.length, severity: vuln.eol.some((e) => e.severity === "critical") ? "critical" : vuln.eol.length ? "high" : "info" },
    { label: "Headers de seguranca ausentes/fracos", value: vuln.headerIssues.filter((h) => !h.present || (h.problems && h.problems.length)).length, severity: "medium" },
    { label: "CVEs especificos desta pagina", value: vuln.cves.length, severity: vuln.cves.some((c) => c.severity === "critical") ? "critical" : vuln.cves.length ? "high" : "info" },
    { label: "Indicadores de exposicao", value: vuln.exposed.length, severity: "low" },
    { label: "Parametros de query suspeitos", value: vuln.query.length, severity: vuln.query.some((q) => q.severity === "high") ? "high" : "info" },
  ];
  if (counts.every((c) => c.value === 0)) {
    const empty = document.createElement("div");
    empty.className = "vulnEmpty";
    empty.innerHTML = "✅ Nenhum problema detectado nesta pagina.<br><small>Tecnologias analisadas estao atualizadas, sem secrets/headers fracos.</small>";
    el.append(empty);
    return;
  }
  for (const c of counts) {
    if (c.value === 0) continue;
    const row = document.createElement("div");
    row.className = "vulnRow";
    row.dataset.severity = c.severity;
    row.innerHTML = `<div class="vulnRowHead"><strong>${escapeHtml(c.label)}</strong><span class="vulnRowBadge" data-severity="${c.severity}">${c.severity}</span></div><p class="vulnRowDesc"><strong style="color:#ffebc5">${c.value}</strong> ocorrencia(s)</p>`;
    el.append(row);
  }
}
function renderVulnSecrets(vuln, el) {
  if (!vuln.secrets.length) {
    el.innerHTML = '<div class="vulnEmpty">✅ Nenhum segredo/credencial detectado nesta pagina.</div>';
    return;
  }
  for (const s of vuln.secrets) {
    const row = document.createElement("div");
    row.className = "vulnRow";
    row.dataset.severity = s.severity;
    const samples = s.samples.map((sa) => `<span class="vulnRowCode">${escapeHtml(sa.redacted)}</span>`).join(" ");
    row.innerHTML = `<div class="vulnRowHead"><strong>${escapeHtml(s.pattern)}</strong><span class="vulnRowBadge" data-severity="${s.severity}">${s.severity}</span><span style="color:#636e72;font-size:11px;margin-left:auto">${s.count}x</span></div><p class="vulnRowDesc">Categoria: ${escapeHtml(s.category)} - ${samples}</p>`;
    el.append(row);
  }
}
function renderVulnEol(vuln, el) {
  if (!vuln.eol.length) {
    el.innerHTML = '<div class="vulnEmpty">✅ Nenhuma versao desatualizada/EOL detectada.</div>';
    return;
  }
  for (const e of vuln.eol) {
    const row = document.createElement("div");
    row.className = "vulnRow";
    row.dataset.severity = e.severity;
    row.innerHTML = `<div class="vulnRowHead"><strong>${escapeHtml(e.technology)} v${escapeHtml(e.currentVersion)}</strong><span class="vulnRowBadge" data-severity="${e.severity}">${e.severity}</span></div><p class="vulnRowDesc">${escapeHtml(e.message)}<br><small style="color:#b1a2d9">Recomendado: v${escapeHtml(e.recommendedVersion || "?")}</small></p>`;
    el.append(row);
  }
}
function renderVulnHeaders(vuln, el) {
  const real = vuln.headerIssues.filter((h) => !h.present || (h.problems && h.problems.length));
  if (!real.length) {
    el.innerHTML = '<div class="vulnEmpty">✅ Headers de seguranca verificados estao OK.</div>';
    return;
  }
  for (const h of real) {
    const row = document.createElement("div");
    row.className = "vulnRow";
    row.dataset.severity = h.severity;
    const desc = h.present ? (h.problems || []).join("; ") : h.note;
    row.innerHTML = `<div class="vulnRowHead"><strong>${escapeHtml(h.header)}</strong><span class="vulnRowBadge" data-severity="${h.severity}">${h.severity}</span></div><p class="vulnRowDesc">${escapeHtml(desc || "")}</p>`;
    el.append(row);
  }
}
function renderVulnExposed(vuln, el) {
  if (!vuln.exposed.length) {
    el.innerHTML = '<div class="vulnEmpty">Nenhum indicador de exposicao detectado.</div>';
    return;
  }
  for (const ex of vuln.exposed) {
    const row = document.createElement("div");
    row.className = "vulnRow";
    row.dataset.severity = ex.severity;
    const samples = (ex.samples || []).map((sa) => escapeHtml((sa.sample || "").slice(0, 120))).join(" | ");
    row.innerHTML = `<div class="vulnRowHead"><strong>${escapeHtml(ex.pattern)}</strong><span class="vulnRowBadge" data-severity="${ex.severity}">${ex.severity}</span><span style="color:#636e72;font-size:11px;margin-left:auto">${ex.count}x</span></div><p class="vulnRowDesc">${samples || "Indicador detectado"}</p>`;
    el.append(row);
  }
}
function renderVulnQuery(vuln, el) {
  if (!vuln.query.length) {
    el.innerHTML = '<div class="vulnEmpty">✅ URL sem parametros de query usados como vetor.</div>';
    return;
  }
  const group = document.createElement("div");
  group.style.cssText = "background:#211c32;padding:10px 12px;border-radius:10px;margin-bottom:8px;font-size:12px";
  const lastUrl = (window.__lastState && window.__lastState.url) || "";
  group.innerHTML = `<strong style="color:#ffebc5">URL:</strong> <code style="background:#1c1530;padding:2px 6px;border-radius:4px;color:#74b9ff;word-break:break-all">${escapeHtml(lastUrl)}</code>`;
  el.append(group);
  for (const q of vuln.query) {
    const row = document.createElement("div");
    row.className = "vulnRow";
    row.dataset.severity = q.severity;
    row.innerHTML = `<div class="vulnRowHead"><strong>${escapeHtml(q.param)}</strong><span class="vulnRowBadge" data-severity="${q.severity}">${q.category}</span></div><p class="vulnRowDesc">Parametro historicamente usado como vetor de ${escapeHtml(q.category.toUpperCase())}.</p>`;
    el.append(row);
  }
}
let cveToastTimer = null;
function showCveToast(payload) {
  const toast = $("#cveToast");
  if (!toast) return;
  const level = payload.critical ? "red" : "yellow";
  toast.dataset.level = level;
  // Titulo mais informativo: mostra quantas CVEs e quais tecnologias estao em risco.
  const techsAtRisk = payload.techsAtRisk || [];
  const techNames = techsAtRisk.map((t) => t.name).slice(0, 2).join(", ");
  $("#cveToastTitle").textContent = payload.critical
    ? `🛡️ ${payload.count} CVE(s) crítica(s) em ${payload.host}`
    : `🛡️ ${payload.count} CVE(s) em ${payload.host}`;
  const body = $("#cveToastBody");
  body.replaceChildren();
  // Lista CVEs top
  for (const c of payload.top || []) {
    const row = document.createElement("div");
    row.className = "cveToastItem";
    row.dataset.severity = c.severity;
    row.innerHTML = `<span><strong class="cveToastId">${escapeHtml(c.id)}</strong> <span class="cveToastTech">CVSS ${c.score ? c.score.toFixed(1) : "?"}</span></span><span style="font-size:10px;color:#b1a2d9">${escapeHtml(c.severity)}</span>`;
    body.append(row);
  }
  // Meta: quais tecnologias estao em risco (mais util do que listar todas)
  let metaText = "";
  if (techsAtRisk.length) {
    metaText = "Afeta: " + techsAtRisk.map((t) => `${t.name}${t.version !== "unknown" ? " " + t.version : ""}`).join(", ");
  } else {
    const techText = (payload.technologies || []).map((t) => `${t.name} ${t.version}`).join(" · ");
    metaText = techText || (payload.critical ? "Contém CVEs críticas" : "Contém CVEs de severidade alta");
  }
  $("#cveToastMeta").textContent = metaText;
  toast.hidden = false;
  $("#cveToastOpen").onclick = () => {
    document.querySelector("#cveBtn")?.click();
    toast.hidden = true;
  };
  if (cveToastTimer) clearTimeout(cveToastTimer);
  cveToastTimer = setTimeout(() => (toast.hidden = true), 12000);
}
function showVulnToast(payload) {
  const toast = $("#cveToast");
  if (!toast) return;
  toast.dataset.level = "red";
  const parts = [];
  if (payload.secrets?.length) parts.push(`${payload.secrets.length} secret(s)`);
  if (payload.eol?.length) parts.push(`${payload.eol.length} EOL`);
  if (payload.cves?.length) parts.push(`${payload.cves.length} CVE`);
  $("#cveToastTitle").textContent = `🔬 Alerta de segurança em ${payload.host}`;
  const body = $("#cveToastBody");
  body.replaceChildren();
  for (const s of payload.secrets || []) {
    const row = document.createElement("div");
    row.className = "cveToastItem";
    row.dataset.severity = s.severity;
    row.innerHTML = `<span><strong class="cveToastId">${escapeHtml(s.pattern)}</strong></span><span style="font-size:10px;color:#ff7675">${escapeHtml(s.severity)}</span>`;
    body.append(row);
  }
  for (const e of payload.eol || []) {
    const row = document.createElement("div");
    row.className = "cveToastItem";
    row.dataset.severity = e.severity;
    row.innerHTML = `<span><strong class="cveToastId">${escapeHtml(e.technology)} v${escapeHtml(e.currentVersion)}</strong></span><span style="font-size:10px;color:#fab1a0">EOL</span>`;
    body.append(row);
  }
  for (const c of payload.cves || []) {
    const row = document.createElement("div");
    row.className = "cveToastItem";
    row.dataset.severity = c.severity;
    row.innerHTML = `<span><strong class="cveToastId">${escapeHtml(c.id)}</strong></span><span style="font-size:10px;color:#ff7675">${escapeHtml(c.severity)}</span>`;
    body.append(row);
  }
  $("#cveToastMeta").textContent = parts.join(" · ") || "Problemas detectados";
  toast.hidden = false;
  $("#cveToastOpen").onclick = () => {
    document.querySelector("#vulnBtn")?.click();
    toast.hidden = true;
  };
  if (cveToastTimer) clearTimeout(cveToastTimer);
  cveToastTimer = setTimeout(() => (toast.hidden = true), 15000);
}
function initCveToast() {
  const close = $("#cveToastClose");
  if (close) close.onclick = () => ($("#cveToast").hidden = true);
  if (typeof ave !== "undefined") {
    if (ave.onCveAlert) ave.onCveAlert(showCveToast);
    if (ave.onVulnAlert) ave.onVulnAlert(showVulnToast);
  }
}
initCveToast();
