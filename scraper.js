"use strict";

// Ave Data Scraper: independent, local extraction; no third-party extension.
const LIMITS = Object.freeze({ rows: 5000, batch: 500, columns: 36, cell: 2000, bytes: 8 * 1024 * 1024, candidates: 18, rounds: 10 });
function webURL(value, base) {
  try {
    const u = new URL(value, base);
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password) return "";
    return u.href.length <= 2048 ? u.href : "";
  } catch { return ""; }
}
function nextURL(value, base) {
  const resolved = webURL(value, base);
  if (!resolved) return "";
  const u = new URL(resolved), current = new URL(base);
  if (u.origin !== current.origin) return "";
  u.hash = ""; current.hash = "";
  return u.href !== current.href ? u.href : "";
}
function text(value, limit = LIMITS.cell) {
  return typeof value === "string" ? value.replace(/\u0000/g, "").slice(0, limit) : "";
}
function headersUnique(input) {
  const used = new Set();
  return input.slice(0, LIMITS.columns).map((value, i) => {
    const base = text(value, 120).trim() || "Coluna " + (i + 1);
    let name = base, n = 2;
    while (used.has(name.toLowerCase())) name = base + " (" + n++ + ")";
    used.add(name.toLowerCase());
    return name;
  });
}
function normalizePage(raw, expectedURL) {
  const expected = webURL(expectedURL);
  if (!raw || typeof raw !== "object" || webURL(raw.url) !== expected) throw Error("A página mudou durante a leitura.");
  const list = (Array.isArray(raw.candidates) ? raw.candidates : []).slice(0, LIMITS.candidates)
    .filter(x => x && typeof x.key === "string" && x.key.length <= 500 && Number.isSafeInteger(x.count))
    .map(x => ({ key: x.key, name: text(x.name, 160), count: Math.max(0, Math.min(x.count, 100000)), type: x.type === "table" ? "table" : "list" }));
  const selected = list.find(x => x.key === raw.selected);
  let columns = [], rows = [];
  if (selected) {
    columns = headersUnique(Array.isArray(raw.columns) ? raw.columns : []);
    if (columns.length && Array.isArray(raw.rows)) {
      rows = raw.rows.slice(0, LIMITS.batch).filter(Array.isArray).map(row => columns.map((_, i) => text(row[i])));
      rows = rows.filter(row => row.some(v => v.trim()));
    }
  }
  const seen = new Set();
  const next = (Array.isArray(raw.next) ? raw.next : []).slice(0, 12).flatMap(x => {
    if (!x || typeof x.url !== "string") return [];
    const u = nextURL(x.url, expected);
    if (!u || seen.has(u)) return [];
    seen.add(u);
    return [{ url: u, label: text(x.label, 80) || "Próxima página", preferred: x.preferred === true }];
  });
  return { url: expected, candidates: list, selected: selected?.key || "", columns, rows, next, truncated: raw.truncated === true };
}
function canUse(profile, proxy) {
  return !proxy && ["standard", "private"].includes(profile);
}
function canAutomate(profile, proxy) { return !proxy && profile === "standard"; }
function createDataset() {
  let columns = [], rows = [], keys = new Set(), pages = new Set(), bytes = 0, capped = false;
  function add(page) {
    if (!page.columns.length) return 0;
    if (!columns.length) columns = page.columns.slice();
    if (columns.length !== page.columns.length || columns.some((c, i) => c !== page.columns[i]))
      throw Error("As colunas mudaram. Inicie uma nova recolha para evitar misturar dados.");
    let added = 0;
    for (const row of page.rows) {
      const key = JSON.stringify(row);
      if (keys.has(key)) continue;
      const size = Buffer.byteLength(key);
      if (rows.length >= LIMITS.rows || bytes + size > LIMITS.bytes) { capped = true; break; }
      keys.add(key); bytes += size; rows.push(row.slice()); added++;
    }
    pages.add(page.url.split("#")[0]);
    return added;
  }
  function exportRows(indices) {
    if (!Array.isArray(indices) || !indices.length || indices.length > columns.length ||
        indices.some(i => !Number.isInteger(i) || i < 0 || i >= columns.length) ||
        new Set(indices).size !== indices.length) throw Error("Escolha pelo menos uma coluna válida.");
    return { columns: indices.map(i => columns[i]), rows: rows.map(row => indices.map(i => row[i])) };
  }
  return { add, exportRows, snapshot: () => ({ columns: columns.slice(), preview: rows.slice(0, 100), count: rows.length, pages: pages.size, bytes, capped }) };
}
// This function runs only in an isolated world of the active browser tab. It
// reads rendered DOM, not hidden fields, storage, scripts, cookies, or frames.
function scanDocument(requestedKey) {
  const MAX_ROWS = 500, MAX_COLUMNS = 36, MAX_LIST = 18, MAX_CELL = 2000;
  const trim = (v, max = MAX_CELL) => String(v || "").replace(/\s+/g, " ").trim().slice(0, max);
  const visible = el => {
    if (!el || el.hidden || el.closest("script,style,template,noscript,form,[hidden],[aria-hidden=true]")) return false;
    const style = getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && style.visibility !== "collapse" && el.getClientRects().length > 0;
  };
  const rendered = el => visible(el) ? trim(el.innerText) : "";
  const safeURL = value => {
    if (typeof value !== "string" || !value.trim()) return "";
    try { const u = new URL(value, location.href); return ["https:", "http:"].includes(u.protocol) && !u.username && !u.password && u.href.length <= 2048 ? u.href : ""; }
    catch { return ""; }
  };
  const address = el => {
    const anchors = el.matches("a[href]") ? [el] : [...el.querySelectorAll("a[href]")].slice(0, 30);
    return safeURL(anchors.find(visible)?.href || "");
  };
  const image = el => {
    const imgs = el.matches("img") ? [el] : [...el.querySelectorAll("img")].slice(0, 30);
    const img = imgs.find(visible);
    return img ? safeURL(img.currentSrc || img.getAttribute("src") || "") : "";
  };
  const path = el => {
    const parts = [];
    while (el && el !== document.body && parts.length < 20) {
      let i = 1, prev = el.previousElementSibling;
      while (prev) { if (prev.tagName === el.tagName) i++; prev = prev.previousElementSibling; }
      parts.unshift(el.tagName.toLowerCase() + ":" + i);
      el = el.parentElement;
    }
    return parts.join("/");
  };
  const candidate = [];
  let tableIndex = 0;
  for (const table of [...document.querySelectorAll("table")].slice(0, 60)) {
    if (!visible(table)) continue;
    const tr = [...table.rows].slice(0, MAX_ROWS + 4).filter(r => r.closest("table") === table && visible(r));
    const header = [...(table.tHead?.rows || [])].filter(visible).at(-1) ||
      (tr[0] && [...tr[0].cells].every(c => c.tagName === "TH") ? tr[0] : null);
    const dataRows = tr.filter(r => r !== header && !r.closest("thead,tfoot") && r.cells.length > 0);
    if (!dataRows.length) continue;
    const label = rendered(table.caption) || trim(table.getAttribute("aria-label"), 100) || "Tabela " + (++tableIndex);
    candidate.push({ key: "t:" + path(table), type: "table", name: label, count: dataRows.length,
      extract() {
        const width = Math.min(20, Math.max(header?.cells.length || 0, ...dataRows.slice(0, MAX_ROWS).map(r => r.cells.length)));
        const columns = Array.from({length: width}, (_, i) => rendered(header?.cells[i]) || "Coluna " + (i + 1));
        const values = dataRows.slice(0, MAX_ROWS).map(r => Array.from({length: width}, (_, i) => {
          const c = r.cells[i]; return c && visible(c) ? [rendered(c), address(c), image(c)] : ["", "", ""];
        }));
        // Keep links/images in separate columns only if present; never evaluate links.
        const schema = [];
        for (let i = 0; i < width; i++) schema.push([i, 0, columns[i]]);
        // Stable schema on pagination: allocate optional columns from the
        // visible first-page structure, stop on a changed column schema.
        for (let i = 0; i < width && schema.length < MAX_COLUMNS; i++) {
          if (values.some(r => r[i][1])) schema.push([i, 1, columns[i] + " · Link"]);
          if (schema.length < MAX_COLUMNS && values.some(r => r[i][2])) schema.push([i, 2, columns[i] + " · Imagem"]);
        }
        return { columns: schema.map(s => s[2]), rows: values.map(r => schema.map(s => r[s[0]][s[1]])), truncated: dataRows.length > MAX_ROWS || table.rows.length > MAX_ROWS + 4 };
      }
    });
    if (candidate.length >= MAX_LIST) break;
  }
  const groups = [];
  let inspected = 0;
  for (const parent of document.querySelectorAll("ul,ol,section,main,article,div")) {
    if (++inspected > 2200) break;
    if (parent.children.length < 3 || parent.closest("nav,header,footer,aside,table,form") || !visible(parent)) continue;
    const buckets = new Map();
    for (const child of [...parent.children].slice(0, MAX_ROWS + 1)) {
      if (!["LI","ARTICLE","DIV","SECTION","A"].includes(child.tagName) || !visible(child)) continue;
      const sig = child.tagName + "." + [...child.classList].sort().slice(0, 3).join(".").slice(0, 120);
      if (!buckets.has(sig)) buckets.set(sig, []);
      buckets.get(sig).push(child);
    }
    for (const [sig, children] of buckets) {
      if (children.length < 3) continue;
      const sample = children.slice(0, 6);
      if (!sample.some(c => rendered(c) || image(c))) continue;
      const structured = sample.filter(c => c.matches("a") || c.querySelector("h1,h2,h3,h4,h5,h6,a[href],img")).length;
      if (!["UL","OL"].includes(parent.tagName) && structured < Math.min(sample.length, 2)) continue;
      groups.push({ key: "l:" + path(parent) + ":" + sig, type: "list",
        name: (["UL","OL"].includes(parent.tagName) ? "Lista" : "Cards") + " · " + (trim(parent.getAttribute("aria-label"), 70) || trim(rendered(sample[0]), 60) || parent.tagName),
        count: children.length, score: structured * 3 + Math.min(children.length, 20),
        extract() {
          return { columns: ["Título", "Texto", "Link", "Imagem"], rows: children.slice(0, MAX_ROWS).map(el => [
            rendered(el.querySelector("h1,h2,h3,h4,h5,h6,strong") || el.querySelector("a[href]")) || trim(rendered(el), 140),
            rendered(el), address(el), image(el)
          ]), truncated: children.length > MAX_ROWS };
        }});
    }
  }
  groups.sort((a,b) => b.score - a.score);
  candidate.push(...groups.slice(0, Math.max(0, MAX_LIST - candidate.length)));
  // Fallback: generic links/images when no structured table or list was found.
  if (!candidate.length) {
    const anchors = [...document.querySelectorAll("a[href],img")].slice(0, MAX_ROWS + 1).filter(el => visible(el) && !el.closest("nav,header,footer,aside"));
    if (anchors.length) candidate.push({ key:"fallback:links-images", type:"list", name:"Links e imagens", count:anchors.length,
      extract:()=>({columns:["Texto","Link","Imagem"],rows:anchors.slice(0,MAX_ROWS).map(el=>[rendered(el)||trim(el.getAttribute("alt")),address(el),image(el)]),truncated:anchors.length>MAX_ROWS}) });
  }
  const selected = requestedKey ? candidate.find(c => c.key === requestedKey) : candidate[0];
  const result = selected ? selected.extract() : { columns: [], rows: [], truncated: false };
  const kept = []; let chars = 0;
  for (const r of result.rows) {
    chars += r.reduce((n, v) => n + v.length, 0);
    if (chars > 2000000) { result.truncated = true; break; }
    kept.push(r);
  }
  result.rows = kept;
  const next = [];
  for (const a of [...document.querySelectorAll("a[href]")].slice(0, 2500)) {
    if (!visible(a) || a.hasAttribute("download")) continue;
    const preferred = (a.rel || "").toLowerCase().split(/\s+/).includes("next");
    const labels = [a.getAttribute("aria-label"), a.title, rendered(a)].filter(Boolean).map(v => trim(v,80));
    const label = labels[0] || "";
    if (!preferred && !labels.some(v => /^(?:next(?:\s+page)?|pr[oó]xim[oa](?:\s+p[aá]gina)?|seguinte|avan[cç]ar|[›»>])(?:\s*[›»>])?$/i.test(v))) continue;
    const url = safeURL(a.href);
    if (!url) continue;
    const u = new URL(url), cur = new URL(location.href);
    u.hash = ""; cur.hash = "";
    if (u.origin === cur.origin && u.href !== cur.href) next.push({ url: u.href, label, preferred });
    if (next.length >= 12) break;
  }
  next.sort((a,b) => Number(b.preferred)-Number(a.preferred));
  return { url: location.href, candidates: candidate.map(({key,name,type,count})=>({key,name,type,count})), selected: selected?.key || "", ...result, next };
}
function scriptFor(key) {
  // JSON.stringify is used only for a data string argument, never page-derived code.
  if (key !== undefined && (typeof key !== "string" || key.length > 500)) throw Error("Seleção inválida.");
  return "(" + scanDocument.toString() + ")(" + JSON.stringify(key || "") + ")";
}
// Formula injection protection for CSV/TSV. XLSX uses inline strings rather
// than formulas; JSON is literal data. No external libraries or network calls.
function spreadsheetText(v) {
  v = String(v ?? "");
  return /^[\s\uFEFF]*[=+\-@]/.test(v) || /^[\t\r\n]/.test(v) ? "'" + v : v;
}
function csv({ columns, rows }, delimiter = ",") {
  const enc = v => '"' + spreadsheetText(v).replace(/"/g, '""') + '"';
  return "\uFEFF" + [columns, ...rows].map(row => row.map(enc).join(delimiter)).join("\r\n") + "\r\n";
}
function xml(v) {
  return String(v ?? "").replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]/g, "")
    .replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&apos;" }[c]));
}
const CRC = Uint32Array.from({length:256}, (_, n) => {
  for (let i=0;i<8;i++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
  return n >>> 0;
});
function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = CRC[(c ^ b)&255] ^ (c>>>8); return (c^0xffffffff)>>>0; }
function zipStore(entries) {
  const local=[], central=[]; let offset=0, size=0;
  for (const [name, raw] of entries) {
    const n=Buffer.from(name), b=Buffer.from(raw), crc=crc32(b);
    const h=Buffer.alloc(30), d=Buffer.alloc(46);
    h.writeUInt32LE(0x04034b50,0); h.writeUInt16LE(20,4); h.writeUInt16LE(0x800,6);
    h.writeUInt32LE(crc,14); h.writeUInt32LE(b.length,18); h.writeUInt32LE(b.length,22); h.writeUInt16LE(n.length,26);
    d.writeUInt32LE(0x02014b50,0); d.writeUInt16LE(20,4); d.writeUInt16LE(20,6); d.writeUInt16LE(0x800,8);
    d.writeUInt32LE(crc,16); d.writeUInt32LE(b.length,20); d.writeUInt32LE(b.length,24); d.writeUInt16LE(n.length,28); d.writeUInt32LE(offset,42);
    local.push(h,n,b); central.push(d,n); offset+=h.length+n.length+b.length; size+=d.length+n.length;
  }
  const end=Buffer.alloc(22); end.writeUInt32LE(0x06054b50,0); end.writeUInt16LE(entries.length,8); end.writeUInt16LE(entries.length,10); end.writeUInt32LE(size,12); end.writeUInt32LE(offset,16);
  return Buffer.concat([...local,...central,end]);
}
function excelColumn(n) { let s=""; for(n++;n>0;n=Math.floor((n-1)/26)) s=String.fromCharCode(65+(n-1)%26)+s; return s; }
function xlsx({ columns, rows }) {
  const head='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const ns='http://schemas.openxmlformats.org/spreadsheetml/2006/main';
  const rel='http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const pkg='http://schemas.openxmlformats.org/package/2006/relationships';
  const sheet = head + '<worksheet xmlns="' + ns + '"><sheetData>' + [columns,...rows].map((r,i) =>
    '<row r="'+(i+1)+'">'+r.map((v,j)=>'<c r="'+excelColumn(j)+(i+1)+'" t="inlineStr"><is><t xml:space="preserve">'+xml(v)+'</t></is></c>').join("")+'</row>'
  ).join("")+'</sheetData></worksheet>';
  return zipStore([
    ["[Content_Types].xml",head+'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'],
    ["_rels/.rels",head+'<Relationships xmlns="'+pkg+'"><Relationship Id="rId1" Type="'+rel+'/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
    ["xl/workbook.xml",head+'<workbook xmlns="'+ns+'" xmlns:r="'+rel+'"><sheets><sheet name="Ave Data Scraper" sheetId="1" r:id="rId1"/></sheets></workbook>'],
    ["xl/_rels/workbook.xml.rels",head+'<Relationships xmlns="'+pkg+'"><Relationship Id="rId1" Type="'+rel+'/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'],
    ["xl/worksheets/sheet1.xml",sheet],
  ]);
}
module.exports = { LIMITS, webURL, nextURL, normalizePage, createDataset, canUse, canAutomate, scriptFor, csv, xlsx, spreadsheetText };
