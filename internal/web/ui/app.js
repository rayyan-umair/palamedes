// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/ui/app.js
//  Description:  The console. Dependency-free ES modules: this one, dom.js
//                (element builders, icons) and forms.js (the AI and alert
//                destination editors it shares with the setup wizard).
//                  1  primitives   element builders (text is always text,
//                                  never parsed as HTML), formatting, API,
//                                  store, lifecycle (observers and timers
//                                  are released when a page is left)
//                  2  components   status glyphs, sortable tables, summary
//                                  cells, toasts, modals, the tooltip
//                  3  charts       activity swimlanes, finding signal chart,
//                                  lines, bars, heat grids, all SVG drawn at
//                                  real pixel size; every chart panel can
//                                  switch to a table of the same numbers
//                  4  pages        one object per page, patched in place by
//                                  the live event stream
//                  5  findings     the investigation workspace: queue and
//                                  case detail (summary, signals, process
//                                  tree, response, case, evidence)
//                  6  shell        command palette, shortcuts, status bar,
//                                  router, live feed, start-up
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

import { $, $$, h, s, fill, text, icon } from "./dom.js";
import { aiEditor, destinationsEditor, AI_LABEL, KIND_LABEL as DEST_LABEL } from "./forms.js";

// ═════════════════════════════════════════════════════════════════════════════
// 1  Primitives (element builders and icons are in dom.js)
// ═════════════════════════════════════════════════════════════════════════════


// ── Formatting ───────────────────────────────────────────────────────────────

const pct = (x) => `${Math.round((x || 0) * 100)}%`;
const two = (x) => (x ?? 0).toFixed(2);
const T = (t) => new Date(t);
const clock = (t) => T(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const hm = (t) => T(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
const when = (t) => T(t).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
const day = (t) => T(t).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" });
const dow = (t) => T(t).toLocaleDateString([], { weekday: "short" });
const isZero = (t) => !t || String(t).startsWith("0001");
function age(t) {
  const d = (Date.now() - T(t).getTime()) / 1000;
  if (!isFinite(d)) return "";
  if (d < 45) return "just now";
  if (d < 3600) return `${Math.max(1, Math.round(d / 60))} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return `${Math.floor(d / 86400)} d ago`;
}
function span(ms) {
  const m = Math.round(ms / 60000);
  if (m < 1) return "under 1 min";
  if (m < 60) return `${m} min`;
  const hr = Math.floor(m / 60);
  return m % 60 ? `${hr} h ${m % 60} min` : `${hr} h`;
}
function bytes(n) {
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
const grouped = (n) => Number(n || 0).toLocaleString();
const shortHash = (x, n = 8) => (x ? x.slice(0, n) : "");
const exe = (p) => (p ? String(p).split(/[\\/]/).pop().toLowerCase() : "");
const cap = (v) => (v ? v.charAt(0).toUpperCase() + v.slice(1) : "");
const human = (c) => (c || "").replaceAll("_", " ");
const attackURL = (t) => `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`;
const sevOf = (x) => (x >= 0.8 ? "critical" : x >= 0.6 ? "high" : x >= 0.4 ? "medium" : x >= 0.25 ? "low" : null);
const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const SEVERITIES = ["critical", "high", "medium", "low"];
const active = (f) => f.status === "open" || f.status === "confirmed";
const SYSTEM = new Set(["system", "smss.exe", "wininit.exe", "services.exe", "svchost.exe", "explorer.exe", "userinit.exe", "winlogon.exe", "csrss.exe"]);
const TACTICS = ["Execution", "Persistence", "Defense Evasion", "Credential Access", "Discovery", "Command and Control", "Impact"];
const STATUS_TEXT = { open: "Open", confirmed: "Confirmed, not you", dismissed: "Closed", expected: "Closed, expected" };

// Intent classes fold into seven categories (a validated categorical set)
// plus two neutrals, so the activity band never needs a ninth colour.
const GROUP = { develop: "develop", terminal: "develop", documents: "documents", browse: "browse", communicate: "communicate",
  media: "media", files: "files", admin: "admin", install: "admin", security: "admin", idle: "idle", unknown: "unknown" };
const GROUP_LABEL = { develop: "Development", documents: "Documents", browse: "Browsing", communicate: "Communication",
  media: "Media", files: "File management", admin: "Administration", idle: "Away", unknown: "Unclear" };
const groupOf = (c) => GROUP[c] || "unknown";
const groupColor = (c) => `var(--c-${groupOf(c)})`;
const darkLabel = (c) => groupOf(c) === "communicate";

// ── API ──────────────────────────────────────────────────────────────────────

const api = {
  async get(path) {
    const r = await fetch(path, { credentials: "same-origin" });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    return r.json();
  },
  async send(method, path, body) {
    const r = await fetch(path, {
      method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Palamedes": "1" },
      body: method === "DELETE" ? undefined : JSON.stringify(body || {}),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  },
  post(path, body) { return this.send("POST", path, body); },
  del(path) { return this.send("DELETE", path); },
  async text(path) {
    const r = await fetch(path, { credentials: "same-origin" });
    if (!r.ok) throw new Error(r.statusText);
    return r.text();
  },
};

/** run calls fn; a failure becomes an error toast instead of an exception. */
async function run(fn) {
  try { return await fn(); } catch (e) { toast({ title: "The request did not complete", body: e.message, kind: "critical" }); return undefined; }
}

// ── Store ────────────────────────────────────────────────────────────────────

const MAX_EVENTS = 2000;
const store = {
  state: null, events: [], findings: [], questions: [], actions: [], tasks: [], scenarios: null,
  rate: [], techNames: {}, techTactic: {}, org: {},
  // page state that survives navigation
  range: 60, kinds: new Set(), query: "", paused: false, selectedEvent: null,
  fFilter: "active", fSev: new Set(), fQuery: "", open: null, tab: "summary", qFilter: "pending", aFilter: "waiting", baseTab: "spawn",
};

// ── Page lifecycle ───────────────────────────────────────────────────────────
// Everything a page starts (resize observers, intervals) is registered here
// and released when the page is left, so navigation never leaks.

let disposers = [];
const onLeave = (fn) => disposers.push(fn);
function leave() { for (const fn of disposers.splice(0)) { try { fn(); } catch { /* already gone */ } } }

// ═════════════════════════════════════════════════════════════════════════════
// 2  Components
// ═════════════════════════════════════════════════════════════════════════════

/** glyph is a severity's shape, so severity never rests on colour alone. */
function glyph(sev) {
  const svg = s("svg", { viewBox: "0 0 10 10", "aria-hidden": "true" });
  if (sev === "critical") svg.append(s("path", { d: "M5 .3 9.7 5 5 9.7.3 5z" }));
  else if (sev === "high") svg.append(s("path", { d: "M5 .6 9.6 9.2H.4z" }));
  else if (sev === "low") svg.append(s("circle", { cx: 5, cy: 5, r: 3.6 }));
  else svg.append(s("circle", { cx: 5, cy: 5, r: 4.6 }));
  return svg;
}
const sev = (x, small = false) => h("span", { class: `sev sev-${x || "low"} ${small ? "sm" : ""}` }, glyph(x || "low"), cap(x || "low"));
const tag = (t, cls = "") => h("span", { class: `tag ${cls}`, text: t });
const state = (t, cls) => h("span", { class: `state ${cls}`, text: t });
const empty = (title, sub, ic = "shield") => h("div", { class: "empty" }, icon(ic), h("b", { text: title }), sub && h("span", { text: sub }));
function meter(v, cls = "", id) {
  return h("div", { class: `meter ${cls}`, id, role: "meter", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": Math.round((v || 0) * 100) },
    h("i", { style: { width: pct(Math.min(1, v)) } }));
}
function setMeter(target, v) {
  const el = typeof target === "string" ? $(target) : target;
  if (el) { el.firstChild.style.width = pct(Math.min(1, v)); el.setAttribute("aria-valuenow", Math.round(v * 100)); }
}

function panel({ title, sub, tools, body, flush = false, foot, cls = "" }) {
  return h("section", { class: `panel ${cls}` },
    (title || tools) && h("div", { class: "panel-head" }, h("div", {}, title && h("h2", { class: "panel-title", text: title }), sub && h("div", { class: "panel-sub", text: sub })),
      tools && h("div", { class: "panel-tools" }, tools)),
    h("div", { class: `panel-body ${flush ? "flush" : ""}` }, body),
    foot && h("div", { class: "panel-foot" }, foot));
}

/** cell is one division of a summary bar. */
function cell({ label, value, note, wide = false, id, valueClass = "" }) {
  return h("div", { class: `sum-cell ${wide ? "wide" : ""}`, id },
    h("div", { class: "sum-label" }, label),
    h("div", { class: `sum-value ${valueClass}` }, value),
    h("div", { class: "sum-note" }, note));
}

function seg(options, value, onPick, small = false) {
  const el = h("div", { class: `seg ${small ? "sm" : ""}`, role: "group" });
  for (const [v, label] of options) {
    el.append(h("button", { type: "button", "aria-pressed": String(v === value), text: label, onClick: (e) => {
      for (const b of el.children) b.setAttribute("aria-pressed", String(b === e.currentTarget));
      onPick(v);
    } }));
  }
  return el;
}

/**
 * table renders rows with sortable columns. A column is
 * { key, label, num, sort(row) → value, render(row) → node or text, cls }.
 * Sorting re-renders the body only.
 */
function table({ columns, rows, sortKey, desc = true, onRow, selected, dense = false, empty: none, rowClass }) {
  let key = sortKey, down = desc;
  const tbody = h("tbody");
  const thead = h("thead");
  const draw = () => {
    const col = columns.find((c) => c.key === key);
    const sorted = col?.sort ? [...rows].sort((a, b) => {
      const x = col.sort(a), y = col.sort(b);
      return (x < y ? -1 : x > y ? 1 : 0) * (down ? -1 : 1);
    }) : rows;
    fill(thead, h("tr", {}, columns.map((c) => h("th", {
      class: `${c.num ? "num" : ""} ${c.sort ? "sortable" : ""}`, style: c.width ? { width: c.width } : null,
      "aria-sort": c.key === key ? (down ? "descending" : "ascending") : null,
      onClick: c.sort ? () => { if (key === c.key) down = !down; else { key = c.key; down = true; } draw(); } : null,
    }, c.label, c.key === key && c.sort ? h("span", { class: "arrow", text: down ? "↓" : "↑" }) : null))));
    fill(tbody, sorted.length ? sorted.map((r) => h("tr", {
      class: `${onRow ? "clickable" : ""} ${selected && selected(r) ? "selected" : ""} ${rowClass ? rowClass(r) : ""}`,
      onClick: onRow ? () => onRow(r) : null,
    }, columns.map((c) => {
      const v = c.render ? c.render(r) : r[c.key];
      return h("td", { class: `${c.num ? "num" : ""} ${c.cls || ""}` }, v);
    }))) : h("tr", {}, h("td", { colspan: columns.length }, empty(none || "Nothing to show", null, "inbox"))));
  };
  draw();
  return h("table", { class: `data ${dense ? "dense" : ""}` }, thead, tbody);
}

/** csv downloads rows as a comma-separated file. */
function csv(name, header, rows) {
  const esc = (v) => { const x = String(v ?? ""); return /[",\n]/.test(x) ? `"${x.replaceAll('"', '""')}"` : x; };
  download(name, [header, ...rows].map((r) => r.map(esc).join(",")).join("\r\n"), "text/csv");
}
function download(name, content, type = "text/markdown") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ── Toasts and modals ────────────────────────────────────────────────────────

function toast({ title, body, detail, kind = "info", actions = [], timeout = 7000, id }) {
  const host = $("#toasts"), sevKind = kind.split(" ")[0];
  if (id && host.querySelector(`[data-id="${CSS.escape(id)}"]`)) return () => {};
  let el;
  const close = () => { el.classList.add("out"); setTimeout(() => el.remove(), 180); };
  el = h("div", { class: `toast ${kind}`, role: sevKind === "critical" ? "alert" : "status", dataset: id ? { id } : {} },
    h("div", { class: "t-head" }, SEVERITIES.includes(sevKind) && h("span", { class: `sev sev-${sevKind}` }, glyph(sevKind)), h("span", { text: title }),
      h("button", { class: "x", type: "button", "aria-label": "Dismiss", onClick: close }, icon("x"))),
    body && h("div", { class: "t-body", text: body }),
    detail && h("div", { class: "t-detail", text: detail }),
    actions.length > 0 && h("div", { class: "row wrap" }, actions.map((a) =>
      h("button", { class: `btn sm ${a.kind || ""}`, type: "button", onClick: async () => { close(); await a.onClick(); } }, a.label))));
  host.prepend(el);
  while (host.children.length > 4) host.lastChild.remove();
  if (timeout) setTimeout(() => el.isConnected && close(), timeout);
  return close;
}

function modal({ title, body, actions, wide = false }) {
  const host = $("#modal-host");
  const back = document.activeElement;
  const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } };
  const close = () => { host.replaceChildren(); document.removeEventListener("keydown", esc, true); back?.focus?.(); };
  document.addEventListener("keydown", esc, true);
  const box = h("div", { class: `modal ${wide ? "wide" : ""}`, role: "dialog", "aria-modal": "true", "aria-label": title },
    h("div", { class: "modal-head" }, h("h2", { text: title })),
    h("div", { class: "modal-body" }, body),
    h("div", { class: "modal-foot" }, actions.map((a) => h("button", { class: `btn ${a.kind || ""}`, type: "button", onClick: () => a.onClick(close) }, a.label))));
  host.replaceChildren(box);
  host.onmousedown = (e) => { if (e.target === host) close(); };
  setTimeout(() => (box.querySelector("input:not([type=checkbox]), textarea, select") || box.querySelector(".btn.primary"))?.focus(), 20);
  return close;
}

// ── The tooltip ──────────────────────────────────────────────────────────────
// One per page. Rows lead with the value, key series with a short line.

const tip = {
  show(e, title, rows = [], extra) {
    const el = $("#tip");
    fill(el, title && h("div", { class: "t", text: title }),
      rows.map((r) => r === "-" ? h("div", { class: "sep" }) : h("div", { class: "r" },
        h("i", { class: r.box ? "box" : "", style: { background: r.color || "transparent" } }), h("span", { text: r.label }), h("b", { text: r.value }))),
      extra);
    el.classList.add("on");
    const w = el.offsetWidth, ht = el.offsetHeight;
    let x = e.clientX + 14, y = e.clientY + 14;
    if (x + w > innerWidth - 8) x = e.clientX - w - 14;
    if (y + ht > innerHeight - 8) y = e.clientY - ht - 14;
    el.style.left = `${Math.max(8, x)}px`;
    el.style.top = `${Math.max(8, y)}px`;
  },
  hide() { $("#tip").classList.remove("on"); },
};

// ── Events ───────────────────────────────────────────────────────────────────

function describe(e) {
  switch (e.kind) {
    case "process_start": return e.cmdline || e.image;
    case "process_end": return "Exited";
    case "process_open": return `Opened ${exe(e.target_image)} with access ${e.access || "?"}`;
    case "network": return `${e.dest_host || e.dest_ip}:${e.dest_port}${e.dest_host && e.dest_ip ? ` (${e.dest_ip})` : ""}`;
    case "dns": return `Resolved ${e.dest_host}`;
    case "file_create": return `Wrote ${e.path}`;
    case "file_read": return `Read ${e.path}`;
    case "registry": return `Set ${e.path}${e.value ? ` = ${e.value}` : ""}`;
    case "foreground": return `In front: ${e.app} (${e.category})`;
    case "input": return `${e.active_secs} s of keyboard and mouse input`;
    default: return e.detail || "";
  }
}
const eventProc = (e) => (e.kind === "input" ? "user input" : e.app || exe(e.image) || e.source);
const KIND_LABEL = { process_start: "Process start", process_end: "Process exit", process_open: "Process access", network: "Network", dns: "DNS",
  file_create: "File write", file_read: "File read", registry: "Registry", foreground: "Foreground", input: "Input", auth: "Sign-in" };

// ═════════════════════════════════════════════════════════════════════════════
// 3  Charts
// ═════════════════════════════════════════════════════════════════════════════

/**
 * responsive draws into host at its real width and redraws on resize. The
 * observer is released with the page. Returns a repaint function.
 */
function responsive(host, height, draw) {
  host.style.height = `${height}px`;
  let w = 0;
  const paint = () => {
    w = Math.max(260, Math.floor(host.clientWidth));
    fill(host, draw(w, height));
  };
  const ro = new ResizeObserver(() => { if (Math.floor(host.clientWidth) !== w) paint(); });
  ro.observe(host);
  onLeave(() => ro.disconnect());
  paint();
  return paint;
}

/**
 * chartPanel wraps a chart with a Chart/Table switch: every chart's numbers
 * stay reachable without hovering (and for screen readers).
 */
function chartPanel({ title, sub, height, draw, rows, header, legend, tools }) {
  const host = h("div", { class: "chart" });
  const tbl = h("div", { class: "chart-table" });
  let built = false;
  const p = panel({
    title, sub,
    tools: [tools, seg([["chart", "Chart"], ["table", "Table"]], "chart", (v) => {
      p.classList.toggle("as-table", v === "table");
      if (v === "table" && !built) { built = true; fill(tbl, table({ columns: header, rows: rows(), dense: true })); }
    }, true)],
    body: [host, legend && h("div", { class: "legend chart-legend", style: { marginTop: "12px" } }, legend), tbl],
  });
  requestAnimationFrame(() => responsive(host, height, draw));
  return p;
}

function axisTicks(n, width, minGap = 90) { return Math.max(2, Math.min(n - 1, Math.floor(width / minGap))); }

/** bin folds minute buckets into wider ones for longer ranges. */
function bin(minutes, size) {
  if (size <= 1) return minutes;
  const out = [];
  for (let i = 0; i < minutes.length; i += size) {
    const g = minutes.slice(i, i + size);
    const lanes = [0, 0, 0, 0, 0, 0];
    for (const m of g) (m.lanes || []).forEach((v, k) => { lanes[k] += v; });
    out.push({ t: g[0].t, events: g.reduce((a, m) => a + m.events, 0), lanes, score: Math.max(...g.map((m) => m.score)),
      divergence: Math.max(...g.map((m) => m.divergence)), findings: g.reduce((a, m) => a + m.findings, 0),
      class: g[g.length - 1].class, idle: g[g.length - 1].idle, posture: Math.min(...g.map((m) => m.posture)) });
  }
  return out;
}
/** gaps returns one bucket per minute in [from, to], empty where none. */
function gaps(minutes, from, to) {
  const byKey = new Map(minutes.map((m) => [Math.floor(T(m.t).getTime() / 60000), m]));
  const out = [];
  let last = minutes[0] || { class: "unknown", idle: false, posture: 100 };
  for (let k = Math.floor(from / 60000); k <= Math.floor(to / 60000); k++) {
    const m = byKey.get(k);
    if (m) last = m;
    out.push(m || { t: new Date(k * 60000).toISOString(), events: 0, lanes: [0, 0, 0, 0, 0, 0], score: 0, divergence: 0, findings: 0,
      class: last.class, idle: last.idle, posture: last.posture });
  }
  return out;
}

const LANES = ["Processes", "Network", "Files", "Registry", "Process access", "User input"];
const SEQ = ["var(--seq-0)", "var(--seq-1)", "var(--seq-2)", "var(--seq-3)", "var(--seq-4)", "var(--seq-5)", "var(--seq-6)"];
const seqStep = (v, max) => (v <= 0 ? 0 : Math.min(6, 1 + Math.floor(Math.sqrt(v / Math.max(1, max)) * 5.999)));

/**
 * swimlanes is the console's signature chart: on one time axis, what the
 * person was doing (activity band), what the machine did (one heat lane per
 * kind of activity), how far the two diverged (line, with the severity
 * thresholds marked), and where findings were raised. One crosshair reads
 * every lane at once.
 */
function swimlanes(data, w, ht, { onFinding } = {}) {
  const L = 116, R = 64, top = 4;
  const bandH = 20, laneH = 14, gap = 3, divH = 78, findH = 18, axisH = 20;
  const lanesTop = top + bandH + 10;
  const divTop = lanesTop + LANES.length * (laneH + gap) + 12;
  const findTop = divTop + divH + 6;
  const pw = w - L - R;
  const n = data.length;
  const step = pw / Math.max(1, n);
  const x = (i) => L + i * step;
  const yDiv = (v) => divTop + divH - Math.min(1, v) * divH;
  const max = [0, 1, 2, 3, 4, 5].map((k) => Math.max(1, ...data.map((d) => d.lanes?.[k] || 0)));
  const svg = s("svg", { viewBox: `0 0 ${w} ${ht}`, role: "img", "aria-label": "Activity timeline" });

  // Lane names
  svg.append(s("text", { class: "lane-name", x: 0, y: top + bandH / 2 + 4 }, "Activity"));
  LANES.forEach((name, k) => svg.append(s("text", { class: "lane-name", x: 0, y: lanesTop + k * (laneH + gap) + laneH - 3 }, name)));
  svg.append(s("text", { class: "lane-name", x: 0, y: divTop + 12 }, "Divergence"));
  svg.append(s("text", { class: "lane-name", x: 0, y: findTop + 13 }, "Findings"));

  // Activity band: one run per category, labelled where it fits.
  let a = 0;
  for (let i = 1; i <= n; i++) {
    if (i < n && groupOf(data[i].class) === groupOf(data[a].class)) continue;
    const g = groupOf(data[a].class), x0 = x(a), wd = Math.max(1, x(i) - x0 - (i < n ? 1 : 0));
    svg.append(s("rect", { x: x0, y: top, width: wd, height: bandH, fill: groupColor(g) }));
    if (wd > 74 && g !== "idle" && g !== "unknown") svg.append(s("text", { class: `band-label ${darkLabel(g) ? "dark" : ""}`, x: x0 + 6, y: top + 14 }, GROUP_LABEL[g]));
    else if (wd > 40 && g === "idle") svg.append(s("text", { x: x0 + 6, y: top + 14 }, "Away"));
    a = i;
  }

  // Heat lanes
  const cw = Math.max(1, step - (step > 4 ? 1 : 0));
  LANES.forEach((_, k) => {
    const y = lanesTop + k * (laneH + gap);
    svg.append(s("rect", { x: L, y, width: pw, height: laneH, fill: "var(--seq-0)" }));
    data.forEach((d, i) => {
      const v = d.lanes?.[k] || 0;
      if (v) svg.append(s("rect", { x: x(i), y, width: cw, height: laneH, fill: SEQ[seqStep(v, max[k])] }));
    });
  });

  // Divergence: grid, severity thresholds, line and a light area.
  svg.append(s("line", { class: "axis", x1: L, x2: L + pw, y1: divTop + divH, y2: divTop + divH }));
  for (const [v, label] of [[0.4, "medium"], [0.6, "high"], [0.8, "critical"]]) {
    svg.append(s("line", { class: "ref", x1: L, x2: L + pw, y1: yDiv(v), y2: yDiv(v) }));
    svg.append(s("text", { class: "ref-label", x: L + pw + 6, y: yDiv(v) + 3.5 }, `${label} ${v.toFixed(1)}`));
  }
  if (n > 0) {
    const pts = data.map((d, i) => [x(i) + step / 2, yDiv(d.divergence)]);
    const line = pts.map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(1)} ${py.toFixed(1)}`).join("");
    svg.append(s("path", { d: `${line}L${pts[n - 1][0]} ${yDiv(0)}L${pts[0][0]} ${yDiv(0)}Z`, fill: "var(--accent)", opacity: 0.08 }));
    svg.append(s("path", { d: line, fill: "none", stroke: "var(--accent)", "stroke-width": 1.5, "stroke-linejoin": "round" }));
  }

  // Findings row
  svg.append(s("line", { class: "grid", x1: L, x2: L + pw, y1: findTop + findH / 2, y2: findTop + findH / 2, stroke: "var(--grid)" }));
  data.forEach((d, i) => {
    const sv = d.findings ? sevOf(d.score) || "low" : null;
    if (!sv) return;
    const cx = x(i) + step / 2, cy = findTop + findH / 2;
    const g = s("g", { class: "mark", transform: `translate(${cx - 6} ${cy - 6}) scale(1.2)` }, glyphPath(sv));
    g.addEventListener("click", () => onFinding?.(d));
    svg.append(g);
  });

  // Time axis: ticks on round clock times (every 1, 2, 5, 10, 15, 30 or
  // 60 minutes, or 2, 3, 6 hours), as many as fit.
  if (n > 1) {
    const t0 = T(data[0].t).getTime(), dt = T(data[1].t).getTime() - t0, t1 = t0 + dt * n;
    const fit = Math.max(2, Math.floor(pw / 86));
    const every = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360].find((m) => (t1 - t0) / (m * 60000) <= fit) || 720;
    const ms = every * 60000, off = new Date(t0).getTimezoneOffset() * 60000;
    for (let t = Math.ceil((t0 - off) / ms) * ms + off; t < t1; t += ms) {
      const px = L + ((t - t0) / (t1 - t0)) * pw;
      svg.append(s("line", { class: "axis", x1: px, x2: px, y1: findTop + findH, y2: findTop + findH + 4 }));
      svg.append(s("text", { x: px, y: ht - 5, "text-anchor": "middle" }, hm(t)));
    }
  }

  // One crosshair, one tooltip with every lane.
  const cursor = s("line", { class: "cursor", y1: top, y2: findTop + findH, x1: 0, x2: 0, visibility: "hidden" });
  const hit = s("rect", { class: "hit", x: L, y: top, width: pw, height: findTop + findH - top });
  hit.addEventListener("pointermove", (e) => {
    const r = svg.getBoundingClientRect();
    const i = Math.max(0, Math.min(n - 1, Math.floor((((e.clientX - r.left) / r.width) * w - L) / step)));
    const d = data[i];
    const cx = x(i) + step / 2;
    cursor.setAttribute("x1", cx);
    cursor.setAttribute("x2", cx);
    cursor.setAttribute("visibility", "visible");
    const end = data[i + 1] ? hm(data[i + 1].t) : "now";
    tip.show(e, `${hm(d.t)} to ${end}`, [
      { label: d.idle ? "Away" : GROUP_LABEL[groupOf(d.class)], value: "", color: groupColor(d.class), box: true }, "-",
      ...LANES.map((name, k) => ({ label: name, value: grouped(d.lanes?.[k] || 0), color: SEQ[Math.max(2, seqStep(d.lanes?.[k] || 0, max[k]))], box: true })), "-",
      { label: "Peak divergence", value: two(d.divergence), color: "var(--accent)" },
      d.findings ? { label: "Findings raised", value: String(d.findings), color: `var(--${sevOf(d.score) || "low"})`, box: true } : null,
    ].filter(Boolean));
  });
  hit.addEventListener("pointerleave", () => { tip.hide(); cursor.setAttribute("visibility", "hidden"); });
  svg.append(hit, cursor);
  // markers above the hit layer so they stay clickable
  for (const m of svg.querySelectorAll(".mark")) svg.append(m);
  return svg;
}
function glyphPath(sv) {
  const fill = `var(--${sv})`;
  if (sv === "critical") return s("path", { d: "M5 .3 9.7 5 5 9.7.3 5z", fill, stroke: "var(--surface)", "stroke-width": 1 });
  if (sv === "high") return s("path", { d: "M5 .6 9.6 9.2H.4z", fill, stroke: "var(--surface)", "stroke-width": 1 });
  if (sv === "low") return s("circle", { cx: 5, cy: 5, r: 3.6, fill: "var(--surface)", stroke: fill, "stroke-width": 2.2 });
  return s("circle", { cx: 5, cy: 5, r: 4.4, fill, stroke: "var(--surface)", "stroke-width": 1 });
}

/** lineChart: one series, optional threshold bands, crosshair tooltip. */
function lineChart(points, w, ht, { min = 0, max = 100, color = "var(--accent)", fmt = String, label = "Value", bands = [] } = {}) {
  const pad = { l: 36, r: 12, t: 8, b: 22 };
  const pw = w - pad.l - pad.r, ph = ht - pad.t - pad.b;
  const n = points.length;
  const x = (i) => pad.l + (n <= 1 ? pw / 2 : (i / (n - 1)) * pw);
  const y = (v) => pad.t + ph - ((v - min) / (max - min || 1)) * ph;
  const svg = s("svg", { viewBox: `0 0 ${w} ${ht}`, role: "img", "aria-label": label });
  for (const b of bands) svg.append(s("rect", { x: pad.l, width: pw, y: y(b.to), height: y(b.from) - y(b.to), fill: b.color, opacity: 0.07 }));
  const grid = s("g", { class: "grid" });
  for (const v of [min, (min + max) / 2, max]) {
    grid.append(s("line", { x1: pad.l, x2: w - pad.r, y1: y(v), y2: y(v) }));
    svg.append(s("text", { x: pad.l - 8, y: y(v) + 3.5, "text-anchor": "end" }, fmt(Math.round(v))));
  }
  svg.append(grid, s("line", { class: "axis", x1: pad.l, x2: w - pad.r, y1: y(min), y2: y(min) }));
  if (!n) return svg;
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.v).toFixed(1)}`).join("");
  svg.append(s("path", { d: line, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round" }));
  const shown = new Set();
  const ticks = n === 1 ? 0 : axisTicks(n, pw, 110);
  for (let k = 0; k <= ticks; k++) {
    const i = ticks ? Math.round((k / ticks) * (n - 1)) : 0;
    if (shown.has(i)) continue;
    shown.add(i);
    svg.append(s("text", { x: x(i), y: ht - 5, "text-anchor": n === 1 ? "middle" : k === 0 ? "start" : k === ticks ? "end" : "middle" }, points[i].tick || points[i].label));
  }
  const cursor = s("line", { class: "cursor", y1: pad.t, y2: pad.t + ph, x1: 0, x2: 0, visibility: "hidden" });
  const dot = s("circle", { r: 4, cx: 0, cy: 0, fill: color, stroke: "var(--surface)", "stroke-width": 2, visibility: "hidden" });
  const hit = s("rect", { class: "hit", x: pad.l, y: pad.t, width: pw, height: ph });
  hit.addEventListener("pointermove", (e) => {
    const r = svg.getBoundingClientRect();
    const i = Math.max(0, Math.min(n - 1, Math.round(((((e.clientX - r.left) / r.width) * w - pad.l) / pw) * (n - 1))));
    for (const a of ["x1", "x2"]) cursor.setAttribute(a, x(i));
    dot.setAttribute("cx", x(i)); dot.setAttribute("cy", y(points[i].v));
    cursor.setAttribute("visibility", "visible"); dot.setAttribute("visibility", "visible");
    tip.show(e, points[i].label, [{ label, value: fmt(points[i].v), color }]);
  });
  hit.addEventListener("pointerleave", () => { tip.hide(); cursor.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); });
  svg.append(cursor, dot, hit);
  return svg;
}

/** barChart: vertical bars, stacked when a bar has several parts. */
function barChart(bars, w, ht, { label = "" } = {}) {
  const pad = { l: 36, r: 8, t: 8, b: 22 };
  const pw = w - pad.l - pad.r, ph = ht - pad.t - pad.b;
  const max = Math.max(1, ...bars.map((b) => b.parts.reduce((a, p) => a + p.v, 0)));
  const nice = niceMax(max);
  const step = pw / Math.max(1, bars.length);
  const bw = Math.min(32, Math.max(2, step * 0.62));
  const y = (v) => pad.t + ph - (v / nice) * ph;
  const svg = s("svg", { viewBox: `0 0 ${w} ${ht}`, role: "img", "aria-label": label });
  const grid = s("g", { class: "grid" });
  for (const v of [0, nice / 2, nice]) {
    grid.append(s("line", { x1: pad.l, x2: w - pad.r, y1: y(v), y2: y(v) }));
    svg.append(s("text", { x: pad.l - 8, y: y(v) + 3.5, "text-anchor": "end" }, grouped(Math.round(v))));
  }
  svg.append(grid);
  const every = Math.ceil(bars.length / Math.max(1, Math.floor(pw / 44)));
  bars.forEach((b, i) => {
    const cx = pad.l + step * i + step / 2;
    let acc = 0;
    const parts = b.parts.filter((p) => p.v > 0);
    parts.forEach((p, j) => {
      const hgt = (p.v / nice) * ph;
      const isTop = j === parts.length - 1;
      const yy = pad.t + ph - acc - hgt;
      // 2px surface gap between stacked segments; the top end is rounded.
      const r = s("rect", { class: "cell", x: cx - bw / 2, y: yy + (j ? 0 : 0), width: bw, height: Math.max(1, hgt - (j < parts.length - 1 ? 2 : 0)), rx: isTop ? 2 : 0, fill: p.color });
      r.addEventListener("pointermove", (e) => tip.show(e, b.label, b.parts.map((q) => ({ label: q.name, value: grouped(q.v), color: q.color, box: true }))));
      r.addEventListener("pointerleave", tip.hide);
      svg.append(r);
      acc += hgt;
    });
    if (i % every === 0) svg.append(s("text", { x: cx, y: ht - 5, "text-anchor": "middle" }, b.tick || b.label));
  });
  svg.append(s("line", { class: "axis", x1: pad.l, x2: w - pad.r, y1: y(0), y2: y(0) }));
  return svg;
}
function niceMax(v) {
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

/** heatGrid: rows × columns of cells on the sequential ramp. */
function heatGrid({ rows, cols, value, tipFor, mark, w, ht }) {
  const L = 44, top = 4, b = 20;
  const cw = (w - L) / cols.length, ch = (ht - top - b) / rows.length;
  const max = Math.max(1, ...rows.flatMap((_, r) => cols.map((_, c) => value(r, c))));
  const svg = s("svg", { viewBox: `0 0 ${w} ${ht}`, role: "img", "aria-label": "Heat grid" });
  rows.forEach((rl, r) => {
    svg.append(s("text", { x: 0, y: top + r * ch + ch / 2 + 4 }, rl));
    cols.forEach((_, c) => {
      const v = value(r, c);
      const rect = s("rect", { class: "cell", x: L + c * cw + 1, y: top + r * ch + 1, width: Math.max(1, cw - 2), height: Math.max(1, ch - 2), rx: 1, fill: SEQ[seqStep(v, max)] });
      rect.addEventListener("pointermove", (e) => tip.show(e, ...tipFor(r, c, v)));
      rect.addEventListener("pointerleave", tip.hide);
      svg.append(rect);
      const m = mark?.(r, c);
      if (m) {
        const g = s("g", { transform: `translate(${L + c * cw + cw / 2 - 4} ${top + r * ch + ch / 2 - 4}) scale(.8)`, style: { pointerEvents: "none" } }, glyphPath(m));
        svg.append(g);
      }
    });
  });
  const every = Math.ceil(cols.length / Math.max(1, Math.floor((w - L) / 36)));
  cols.forEach((cl, c) => { if (c % every === 0) svg.append(s("text", { x: L + c * cw + cw / 2, y: ht - 5, "text-anchor": "middle" }, cl)); });
  return svg;
}
function seqLegend(lo = "Less", hi = "More") {
  return h("span", { class: "heat-legend" }, lo, " ", SEQ.slice(1).map((c) => h("i", { style: { background: c } })), " ", hi);
}

/** signalChart: one finding's signals by time and score, over its activity. */
function signalChart(f, intents, w, ht) {
  const pad = { l: 36, r: 64, t: 30, b: 22 };
  const pw = w - pad.l - pad.r, ph = ht - pad.t - pad.b;
  const sigs = (f.signals || []).map((x) => ({ ...x, ts: T(x.time).getTime() }));
  const t0 = Math.min(...sigs.map((x) => x.ts)) - 15000, t1 = Math.max(...sigs.map((x) => x.ts)) + 15000;
  const xs = (t) => pad.l + ((t - t0) / Math.max(1, t1 - t0)) * pw;
  const y = (v) => pad.t + ph - v * ph;
  const svg = s("svg", { viewBox: `0 0 ${w} ${ht}`, role: "img", "aria-label": "Signals by time and score" });
  // activity band
  const ch = (intents || []).map((i) => ({ ...i, ts: T(i.t).getTime() })).sort((a, b) => a.ts - b.ts);
  const segs = [];
  for (let i = 0; i < ch.length; i++) {
    const a = Math.max(t0, ch[i].ts), b = Math.min(t1, i + 1 < ch.length ? ch[i + 1].ts : t1);
    if (b > a) segs.push({ a, b, c: ch[i].class, label: ch[i].label });
  }
  if (!segs.length) segs.push({ a: t0, b: t1, c: f.intent?.class, label: f.intent?.label });
  for (const sg of segs) {
    const r = s("rect", { x: xs(sg.a), y: 4, width: Math.max(1, xs(sg.b) - xs(sg.a) - 1), height: 14, fill: groupColor(sg.c) });
    r.addEventListener("pointermove", (e) => tip.show(e, "Activity", [{ label: cap(sg.label || GROUP_LABEL[groupOf(sg.c)]), value: "", color: groupColor(sg.c), box: true }]));
    r.addEventListener("pointerleave", tip.hide);
    svg.append(r);
  }
  const grid = s("g", { class: "grid" });
  for (const v of [0, 0.5, 1]) {
    grid.append(s("line", { x1: pad.l, x2: pad.l + pw, y1: y(v), y2: y(v) }));
    svg.append(s("text", { x: pad.l - 8, y: y(v) + 3.5, "text-anchor": "end" }, v.toFixed(1)));
  }
  svg.append(grid);
  for (const [v, label] of [[0.4, "medium"], [0.6, "high"], [0.8, "critical"]]) {
    svg.append(s("line", { class: "ref", x1: pad.l, x2: pad.l + pw, y1: y(v), y2: y(v) }));
    svg.append(s("text", { class: "ref-label", x: pad.l + pw + 6, y: y(v) + 3.5 }, label));
  }
  if (sigs.length > 1) {
    const d = sigs.map((sg, i) => `${i ? "L" : "M"}${xs(sg.ts).toFixed(1)} ${y(sg.divergence).toFixed(1)}`).join("");
    svg.append(s("path", { d, fill: "none", stroke: "var(--accent)", "stroke-width": 1.5 }));
  }
  for (const sg of sigs) {
    const sv = sevOf(sg.score) || "low";
    const g = s("g", { class: "mark", transform: `translate(${xs(sg.ts) - 7} ${y(sg.score) - 7}) scale(1.4)` }, glyphPath(sv));
    const hitc = s("circle", { cx: 5, cy: 5, r: 8, fill: "transparent" });
    g.append(hitc);
    g.addEventListener("pointermove", (e) => tip.show(e, clock(sg.time), [
      { label: "Score", value: two(sg.score), color: `var(--${sv})`, box: true },
      { label: "Divergence", value: two(sg.divergence), color: "var(--accent)" },
      { label: "Novelty", value: two(sg.novelty), color: "transparent" }], h("div", { style: { marginTop: "6px", color: "var(--ink)" }, text: cap(sg.behaviour.summary) })));
    g.addEventListener("pointerleave", tip.hide);
    svg.append(g);
  }
  const ticks = Math.max(2, Math.min(6, Math.floor(pw / 110)));
  for (let k = 0; k <= ticks; k++) {
    const t = t0 + (k / ticks) * (t1 - t0);
    svg.append(s("text", { x: xs(t), y: ht - 5, "text-anchor": k === 0 ? "start" : k === ticks ? "end" : "middle" }, clock(t)));
  }
  return svg;
}

/** spark: a small line for a summary cell. */
function spark(values, w = 120, ht = 24) {
  const svg = s("svg", { viewBox: `0 0 ${w} ${ht}`, preserveAspectRatio: "none", "aria-hidden": "true", style: { width: "100%", height: `${ht}px`, display: "block" } });
  if (values.length < 2) return svg;
  const max = Math.max(...values, 1);
  const d = values.map((v, i) => `${i ? "L" : "M"}${((i / (values.length - 1)) * w).toFixed(1)} ${(ht - 2 - (v / max) * (ht - 4)).toFixed(1)}`).join("");
  svg.append(s("path", { d, fill: "none", stroke: "var(--accent)", "stroke-width": 1.5, "vector-effect": "non-scaling-stroke" }));
  return svg;
}

// ═════════════════════════════════════════════════════════════════════════════
// 4  Pages
// ═════════════════════════════════════════════════════════════════════════════

const views = {};
let current = "overview";
const goto = (path) => { location.hash = `#/${path}`; };

// ── Overview ─────────────────────────────────────────────────────────────────

const RANGES = [[60, "1 hour"], [360, "6 hours"], [1440, "24 hours"]];

views.overview = {
  crumb: "Monitor", title: "Overview",
  desc: "The current assessment of this computer: what the user is doing, what the machine is doing, and where they disagree.",
  actions() {
    return [h("span", { class: "faint small", text: "Time range" }), seg(RANGES, store.range, (v) => { store.range = v; this.timeline(); })];
  },
  render(root) {
    const st = store.state;
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary", id: "ov-summary" },
        h("div", { class: "sum-cell wide" },
          h("div", { class: "sum-label", text: "Security posture" }),
          h("div", { class: "posture", style: { marginTop: "4px" } },
            h("span", { class: "posture-band", id: "ov-band" }),
            h("div", {}, h("div", { class: "posture-score" }, h("span", { id: "ov-score" }), h("small", { text: " / 100" })),
              h("div", { class: "row small" }, h("span", { class: "delta", id: "ov-delta" }), h("span", { class: "faint", id: "ov-delta-note" })))),
          h("div", { class: "status-line", id: "ov-status" })),
        cell({ label: "Open findings", value: h("span", { id: "ov-open" }), note: h("span", { id: "ov-open-note" }) }),
        cell({ label: "Waiting for you", value: h("span", { id: "ov-wait" }), note: h("span", { id: "ov-wait-note" }) }),
        cell({ label: "Current activity", valueClass: "text", value: h("span", { id: "ov-intent" }),
          note: h("div", { class: "row" }, h("div", { style: { flex: 1 } }, meter(0, "", "ov-conf")), h("span", { class: "tnum", id: "ov-conf-v" })) }),
        cell({ label: "Events per minute", value: h("span", { id: "ov-rate" }), note: h("div", { id: "ov-spark" }) })),

      h("section", { class: "panel mt", id: "ov-tl-panel" },
        h("div", { class: "panel-head" }, h("div", {}, h("h2", { class: "panel-title", text: "Activity timeline" }),
          h("div", { class: "panel-sub", id: "ov-tl-sub", text: "Loading" })),
          h("div", { class: "panel-tools" }, h("span", { class: "faint small", text: "Declared task" }), taskPicker(st))),
        h("div", { class: "panel-body" }, h("div", { class: "chart", id: "ov-tl" })),
        h("div", { class: "lanes-legend", id: "ov-tl-legend" })),

      h("div", { class: "grid g-12 mt" },
        h("section", { class: "panel s-8" },
          h("div", { class: "panel-head" }, h("div", {}, h("h2", { class: "panel-title", text: "Work queue" }), h("div", { class: "panel-sub", text: "Questions, approvals and urgent findings, most urgent first" }))),
          h("div", { class: "panel-body flush" }, h("div", { class: "table-wrap", id: "ov-queue" }))),
        h("div", { class: "s-4 col", style: { gap: "16px" } },
          panel({ title: "Techniques observed", sub: "From active findings", flush: true, body: h("div", { id: "ov-tech" }) }),
          panel({ title: "Most active processes", sub: "Events in the last 15 minutes", body: h("div", { id: "ov-procs" }) })))));
    this.patch();
    this.queue();
    this.side();
    this.timeline(true);
  },

  async timeline(first = false) {
    const host = $("#ov-tl");
    if (!host) return;
    $("#ov-tl-panel").classList.toggle("loading", !first); // refetch keeps the frame
    const tl = await api.get(`/api/timeline?minutes=${store.range}`).catch(() => null);
    if (!tl || !$("#ov-tl")) return;
    $("#ov-tl-panel").classList.remove("loading");
    const to = Date.now();
    const firstT = tl.minutes.length ? T(tl.minutes[0].t).getTime() : to;
    const from = Math.max(to - store.range * 60000, Math.min(firstT - 120000, to - 15 * 60000));
    this.data = bin(gaps(tl.minutes, from, to), store.range <= 60 ? 1 : store.range <= 360 ? 5 : 15);
    this.posture0 = tl.minutes.length ? tl.minutes[0].posture : null;
    const events = this.data.reduce((a, d) => a + d.events, 0);
    const peak = Math.max(0, ...this.data.map((d) => d.divergence));
    const raised = this.data.reduce((a, d) => a + d.findings, 0);
    text("#ov-tl-sub", `${grouped(events)} events, peak divergence ${two(peak)}, ${raised} finding${raised === 1 ? "" : "s"} raised in the last ${span(to - from)}`);
    const seen = [...new Set(this.data.map((d) => groupOf(d.class)))];
    fill($("#ov-tl-legend"),
      h("div", { class: "legend" }, seen.map((g) => h("span", {}, h("i", { style: { background: `var(--c-${g})` } }), GROUP_LABEL[g]))),
      h("span", { class: "seq-scale" }, "Events", seqLegend("", "")),
      h("div", { class: "legend" }, h("span", {}, h("i", { class: "line", style: { background: "var(--accent)" } }), "Divergence"),
        SEVERITIES.map((sv) => h("span", {}, h("span", { class: `sev sev-${sv}` }, glyph(sv)), cap(sv)))));
    if (!this.paint || first) this.paint = responsive(host, 262, (w, ht) => swimlanes(this.data, w, ht, { onFinding: (d) => this.jump(d) }));
    else this.paint();
    this.patch();
  },

  /** jump opens the finding raised nearest to a marker's time. */
  jump(d) {
    const t = T(d.t).getTime();
    const f = [...store.findings].sort((a, b) => Math.abs(T(a.created) - t) - Math.abs(T(b.created) - t))[0];
    if (f) goto(`findings/${f.id}`);
  },

  patch() {
    const st = store.state;
    if (!st || !$("#ov-score")) return;
    const p = st.posture;
    text("#ov-score", String(p));
    $("#ov-band").style.background = p >= 85 ? "var(--ok)" : p >= 60 ? "var(--medium)" : p >= 35 ? "var(--high)" : "var(--critical)";
    if (this.posture0 !== null && this.posture0 !== undefined) {
      const d = p - this.posture0;
      const el = $("#ov-delta");
      el.className = `delta ${d < 0 ? "down" : d > 0 ? "up" : "flat"}`;
      text(el, d === 0 ? "No change" : `${d > 0 ? "+" : "−"}${Math.abs(d)}`);
      text("#ov-delta-note", `over the last ${RANGES.find((r) => r[0] === store.range)?.[1]}`);
    }
    const f = st.findings;
    text("#ov-status", f.critical ? `${f.critical} critical finding${f.critical > 1 ? "s" : ""} open. Review the work queue.` : f.high ? `${f.high} high-severity finding${f.high > 1 ? "s" : ""} open.`
      : f.open ? "Open findings are low or medium severity." : st.trusted ? "No open findings. All sensors reporting." : "No open findings, but a sensor is not reporting.");
    text("#ov-open", String(f.open));
    fill($("#ov-open-note"), f.open ? h("span", { class: "row", style: { gap: "10px" } }, SEVERITIES.filter((k) => f[k]).map((k) => h("span", { class: `sev sm sev-${k}` }, glyph(k), `${f[k]} ${k}`))) : "None");
    const waits = st.actions.awaiting + st.questions.pending;
    text("#ov-wait", String(waits));
    text("#ov-wait-note", waits ? `${st.actions.awaiting} approval${st.actions.awaiting === 1 ? "" : "s"}, ${st.questions.pending} question${st.questions.pending === 1 ? "" : "s"}` : "Nothing waiting");
    text("#ov-intent", st.intent.idle ? "Away from the computer" : cap(st.intent.label));
    setMeter("#ov-conf", st.intent.confidence);
    text("#ov-conf-v", pct(st.intent.confidence));
    text("#ov-rate", grouped(st.events.per_min));
    fill($("#ov-spark"), spark(store.rate));
    const sel = $("#ov-task");
    if (sel && document.activeElement !== sel) sel.value = st.intent.declared || "";
  },

  queue() {
    const host = $("#ov-queue");
    if (!host) return;
    const items = [];
    for (const q of store.questions.filter((x) => !x.answered)) items.push({ kind: "Question", sev: q.severity, title: q.text, t: q.created, q, open: () => goto(`findings/${q.finding_id}`) });
    for (const a of store.actions.filter((x) => x.status === "awaiting_confirmation" || x.status === "proposed"))
      items.push({ kind: `Approval, ${a.tier_name}`, sev: a.tier >= 3 ? "critical" : "high", title: a.title, t: a.log?.[0]?.time || a.created, a, open: () => goto(`findings/${a.finding_id}`) });
    const asked = new Set(items.filter((i) => i.q).map((i) => i.q.finding_id));
    for (const f of store.findings.filter((x) => active(x) && RANK[x.severity] >= 3 && !asked.has(x.id)))
      items.push({ kind: "Finding", sev: f.severity, title: f.title, t: f.updated, f, open: () => goto(`findings/${f.id}`) });
    items.sort((a, b) => (RANK[b.sev] || 0) - (RANK[a.sev] || 0) || T(a.t) - T(b.t));
    fill(host, table({
      rows: items.slice(0, 8), empty: "Nothing needs your attention",
      onRow: (r) => r.open(),
      rowClass: () => "queue-row",
      columns: [
        { key: "bar", label: "", render: (r) => h("span", { class: "queue-bar", style: { background: `var(--${r.sev || "low"})` } }) },
        { key: "title", label: "Item", render: (r) => h("div", { style: { padding: "6px 0" } }, h("div", { class: "small faint", text: r.kind }), h("div", { text: r.title })) },
        { key: "sev", label: "Severity", render: (r) => sev(r.sev, true) },
        { key: "t", label: "Waiting", render: (r) => h("span", { class: "faint nowrap", text: age(r.t) }) },
        { key: "do", label: "", render: (r) => r.q ? h("div", { class: "row", onClick: (e) => e.stopPropagation() },
          h("button", { class: "btn sm", type: "button", onClick: () => answer(r.q.id, "expected") }, "That was me"),
          h("button", { class: "btn sm danger", type: "button", onClick: () => answer(r.q.id, "unexpected") }, "Not me"))
          : h("button", { class: "btn sm ghost", type: "button", onClick: (e) => { e.stopPropagation(); r.open(); } }, r.a ? "Review" : "Investigate", icon("arrow")) },
      ],
    }));
  },

  side() {
    const tHost = $("#ov-tech");
    if (!tHost) return;
    const techs = new Map();
    for (const f of store.findings.filter(active)) for (const t of f.techniques || []) {
      const x = techs.get(t) || { id: t, n: 0, sev: "low" };
      x.n++;
      if ((RANK[f.severity] || 0) > (RANK[x.sev] || 0)) x.sev = f.severity;
      techs.set(t, x);
    }
    const list = [...techs.values()].sort((a, b) => RANK[b.sev] - RANK[a.sev] || b.n - a.n).slice(0, 6);
    fill(tHost, list.length ? table({ rows: list, dense: true, columns: [
      { key: "id", label: "Technique", render: (r) => h("a", { href: attackURL(r.id), target: "_blank", rel: "noopener noreferrer", class: "mono", text: r.id }) },
      { key: "nm", label: "Name", render: (r) => h("span", { class: "ellipsis", style: { display: "block", maxWidth: "180px" }, text: store.techNames[r.id] || "" }) },
      { key: "sev", label: "Worst", render: (r) => h("span", { class: `sev sm sev-${r.sev}` }, glyph(r.sev)) },
    ] }) : empty("No techniques observed", "Active findings list their ATT&CK techniques here."));
    const pHost = $("#ov-procs");
    const since = Date.now() - 15 * 60000;
    const counts = new Map();
    for (const e of store.events) {
      if (T(e.time).getTime() < since) break;
      if (e.kind === "input" || e.kind === "foreground") continue;
      const k = eventProc(e);
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    const top = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 6);
    const max = Math.max(1, ...top.map((x) => x[1]));
    fill(pHost, top.length ? h("div", { class: "col", style: { gap: "10px" } }, top.map(([name, n]) => h("div", {},
      h("div", { class: "row small" }, h("span", { class: "mono ellipsis", text: name }), h("span", { class: "spacer" }), h("span", { class: "tnum muted", text: grouped(n) })),
      h("div", { style: { marginTop: "4px" } }, meter(n / max)))))
      : empty("No recent activity", null, "inbox"));
  },

  on(type) {
    if (type === "state" || type === "intent") this.patch();
    if (type === "state" && Date.now() - (this.lastTl || 0) > 20000) { this.lastTl = Date.now(); this.timeline(); this.side(); }
    if (type === "finding") { this.queue(); this.side(); clearTimeout(this.tlTimer); this.tlTimer = setTimeout(() => this.timeline(), 700); }
    if (type === "question" || type === "action") this.queue();
  },
};

function taskPicker(st) {
  return h("select", { class: "input", id: "ov-task", style: { width: "auto", height: "28px", fontSize: "12.5px" },
    title: "Declare what you are about to do, for four hours",
    onChange: (e) => run(async () => {
      await api.post("/api/task", { task: e.target.value });
      toast({ title: e.target.value ? "Task declared" : "Declaration cleared", body: e.target.value ? `Activity is weighed against “${e.target.value}” for the next four hours.` : "Activity is weighed against observed behaviour only.", kind: "ok" });
    }) },
  h("option", { value: "", text: "None" }),
  (store.tasks || []).map((t) => h("option", { value: t, text: cap(t), selected: st?.intent.declared === t })));
}

async function answer(id, ans) {
  await run(async () => {
    await api.post(`/api/questions/${id}/answer`, { answer: ans });
    toast(ans === "expected"
      ? { title: "Marked as expected", body: "The baseline has learned this activity. Similar activity will not raise a finding.", kind: "ok" }
      : { title: "Marked as not you", body: "The finding is confirmed. Containment actions are listed under Response actions.", kind: "critical" });
  });
}

// ── Activity ─────────────────────────────────────────────────────────────────

const KINDS = ["process_start", "network", "dns", "file_create", "file_read", "registry", "process_open", "foreground", "input"];
const matches = (e) => (store.kinds.size === 0 || store.kinds.has(e.kind)) &&
  (!store.query || `${e.image} ${e.cmdline} ${e.path} ${e.dest_host} ${e.dest_ip} ${e.app} ${e.pid}`.toLowerCase().includes(store.query));
const ROW_H = 32;

views.activity = {
  crumb: "Monitor", title: "Activity",
  desc: "Every event from every sensor, normalised. The newest are at the top.",
  actions() {
    return [
      h("button", { class: "btn", type: "button", id: "act-pause", onClick: () => { store.paused = !store.paused; this.pauseBtn(); if (!store.paused) this.refresh(); } }),
      h("button", { class: "btn", type: "button", onClick: () => this.export() }, icon("download"), "Export CSV"),
    ];
  },
  pauseBtn() { const b = $("#act-pause"); if (b) fill(b, icon(store.paused ? "play" : "pause"), store.paused ? "Resume" : "Pause"); b?.classList.toggle("primary", store.paused); },
  render(root) {
    this.rows = store.events.filter(matches);
    const counts = {};
    for (const e of store.events) counts[e.kind] = (counts[e.kind] || 0) + 1;
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "filterbar" },
        h("div", { class: "search-field", style: { width: "320px" } }, icon("search"),
          h("input", { class: "input", type: "search", placeholder: "Filter by program, path, host or PID", value: store.query, "aria-label": "Filter events",
            onInput: (e) => { store.query = e.target.value.toLowerCase(); this.refresh(); } })),
        h("span", { class: "label", style: { marginLeft: "8px" }, text: "Kind" }),
        KINDS.map((k) => h("button", { class: "chip", type: "button", "aria-pressed": String(store.kinds.has(k)),
          onClick: (e) => { store.kinds.has(k) ? store.kinds.delete(k) : store.kinds.add(k); e.currentTarget.setAttribute("aria-pressed", String(store.kinds.has(k))); this.refresh(); } },
        KIND_LABEL[k], h("span", { class: "n", text: grouped(counts[k] || 0) })))),
      h("div", { class: "split-h" },
        h("section", { class: "panel" },
          h("div", { class: "panel-head" }, h("h2", { class: "panel-title", text: "Event stream" }), h("span", { class: "panel-sub", id: "act-count" })),
          h("div", { class: "vt", id: "vt", role: "grid", "aria-rowcount": this.rows.length },
            h("div", { class: "vt-head", role: "row" }, ["Time", "Kind", "Process", "PID", "Detail", "User"].map((x) => h("div", { role: "columnheader", text: x }))),
            h("div", { id: "vt-space", style: { position: "relative" } }))),
        h("section", { class: "panel inspector" }, h("div", { class: "panel-head" }, h("h2", { class: "panel-title", text: "Event details" })), h("div", { class: "panel-body", id: "inspector" })))));
    this.pauseBtn();
    const vt = $("#vt");
    let raf = 0;
    vt.addEventListener("scroll", () => { cancelAnimationFrame(raf); raf = requestAnimationFrame(() => this.window()); }, { passive: true });
    const ro = new ResizeObserver(() => this.window());
    ro.observe(vt);
    onLeave(() => ro.disconnect());
    this.refresh();
    this.inspect(store.selectedEvent);
  },
  refresh() {
    if (!$("#vt")) return;
    this.rows = store.events.filter(matches);
    text("#act-count", `${grouped(this.rows.length)} of ${grouped(store.events.length)} kept in view${store.paused ? ", paused" : ""}`);
    $("#vt-space").style.height = `${this.rows.length * ROW_H}px`;
    this.drawn = null;
    this.window();
  },
  /** window renders only the rows in view (plus a margin). */
  window(fresh = 0) {
    const vt = $("#vt");
    if (!vt) return;
    const first = Math.max(0, Math.floor(vt.scrollTop / ROW_H) - 8);
    const last = Math.min(this.rows.length, Math.ceil((vt.scrollTop + vt.clientHeight) / ROW_H) + 8);
    const key = `${first}:${last}:${this.rows.length}`;
    if (this.drawn === key && !fresh) return;
    this.drawn = key;
    const space = $("#vt-space");
    const out = [];
    for (let i = first; i < last; i++) {
      const e = this.rows[i];
      out.push(h("div", { class: `vt-row ${i < fresh ? "fresh" : ""} ${store.selectedEvent === e ? "selected" : ""}`, role: "row", style: { top: `${i * ROW_H}px` },
        onClick: (ev) => { store.selectedEvent = e; this.inspect(e); for (const r of $$(".vt-row.selected")) r.classList.remove("selected"); ev.currentTarget.classList.add("selected"); } },
      h("div", { class: "t", text: clock(e.time) }), h("div", {}, h("span", { class: `kind k-${e.kind}`, text: KIND_LABEL[e.kind] || e.kind })),
      h("div", { class: "mono", text: eventProc(e) }), h("div", { class: "mono faint", text: e.pid || "" }),
      h("div", { title: describe(e), text: describe(e) }), h("div", { class: "faint", text: e.user || "" })));
    }
    fill(space, out);
  },
  inspect(e) {
    const host = $("#inspector");
    if (!host) return;
    if (!e) {
      const counts = {};
      for (const x of store.events) counts[x.kind] = (counts[x.kind] || 0) + 1;
      const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]);
      const max = Math.max(1, ...rows.map((r) => r[1]));
      fill(host, h("p", { class: "muted small", text: "Select an event to see every field. Events in view by kind:" }),
        h("div", { class: "col", style: { gap: "10px", marginTop: "12px" } }, rows.map(([k, n]) => h("div", {},
          h("div", { class: "row small" }, h("span", { class: `kind k-${k}`, text: KIND_LABEL[k] || k }), h("span", { class: "spacer" }), h("span", { class: "tnum muted", text: grouped(n) })),
          h("div", { style: { marginTop: "4px" } }, meter(n / max))))));
      return;
    }
    const fields = Object.entries(e).filter(([, v]) => v !== "" && v !== null && v !== undefined && v !== 0);
    fill(host, h("div", { class: "row", style: { marginBottom: "12px" } }, h("span", { class: `kind k-${e.kind}`, text: KIND_LABEL[e.kind] || e.kind }), h("span", { class: "spacer" }),
      h("button", { class: "btn sm ghost", type: "button", onClick: () => { store.selectedEvent = null; this.inspect(null); for (const r of $$(".vt-row.selected")) r.classList.remove("selected"); } }, "Clear")),
    h("dl", { class: "kv" }, fields.flatMap(([k, v]) => [h("dt", { text: human(k) }), h("dd", { text: typeof v === "object" ? JSON.stringify(v) : String(v) })])));
  },
  export() {
    const rows = store.events.filter(matches);
    csv(`palamedes-events-${new Date().toISOString().slice(0, 19).replace(/:/g, "")}.csv`, ["time", "kind", "process", "pid", "detail", "user"],
      rows.map((e) => [e.time, e.kind, eventProc(e), e.pid || "", describe(e), e.user || ""]));
  },
  on(type) {
    if (type !== "event" || store.paused || !$("#vt")) return;
    const e = store.events[0];
    if (!matches(e)) return;
    this.rows.unshift(e);
    if (this.rows.length > MAX_EVENTS) this.rows.length = MAX_EVENTS;
    $("#vt-space").style.height = `${this.rows.length * ROW_H}px`;
    text("#act-count", `${grouped(this.rows.length)} of ${grouped(store.events.length)} kept in view`);
    const vt = $("#vt");
    if (vt.scrollTop > ROW_H) vt.scrollTop += ROW_H; // hold the reader's place
    this.drawn = null;
    this.window(1);
  },
};

// ── Questions ────────────────────────────────────────────────────────────────

views.questions = {
  crumb: "Respond", title: "Questions",
  desc: "When an action could be yours or not, Palamedes asks instead of guessing. Each answer trains the baseline.",
  actions() {
    const b = store.state?.questions.budget;
    return b ? [h("div", { style: { width: "220px" } }, h("div", { class: "row small" }, h("span", { class: "muted", text: "Interruptions today" }), h("span", { class: "spacer" }),
      h("span", { class: "tnum", text: `${b.used} of ${b.limit}` })), h("div", { style: { marginTop: "6px" } }, meter(b.limit ? b.used / b.limit : 0, b.used >= b.limit ? "warn" : "")))] : [];
  },
  render(root) {
    const rows = store.questions.filter((q) => store.qFilter === "all" || (store.qFilter === "pending" ? !q.answered : q.answered));
    const timed = store.questions.filter((q) => q.answered && !isZero(q.answered));
    const mtta = timed.length ? timed.reduce((a, q) => a + (T(q.answered) - T(q.created)), 0) / timed.length : null;
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary" },
        cell({ label: "Waiting for an answer", value: String(store.questions.filter((q) => !q.answered).length), note: "High and critical always interrupt" }),
        cell({ label: "Answered", value: String(timed.length), note: `${store.questions.filter((q) => q.answer === "unexpected").length} marked not you` }),
        cell({ label: "Mean time to answer", value: mtta === null ? "–" : span(mtta), valueClass: mtta === null ? "" : "text", note: "From the question to your answer" })),
      h("div", { class: "filterbar mt" }, seg([["pending", "Waiting"], ["answered", "Answered"], ["all", "All"]], store.qFilter, (v) => { store.qFilter = v; rerender(); }),
        store.org.contact && h("span", { class: "contact-note" }, icon("bell"), "Not sure? Ask ", h("b", { text: store.org.contact }), " before answering.")),
      panel({ flush: true, body: h("div", { class: "table-wrap" }, table({
        rows, sortKey: "created", empty: store.qFilter === "pending" ? "No questions waiting" : "No questions yet",
        columns: [
          { key: "severity", label: "Severity", sort: (q) => RANK[q.severity], render: (q) => sev(q.severity, true), width: "110px" },
          { key: "text", label: "Question", cls: "wrap", render: (q) => h("div", {}, h("div", { style: { fontWeight: 500 }, text: q.text }), h("div", { class: "small faint", text: q.detail })) },
          { key: "created", label: "Asked", sort: (q) => T(q.created).getTime(), render: (q) => h("span", { class: "faint nowrap", text: when(q.created) }), width: "130px" },
          { key: "mode", label: "Delivery", render: (q) => h("span", { class: "faint", text: q.interrupt ? "Interrupted" : "Digest" }), width: "100px" },
          { key: "do", label: "", width: "250px", render: (q) => q.answered
            ? state(q.answer === "expected" ? "That was me" : "Not me", q.answer === "expected" ? "expected" : "confirmed")
            : h("div", { class: "row" },
              h("button", { class: "btn sm", type: "button", onClick: () => answer(q.id, "expected") }, "That was me"),
              h("button", { class: "btn sm danger", type: "button", onClick: () => answer(q.id, "unexpected") }, "Not me"),
              h("button", { class: "btn sm ghost", type: "button", onClick: () => goto(`findings/${q.finding_id}`) }, "Open")) },
        ],
      })) })));
  },
  on(type) { if (type === "question") rerender(); },
};

// ── Response actions ─────────────────────────────────────────────────────────

const WAITING = (a) => a.status === "awaiting_confirmation" || a.status === "proposed";
views.actions = {
  crumb: "Respond", title: "Response actions",
  desc: "Every response Palamedes proposed or took, gated by the operating mode and a permission tier, verified after it ran, and logged.",
  render(root) {
    const st = store.state;
    const waiting = store.actions.filter(WAITING);
    const list = store.aFilter === "waiting" ? waiting : store.actions;
    const by = (x) => store.actions.filter((a) => a.status === x).length;
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary" },
        cell({ label: "Operating mode", value: cap(st?.mode || ""), valueClass: "text",
          note: st?.mode === "execute" ? "T1 runs automatically; T2 needs a click; T3 needs CONFIRM typed" : st?.mode === "assist" ? "Proposes responses; runs none" : "Records only" }),
        cell({ label: "Waiting for approval", value: String(waiting.length) }),
        cell({ label: "Verified", value: String(by("verified")), note: "Checked after running" }),
        cell({ label: "Undone or rejected", value: String(by("undone") + by("rejected")) }),
        cell({ label: "Failed", value: String(by("failed")) })),
      h("div", { class: "filterbar mt" }, seg([["waiting", `Waiting (${waiting.length})`], ["all", `All (${store.actions.length})`]], store.aFilter, (v) => { store.aFilter = v; rerender(); })),
      list.length ? h("div", {}, list.map(actionCard)) : panel({ body: empty(store.aFilter === "waiting" ? "No actions waiting" : "No actions yet", "High and critical findings propose containment here when the mode is Assist or Execute.", "inbox") })));
  },
  on(type) { if (type === "action") rerender(); },
};

const ACTION_STATE = { proposed: ["Proposed", "waiting"], awaiting_confirmation: ["Waiting for approval", "waiting"], running: ["Running", "open"], verified: ["Verified", "expected"],
  failed: ["Failed", "failed"], rejected: ["Rejected", ""], undone: ["Undone", ""] };
function actionCard(a) {
  const [label, cls] = ACTION_STATE[a.status] || [human(a.status), ""];
  const btns = [];
  if (WAITING(a)) {
    btns.push(h("button", { class: "btn sm primary", type: "button", onClick: () => approve(a) }, a.tier >= 3 ? "Approve…" : "Approve"));
    btns.push(h("button", { class: "btn sm", type: "button", onClick: () => run(() => api.post(`/api/actions/${a.id}/reject`)) }, "Reject"));
  }
  if (a.status === "verified" && a.reversible) btns.push(h("button", { class: "btn sm", type: "button", onClick: () => run(() => api.post(`/api/actions/${a.id}/undo`)) }, icon("undo"), "Undo"));
  return h("div", { class: "action-card" },
    h("div", { class: "ac-head" }, h("span", { class: `tier t${a.tier}`, text: `T${a.tier}` }), h("span", { class: "ac-title", text: a.title }), state(label, cls), h("span", { class: "spacer" }), btns),
    h("div", { class: "ac-body" }, h("div", { class: "muted", text: a.reason }),
      h("div", { class: "small faint", style: { marginTop: "4px" } }, `${a.id}, ${a.tier_name}, finding `, h("a", { href: `#/findings/${a.finding_id}`, text: a.finding_id }), `, ${a.executor} executor${a.reversible ? ", reversible" : ""}`),
      (a.log || []).length > 0 && h("ol", { class: "steps" }, a.log.map((x) => h("li", {}, h("time", { text: clock(x.time) }), h("span", { text: x.text }))))));
}
function approve(a) {
  if (store.state?.mode !== "execute") {
    toast({ title: "Execute mode is off", body: "Switch the operating mode to Execute to let Palamedes run approved actions.", kind: "high" });
    return;
  }
  if (a.tier < 3) { run(() => api.post(`/api/actions/${a.id}/confirm`, { phrase: "" })); return; }
  const input = h("input", { class: "input", placeholder: "CONFIRM", autocomplete: "off", spellcheck: "false", "aria-label": "Type CONFIRM" });
  modal({
    title: `Approve: ${a.title}`,
    body: [h("p", { class: "muted", text: a.reason }), h("p", {}, "This is a ", h("b", { text: a.tier_name }), " action. Type ", h("b", { class: "mono", text: "CONFIRM" }), " to approve it."), input],
    actions: [{ label: "Cancel", onClick: (c) => c() },
      { label: "Approve", kind: "primary", onClick: (c) => run(async () => { await api.post(`/api/actions/${a.id}/confirm`, { phrase: input.value }); c(); }) }],
  });
}

// ── ATT&CK coverage ──────────────────────────────────────────────────────────

views.coverage = {
  crumb: "Analyze", title: "ATT&CK coverage",
  desc: "Techniques Palamedes detects with deterministic rules, on the MITRE ATT&CK matrix. Highlighted cells were matched on this computer.",
  async render(root) {
    const [cov, rules] = await Promise.all([api.get("/api/coverage"), store.rules || api.get("/api/rules")]);
    store.rules = rules;
    const seen = cov.techniques.filter((t) => t.hits);
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary" },
        cell({ label: "Techniques covered", value: String(cov.techniques.length), note: `${cov.tactics.length} tactics` }),
        cell({ label: "Detection rules", value: String(cov.rules), note: "Plus divergence scoring for the unknown" }),
        cell({ label: "Matched on this computer", value: String(seen.length), note: seen.length ? `Last ${age(seen.map((t) => t.last).sort().at(-1))}` : "None yet" }),
        cell({ label: "Intrinsic", value: String(cov.techniques.filter((t) => t.intrinsic).length), note: "Never quieted by intent or allow rules" })),
      h("section", { class: "panel mt" },
        h("div", { class: "panel-head" }, h("h2", { class: "panel-title", text: "Matrix" }),
          h("div", { class: "panel-tools" }, h("div", { class: "legend" }, SEVERITIES.map((k) => h("span", {}, h("span", { class: `sev sev-${k}` }, glyph(k)), `Matched, ${k}`)),
            h("span", {}, h("i", { style: { background: "var(--surface)", border: "1px solid var(--line-2)" } }), "Covered")))),
        h("div", { class: "matrix" }, cov.tactics.map((tac) => {
          const ts = cov.techniques.filter((t) => t.tactic === tac);
          return h("div", { class: "tactic" }, h("div", { class: "tactic-head" }, h("b", { text: tac }), h("span", { text: `${ts.length} technique${ts.length === 1 ? "" : "s"}` })),
            ts.map((t) => h("a", { class: `tech ${t.hits ? `hit-${t.severity}` : ""}`, href: attackURL(t.id), target: "_blank", rel: "noopener noreferrer", title: `Rules: ${t.rules.join(", ")}` },
              h("div", { class: "id", text: t.id }), h("div", { class: "nm", text: t.name }),
              h("div", { class: "ft" }, h("span", { text: t.intrinsic ? "Intrinsic" : "Contextual" }), t.hits ? [h("span", { text: "·" }), h("span", { text: `${t.hits} match${t.hits > 1 ? "es" : ""}` })] : null))));
        }))),
      h("div", { class: "grid g-12 mt" },
        panel({ cls: "s-5", title: "How a score is built", body: [
          h("div", { class: "formula", text: "divergence = (1 − compatibility) × (0.4 + 0.6 × confidence) + lineage\nscore      = 1 − (1 − divergence × (0.55 + 0.3 × novelty))\n                 × (1 − detections) × (1 − 0.15 × novelty)" }),
          h("p", { class: "muted small", style: { marginTop: "12px" } }, "Contextual detections are weighed against the user's intent; intrinsic ones are not. Severity bands: critical from 0.80, high from 0.60, medium from 0.40, low from 0.25. Each finding shows its own breakdown.")] }),
        panel({ cls: "s-7", title: "Detection rules", sub: `${rules.length} rules`, flush: true, body: h("div", { class: "table-wrap", style: { maxHeight: "360px" } }, table({
          rows: rules, sortKey: "Severity", dense: true,
          columns: [
            { key: "ID", label: "Rule", cls: "mono", sort: (r) => r.ID },
            { key: "Name", label: "Detection", sort: (r) => r.Name },
            { key: "Technique", label: "Technique", cls: "mono", sort: (r) => r.Technique },
            { key: "Tactic", label: "Tactic", sort: (r) => r.Tactic },
            { key: "Severity", label: "Weight", num: true, sort: (r) => r.Severity, render: (r) => two(r.Severity) },
          ] })) }))));
  },
  on(type) { if (type === "finding") { clearTimeout(this.t); this.t = setTimeout(rerender, 1500); } },
};

// ── Trends ───────────────────────────────────────────────────────────────────

views.trends = {
  crumb: "Analyze", title: "Trends",
  desc: "Posture, activity and findings over the last seven days.",
  async render(root) {
    const tr = await api.get("/api/trends");
    const hours = tr.hours || [];
    const days = new Map();
    for (const x of hours) {
      const k = T(x.t).toDateString();
      if (!days.has(k)) days.set(k, { t: x.t, critical: 0, high: 0, medium: 0, low: 0, events: 0 });
      const d = days.get(k);
      for (const sv of SEVERITIES) d[sv] += x[sv];
      d.events += x.events;
    }
    const dayList = [...days.values()];
    const total = dayList.reduce((a, d) => a + SEVERITIES.reduce((b, k) => b + d[k], 0), 0);
    const worst = hours.reduce((a, x) => (x.posture < a.posture ? x : a), { posture: 101 });
    const ev = hours.reduce((a, x) => a + x.events, 0);
    // Activity by weekday and hour, the punch card.
    const dayKeys = [...new Set(hours.map((x) => T(x.t).toDateString()))].slice(-7);
    const cellOf = new Map(hours.map((x) => [`${T(x.t).toDateString()}|${T(x.t).getHours()}`, x]));
    const timed = store.questions.filter((q) => q.answered && !isZero(q.answered));
    const mtta = timed.length ? timed.reduce((a, q) => a + (T(q.answered) - T(q.created)), 0) / timed.length : null;

    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary" },
        cell({ label: "Findings, 7 days", value: String(total), note: SEVERITIES.filter((k) => dayList.some((d) => d[k])).map((k) => `${dayList.reduce((a, d) => a + d[k], 0)} ${k}`).join(", ") || "None" }),
        cell({ label: "Lowest posture", value: worst.posture <= 100 ? String(worst.posture) : "–", note: worst.t ? `${day(worst.t)}, ${hm(worst.t)}` : "" }),
        cell({ label: "Events, 7 days", value: grouped(ev), note: `${grouped(Math.round(ev / Math.max(1, hours.length)))} per hour on average` }),
        cell({ label: "Mean time to answer", value: mtta === null ? "–" : span(mtta), valueClass: mtta === null ? "" : "text", note: `${timed.length} questions answered` })),
      hours.length === 0 ? panel({ cls: "mt", body: empty("No history yet", "Trends fill in as Palamedes runs. Seven days are kept.", "inbox") }) : [
        h("div", { class: "mt" }, chartPanel({
          title: "Posture by hour", sub: "Lowest posture seen in each hour", height: 200,
          draw: (w, ht) => lineChart(hours.map((x) => ({ v: x.posture, label: `${day(x.t)}, ${hm(x.t)}`, tick: `${dow(x.t)} ${hm(x.t)}` })), w, ht,
            { min: 0, max: 100, label: "Posture", bands: [{ from: 0, to: 35, color: "var(--critical)" }, { from: 35, to: 60, color: "var(--high)" }, { from: 60, to: 85, color: "var(--medium)" }] }),
          header: [{ key: "t", label: "Hour", render: (r) => `${day(r.t)}, ${hm(r.t)}` }, { key: "posture", label: "Posture", num: true }, { key: "events", label: "Events", num: true, render: (r) => grouped(r.events) }],
          rows: () => [...hours].reverse(),
        })),
        h("div", { class: "grid g-12 mt" },
          h("div", { class: "s-7" }, chartPanel({
            title: "Activity by day and hour", sub: "Events per hour; marks show the most severe finding in that hour", height: 230,
            tools: seqLegend(),
            draw: (w, ht) => heatGrid({ w, ht, rows: dayKeys.map((k) => dow(k)), cols: Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0")),
              value: (r, c) => cellOf.get(`${dayKeys[r]}|${c}`)?.events || 0,
              mark: (r, c) => { const x = cellOf.get(`${dayKeys[r]}|${c}`); return x ? SEVERITIES.find((k) => x[k]) : null; },
              tipFor: (r, c, v) => { const x = cellOf.get(`${dayKeys[r]}|${c}`); return [`${day(dayKeys[r])}, ${String(c).padStart(2, "0")}:00`,
                [{ label: "Events", value: grouped(v), color: SEQ[4], box: true }, ...SEVERITIES.filter((k) => x?.[k]).map((k) => ({ label: `${cap(k)} findings`, value: String(x[k]), color: `var(--${k})`, box: true }))]]; } }),
            header: [{ key: "t", label: "Day", render: (r) => day(r.t) }, { key: "events", label: "Events", num: true, render: (r) => grouped(r.events) }],
            rows: () => dayList,
          })),
          h("div", { class: "s-5" }, chartPanel({
            title: "Findings by day", sub: "Stacked by severity", height: 230,
            legend: SEVERITIES.map((k) => h("span", {}, h("i", { style: { background: `var(--${k})` } }), cap(k))),
            draw: (w, ht) => barChart(dayList.map((d) => ({ label: day(d.t), tick: dow(d.t), parts: SEVERITIES.slice().reverse().map((k) => ({ v: d[k], name: cap(k), color: `var(--${k})` })) })), w, ht, { label: "Findings by day" }),
            header: [{ key: "t", label: "Day", render: (r) => day(r.t) }, ...SEVERITIES.map((k) => ({ key: k, label: cap(k), num: true }))],
            rows: () => dayList,
          })))]));
  },
};

// ── Baseline ─────────────────────────────────────────────────────────────────

const BASE_TABS = { spawn: ["Programs started", "Parent", "Program"], dest: ["Destinations", "Program", "Destination"], fs: ["File areas", "Program", "Area"],
  reg: ["Registry", "Program", "Location"], open: ["Process access", "Program", "Target"] };

views.baseline = {
  crumb: "Analyze", title: "Baseline",
  desc: "What normal looks like on this computer, learned from observation. Novelty is measured against it.",
  async render(root) {
    const x = await api.get("/api/baseline");
    this.data = x;
    const st = x.status;
    const days = st.first && st.last ? (T(st.last) - T(st.first)) / 864e5 : 0;
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary" },
        cell({ label: "Status", value: st.stable ? "Stable" : "Learning", valueClass: "text", note: st.explanation }),
        cell({ label: "Behaviours learned", value: grouped(st.features), note: `From ${grouped(st.observed)} observations` }),
        cell({ label: "Days observed", value: h("span", {}, days.toFixed(1), h("small", { text: "of 7" })), note: meter(Math.min(1, days / 7), st.stable ? "ok" : "") }),
        cell({ label: "New on the last day", value: pct(st.new_rate), note: "Under 5% counts as settled" })),
      h("div", { class: "grid g-2 mt" },
        chartPanel({ title: "Program starts by hour of day", height: 190,
          draw: (w, ht) => barChart(x.hours.map((v, i) => ({ label: `${String(i).padStart(2, "0")}:00`, tick: String(i).padStart(2, "0"), parts: [{ v, name: "Program starts", color: "var(--accent)" }] })), w, ht, { label: "Program starts by hour" }),
          header: [{ key: "h", label: "Hour" }, { key: "v", label: "Program starts", num: true }], rows: () => x.hours.map((v, i) => ({ h: `${String(i).padStart(2, "0")}:00`, v })) }),
        chartPanel({ title: "Learning curve", sub: "New behaviours per day; it falls as the baseline settles", height: 190,
          draw: (w, ht) => barChart((x.days || []).map((d) => ({ label: d.day, tick: d.day.slice(5), parts: [{ v: d.new, name: "New behaviours", color: "var(--accent)" }] })), w, ht, { label: "New behaviours per day" }),
          header: [{ key: "day", label: "Day" }, { key: "new", label: "New", num: true }, { key: "total", label: "Total", num: true }], rows: () => x.days || [] })),
      h("section", { class: "panel mt" },
        h("div", { class: "panel-head" }, h("h2", { class: "panel-title", text: "Most frequent behaviours" }),
          h("div", { class: "panel-tools" }, seg(Object.entries(BASE_TABS).filter(([k]) => (x.top[k] || []).length).map(([k, v]) => [k, v[0]]), store.baseTab, (v) => { store.baseTab = v; this.table(); }, true))),
        h("div", { class: "panel-body flush", id: "bl-table" }))));
    this.table();
  },
  table() {
    const k = (this.data.top[store.baseTab] || []).length ? store.baseTab : Object.keys(this.data.top).find((x) => (this.data.top[x] || []).length);
    const rows = this.data.top[k] || [];
    const [, from, to] = BASE_TABS[k] || ["", "From", "To"];
    const max = Math.max(1, ...rows.map((r) => r.count));
    fill($("#bl-table"), h("div", { class: "table-wrap", style: { maxHeight: "420px" } }, table({ rows, sortKey: "count", dense: true, columns: [
      { key: "from", label: from, cls: "mono", sort: (r) => r.from },
      { key: "to", label: to, cls: "mono", sort: (r) => r.to },
      { key: "count", label: "Seen", sort: (r) => r.count, width: "34%", render: (r) => h("div", { class: "row" }, h("div", { style: { flex: 1 } }, meter(r.count / max)), h("span", { class: "tnum muted", style: { width: "56px", textAlign: "right" }, text: grouped(r.count) })) },
    ] })));
  },
};

// ── Evidence ─────────────────────────────────────────────────────────────────

views.evidence = {
  crumb: "Govern", title: "Evidence",
  desc: "An append-only, hash-chained record of every finding, answer, action and setting. Signed checkpoints anchor it.",
  actions() {
    return [h("button", { class: "btn", type: "button", onClick: () => rerender() }, icon("shield"), "Verify chain"),
      h("button", { class: "btn", type: "button", onClick: () => this.sign() }, icon("download"), "Sign checkpoint"),
      h("a", { class: "btn primary", href: "/api/report", download: "" }, icon("report"), "Export report")];
  },
  async sign() {
    await run(async () => {
      const cp = await api.post("/api/evidence/checkpoint");
      download(`palamedes-checkpoint-${String(cp.seq).padStart(6, "0")}.json`, JSON.stringify(cp, null, 2), "application/json");
      toast({ title: "Checkpoint signed", body: `The head of record ${cp.seq} is signed. Store the file somewhere other than this computer.`, kind: "ok" });
      rerender();
    });
  },
  async render(root) {
    const [ev, ver] = await Promise.all([api.get("/api/evidence"), api.post("/api/evidence/verify")]);
    const byKind = {};
    for (const r of ev.records) byKind[r.kind] = (byKind[r.kind] || 0) + 1;
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "grid g-12" },
        panel({ cls: "s-8", title: "Integrity", body: [
          h("div", { class: "integrity" }, h("div", { class: `seal ${ver.ok ? "" : "bad"}` }, icon(ver.ok ? "shield" : "alert")),
            h("div", {}, h("div", { style: { fontWeight: 600, fontSize: "15px" }, text: ver.ok ? "Chain verified" : "Chain broken" }),
              h("div", { class: "muted small", text: ver.ok ? `${grouped(ver.records)} records, every link intact. ${ver.anchored} signed checkpoint${ver.anchored === 1 ? "" : "s"} matched. Verified ${clock(new Date())}.` : `Record ${ver.broken_at}: ${ver.reason}` }))),
          h("div", { class: "small faint", style: { margin: "16px 0 6px" }, text: "Newest records" }),
          h("div", { class: "chain", id: "chain" }, [...ev.records].slice(0, 7).reverse().map((r, i, arr) => [block(r), i < arr.length - 1 && h("span", { class: "link" })]))] }),
        panel({ cls: "s-4", title: "Signing", body: h("dl", { class: "kv" },
          h("dt", { text: "Algorithm" }), h("dd", { text: "Ed25519 over the chain head" }),
          h("dt", { text: "Key at rest" }), h("dd", { text: ev.sealed_at_rest ? "Sealed with Windows DPAPI" : "File permissions" }),
          h("dt", { text: "Checkpoints" }), h("dd", { text: `${(ev.checkpoints || []).length} kept locally` }),
          h("dt", { text: "Public key" }), h("dd", { class: "hash", text: ev.public_key }),
          h("dt", { text: "Log file" }), h("dd", { class: "hash", text: ev.path })) })),
      panel({ cls: "mt", title: "Records", sub: Object.entries(byKind).map(([k, n]) => `${n} ${k}`).join(", "), flush: true,
        tools: h("button", { class: "btn sm", type: "button", onClick: () => csv("palamedes-evidence.csv", ["seq", "time", "kind", "ref", "hash"], ev.records.map((r) => [r.seq, r.time, r.kind, r.ref || "", r.hash])) }, icon("download"), "CSV"),
        body: h("div", { class: "table-wrap", style: { maxHeight: "480px" } }, table({ rows: ev.records, sortKey: "seq", dense: true, columns: [
          { key: "seq", label: "#", num: true, sort: (r) => r.seq, width: "70px" },
          { key: "time", label: "Time", sort: (r) => T(r.time).getTime(), render: (r) => h("span", { class: "faint nowrap", text: when(r.time) }) },
          { key: "kind", label: "Kind", sort: (r) => r.kind, render: (r) => tag(r.kind) },
          { key: "ref", label: "Reference", render: (r) => r.ref && /^F-/.test(r.ref) ? h("a", { href: `#/findings/${r.ref}`, text: r.ref }) : (r.ref || "") },
          { key: "hash", label: "Hash", cls: "mono", render: (r) => h("span", { class: "hash", text: r.hash }) },
        ] })) })));
  },
  on(type, data) {
    if (type !== "evidence") return;
    const c = $("#chain");
    if (c) { c.append(h("span", { class: "link" }), block(data, true)); while (c.children.length > 13) { c.firstChild.remove(); c.firstChild.remove(); } }
  },
};
const block = (r, fresh = false) => h("div", { class: `block ${fresh ? "new" : ""}`, title: r.hash },
  h("div", { class: "s", text: `#${r.seq}` }), h("div", { class: "k", text: r.kind }), h("div", { class: "h", text: shortHash(r.hash, 12) }));

// ── Policy ───────────────────────────────────────────────────────────────────

views.policy = {
  crumb: "Govern", title: "Policy",
  desc: "Allow rules, interruptions, organization, AI summaries and alert destinations. Every change is written to the evidence chain.",
  actions() { return [h("button", { class: "btn primary", type: "button", onClick: () => allowDialog({}) }, icon("allow"), "New allow rule")]; },
  async render(root) {
    const [rules, cfg] = await Promise.all([api.get("/api/allow"), api.get("/api/settings")]);
    const budget = h("input", { type: "range", min: 0, max: 10, value: cfg.budget, "aria-label": "Questions per day", onInput: (e) => text("#bud-v", `${e.target.value} per day`) });
    const qOn = toggle(!!cfg.quiet_start);
    const qs = h("input", { class: "input", type: "time", value: cfg.quiet_start || "22:00", style: { width: "120px" } });
    const qe = h("input", { class: "input", type: "time", value: cfg.quiet_end || "07:00", style: { width: "120px" } });
    const notify = toggle(cfg.notifications);
    const org = cfg.organization || {};
    const oName = h("input", { class: "input", value: org.name || "", maxlength: 80, placeholder: "Your company", style: { width: "320px" } });
    const oDevice = h("input", { class: "input", value: org.device || "", maxlength: 80, placeholder: "This computer's name", style: { width: "320px" } });
    const oContact = h("input", { class: "input", value: org.contact || "", maxlength: 120, placeholder: "security@example.com or +1 555 0100", style: { width: "320px" } });
    const ai = aiEditor({ ai: cfg.ai, defaults: AI_DEFAULTS, test: async (a, key) => (await api.post("/api/ai/test", { ai: a, key })).text });
    const dests = destinationsEditor({ list: cfg.destinations, test: (d, secret) => api.post("/api/destinations/test", { destination: d, secret }) });
    const save = () => run(async () => {
      const problem = ai.check() || dests.check();
      if (problem) { toast({ title: "Check the highlighted field", body: problem, kind: "medium" }); return; }
      const a = ai.value(), d = dests.value();
      await api.post("/api/settings", { ...cfg, budget: Number(budget.value), quiet_start: qOn.input.checked ? qs.value : "", quiet_end: qOn.input.checked ? qe.value : "",
        notifications: notify.input.checked, organization: { name: oName.value.trim(), device: oDevice.value.trim(), contact: oContact.value.trim() },
        ai: a.ai, destinations: d.destinations, ai_key: a.key, destination_secrets: d.secrets });
      toast({ title: "Settings saved", body: "They apply immediately and persist across restarts.", kind: "ok" });
      rerender();
    });
    const row = (label, help, ...control) => h("div", { class: "form-row" }, h("div", {}, h("div", { class: "form-label", text: label }), help && h("div", { class: "form-help", text: help })), h("div", { class: "col" }, control));
    const saveBar = () => h("div", { class: "row" }, h("span", { text: "Changes apply when saved." }), h("span", { class: "spacer" }), h("button", { class: "btn primary", type: "button", onClick: save }, "Save settings"));
    fill(root, h("div", { class: "page-body view-enter" },
      panel({ title: "Allow rules", sub: "Covered activity is still recorded and learned, but raises no finding", flush: true,
        body: rules.length ? h("div", { class: "table-wrap" }, table({ rows: rules, sortKey: "created", columns: [
          { key: "id", label: "Rule", cls: "mono", sort: (r) => r.id },
          { key: "program", label: "Program", cls: "mono", sort: (r) => r.program },
          { key: "classes", label: "Behaviours", render: (r) => (r.classes || []).length ? r.classes.map(human).join(", ") : "Any routine behaviour" },
          { key: "expires", label: "Expires", sort: (r) => r.expires, render: (r) => isZero(r.expires) ? "Never" : when(r.expires) },
          { key: "hits", label: "Matches", num: true, sort: (r) => r.hits, render: (r) => `${r.hits}` },
          { key: "last", label: "Last match", render: (r) => isZero(r.last_hit) ? h("span", { class: "faint", text: "Never" }) : age(r.last_hit) },
          { key: "reason", label: "Reason", render: (r) => h("span", { class: "faint", text: r.reason || "" }) },
          { key: "created", label: "", sort: (r) => r.created, render: (r) => h("button", { class: "btn sm ghost icon-only", type: "button", title: `Remove ${r.id}`, "aria-label": `Remove ${r.id}`,
            onClick: () => run(async () => { await api.del(`/api/allow/${r.id}`); toast({ title: `Rule ${r.id} removed`, kind: "ok" }); rerender(); }) }, icon("trash")) },
        ] })) : empty("No allow rules", "Choose Allow on a finding to stop a trusted pattern from raising findings. Credential theft and anti-forensics cannot be allowed.", "allow") }),
      panel({ cls: "mt", title: "Interruptions and notifications", body: [
        row("Questions per day", "High and critical findings always interrupt. This limits the rest; the remainder wait in Questions.", h("div", { class: "row" }, h("div", { style: { width: "280px" } }, budget), h("b", { id: "bud-v", class: "tnum", text: `${cfg.budget} per day` }))),
        row("Quiet hours", "Medium findings wait until the period ends. High and critical still interrupt.", h("div", { class: "row" }, qOn.el, qs, h("span", { class: "faint", text: "to" }), qe)),
        row("Desktop notifications", "Windows notifications for new or escalated high and critical findings.", h("div", { class: "row" }, notify.el, h("span", { class: "muted small", text: "Enabled" }))),
        row("Browser notifications", "Notify when this console is in a background tab.", h("div", { class: "row" }, h("button", { class: "btn sm", type: "button", onClick: browserNotifications }, icon("bell"), "Allow in this browser"), h("span", { class: "faint small", id: "bn-state", text: notificationState() })))] }),
      panel({ cls: "mt", title: "Organization", sub: "Shown in questions and in every alert that leaves this computer", body: [
        row("Organization", "Your company or team.", oName),
        row("Device name", "How alerts name this computer. Empty: the Windows computer name.", oDevice),
        row("Security contact", "Who to call about a finding. Shown with every “Was this you?” question.", oContact)] }),
      panel({ cls: "mt", title: "AI summaries", sub: "Optional. Off by default.", body: ai.el }),
      panel({ cls: "mt", title: "Alert destinations", sub: "Optional. Nothing leaves this computer unless you add one.", body: dests.el, foot: saveBar() })));
  },
  on(type) { if (type === "allow") rerender(); }, // not "settings": that would discard edits in progress
};
/** Each AI provider's usual address, as in internal/config (DefaultURL). */
const AI_DEFAULTS = { ollama: "http://127.0.0.1:11434", openai: "https://api.openai.com/v1", anthropic: "https://api.anthropic.com" };
function toggle(on) {
  const input = h("input", { type: "checkbox", checked: on });
  return { input, el: h("label", { class: "switch" }, input, h("i")) };
}
const notificationState = () => (!("Notification" in window) ? "Not supported in this browser" : Notification.permission === "granted" ? "Allowed" : Notification.permission === "denied" ? "Blocked in browser settings" : "Not allowed yet");
async function browserNotifications() {
  if ("Notification" in window) await Notification.requestPermission().catch(() => {});
  text("#bn-state", notificationState());
}

/** unallowable mirrors the engine: why a finding may not be allowed, or "". */
function unallowable(f) {
  const d = (f.detections || []).find((x) => x.intrinsic);
  if (d) return `It matched ${d.technique} ${d.name}, an intrinsic detection.`;
  const c = (f.behaviours || []).find((x) => x === "credential_access" || x === "defense_evasion");
  return c ? `It involves ${human(c)}.` : "";
}

/** allowDialog writes an allow rule, from a finding or from scratch. */
function allowDialog(f) {
  const why = f.id ? unallowable(f) : "";
  if (why) {
    modal({ title: "This finding cannot be allowed",
      body: [h("p", {}, why), h("p", { class: "muted", text: "Credential theft, anti-forensics and other intrinsic detections are never routine, so no allow rule can close them or hide them in future. Answer the finding's question, close it, or contain it instead." })],
      actions: [{ label: "Close", kind: "primary", onClick: (c) => c() }] });
    return;
  }
  const classes = ["script_exec", "network_out", "process_exec", "file_drop", "persistence", "discovery", "install"];
  const preset = new Set((f.behaviours || []).filter((c) => classes.includes(c)));
  const program = h("input", { class: "input mono", value: f.origin || "", placeholder: "code.exe", spellcheck: "false" });
  const days = h("select", { class: "input" }, [[1, "1 day"], [7, "7 days"], [30, "30 days"], [90, "90 days"], [0, "Never"]].map(([v, l]) => h("option", { value: v, text: l, selected: v === 30 })));
  const reason = h("input", { class: "input", placeholder: "Optional, recorded with the rule" });
  const boxes = classes.map((c) => { const i = h("input", { type: "checkbox", checked: preset.has(c) }); return { c, i, el: h("label", { class: "check" }, i, h("span", { text: cap(human(c)) })) }; });
  modal({
    title: f.id ? `Allow: ${f.title}` : "New allow rule",
    body: [
      h("p", { class: "muted", text: "Matching activity from this program, or anything it starts, is still recorded and learned, but raises no finding. Rules never cover intrinsic detections such as credential theft or log clearing." }),
      h("label", { class: "field" }, h("span", { text: "Program" }), program),
      h("div", { class: "field" }, h("span", { text: "Behaviours (none selected means any routine behaviour)" }), h("div", { class: "grid g-2", style: { gap: "8px" } }, boxes.map((b) => b.el))),
      h("div", { class: "grid g-2" }, h("label", { class: "field" }, h("span", { text: "Expires after" }), days), h("label", { class: "field" }, h("span", { text: "Reason" }), reason)),
    ],
    actions: [{ label: "Cancel", onClick: (c) => c() },
      { label: "Create rule", kind: "primary", onClick: (c) => run(async () => {
        const r = await api.post("/api/allow", { finding_id: f.id || "", program: program.value, classes: boxes.filter((b) => b.i.checked).map((b) => b.c), days: Number(days.value), reason: reason.value });
        c();
        toast({ title: `Rule ${r.id} created`, body: `${r.program}: ${r.classes?.length ? r.classes.map(human).join(", ") : "any routine behaviour"}.`, kind: "ok" });
      }) }],
  });
}

// ── System health ────────────────────────────────────────────────────────────

views.health = {
  crumb: "Govern", title: "System health",
  desc: "Palamedes measured against its own resource budgets, and the state of every sensor.",
  async render(root) {
    const hr = await api.get("/api/health");
    const st = store.state;
    const fmt = (v) => (Number.isInteger(v) ? grouped(v) : v >= 100 ? grouped(Math.round(v)) : v >= 10 ? v.toFixed(1) : v.toFixed(2));
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "summary" },
        cell({ label: "Processing latency, p95", value: h("span", {}, hr.latency_p95_ms.toFixed(2), h("small", { text: "ms" })), note: `Median ${hr.latency_p50_ms.toFixed(2)} ms, worst ${hr.latency_max_ms.toFixed(2)} ms` }),
        cell({ label: "Memory in use", value: h("span", {}, ...bytes(hr.heap_bytes).split(" ").map((p, i) => (i ? h("small", { text: p }) : p))), note: `${hr.goroutines} goroutines, ${hr.gc_runs} collections` }),
        cell({ label: "Uptime", value: span(hr.uptime_secs * 1000), valueClass: "text", note: `${grouped(hr.processed)} events timed` }),
        cell({ label: "Data trusted", value: st?.trusted ? "Yes" : "No", valueClass: "text", note: st?.trusted ? "Every sensor is reporting" : "A sensor is silent; findings fail closed" })),
      h("div", { class: "grid g-12 mt" },
        panel({ cls: "s-7", title: "Resource budgets", sub: "Limits set in the plan", flush: true, body: table({ rows: hr.budgets, columns: [
          { key: "name", label: "Budget" },
          { key: "bar", label: "Use against limit", width: "40%", render: (b) => h("div", { class: "bullet", title: `${fmt(b.value)} of ${fmt(b.limit)} ${b.unit}` },
            h("div", { class: `val ${b.within ? "" : "over"}`, style: { width: pct(Math.min(1, b.value / (b.limit * 1.25))) } }), h("div", { class: "lim", style: { left: pct(0.8) } })) },
          { key: "value", label: "Value", num: true, render: (b) => `${fmt(b.value)} / ${fmt(b.limit)} ${b.unit}` },
          { key: "within", label: "Status", render: (b) => state(b.within ? "Within" : "Over", b.within ? "expected" : "failed") },
        ] }) }),
        panel({ cls: "s-5", title: "Sensors", flush: true, body: table({ rows: st?.sensors || [], columns: [
          { key: "name", label: "Sensor", render: (x) => h("span", { class: "row" }, h("span", { class: `dot ${x.state === "ok" ? "" : "bad"}` }), h("b", { text: x.name })) },
          { key: "state", label: "State", render: (x) => x.state === "ok" ? "Reporting" : cap(x.detail || x.state) },
          { key: "beats", label: "Heartbeats", num: true, render: (x) => grouped(x.beats) },
          { key: "last", label: "Last", render: (x) => h("span", { class: "faint", text: age(x.last_beat) }) },
        ] }) }))));
  },
};

// ── Privacy ──────────────────────────────────────────────────────────────────

views.privacy = {
  crumb: "Govern", title: "Privacy",
  desc: "Palamedes models what the user is doing, so it keeps as little as it can, and keeps it on this computer.",
  actions() { return [h("button", { class: "btn danger", type: "button", onClick: confirmDelete }, icon("trash"), "Delete my data")]; },
  async render(root) {
    const p = await api.get("/api/privacy");
    fill(root, h("div", { class: "page-body view-enter" },
      h("div", { class: "grid g-2" },
        panel({ title: "Stored on this computer", body: h("ul", { class: "plain ok" }, p.stored.map((t) => h("li", {}, icon("check"), h("span", { text: t })))) }),
        panel({ title: "Never stored", body: h("ul", { class: "plain no" }, p.never.map((t) => h("li", {}, icon("x"), h("span", { text: t })))) })),
      panel({ cls: "mt", title: "Storage", body: h("dl", { class: "kv" },
        h("dt", { text: "Location" }), h("dd", { class: "hash", text: p.data_dir }),
        h("dt", { text: "Event files" }), h("dd", { text: `${p.storage.files} daily file${p.storage.files === 1 ? "" : "s"}, ${bytes(p.storage.bytes)}` }),
        h("dt", { text: "Retention" }), h("dd", { text: `Raw events ${p.retention_days || 30} days. Findings and evidence are kept for audit.` }),
        h("dt", { text: "Console" }), h("dd", { text: "Listens on 127.0.0.1 only: no other computer can reach it." })) }),
      egressPanel(p.egress || [])));
  },
};
/** contactLine adds the security contact, when set, to a question's detail. */
const contactLine = (detail) => (store.org.contact ? `${detail || ""}${detail ? " " : ""}Not sure? Contact ${store.org.contact}.` : detail);

/** egressPanel lists everything set to leave this computer, with delivery counts. */
function egressPanel(list) {
  const label = (e) => (e.kind === "ai" ? "AI summaries" : DEST_LABEL[e.kind] || e.kind);
  const body = list.length
    ? h("div", { class: "table-wrap" }, table({ rows: list, sortKey: "name", desc: false, columns: [
      { key: "name", label: "Destination", sort: (e) => e.name, render: (e) => h("div", { class: "col tight" }, h("b", { text: e.name }), h("span", { class: "faint small", text: label(e) })) },
      { key: "host", label: "Goes to", cls: "mono", sort: (e) => e.host },
      { key: "what", label: "What is sent", render: (e) => h("span", { class: "muted", text: e.what }) },
      { key: "sent", label: "Delivered", num: true, sort: (e) => e.stat.sent, render: (e) => (e.kind === "ai" ? "—" : grouped(e.stat.sent)) },
      { key: "failed", label: "Failed", num: true, sort: (e) => e.stat.failed + e.stat.dropped,
        render: (e) => (e.stat.failed + e.stat.dropped ? h("span", { class: "bad-ink", title: e.stat.last_error || "", text: grouped(e.stat.failed + e.stat.dropped) }) : "0") },
      { key: "enabled", label: "State", sort: (e) => e.enabled, render: (e) => state(e.enabled ? "On" : "Off", e.enabled ? "ok" : "") },
    ] }))
    : h("div", { class: "panel-body" }, h("div", { class: "row" }, icon("check"), h("span", { text: "Nothing leaves this computer. No AI provider off this computer and no alert destination are set." })));
  return panel({ cls: "mt", title: "Leaves this computer", sub: "Opt-in only. Change these on the Policy page. Every delivery is recorded in the evidence chain.", flush: list.length > 0, body,
    tools: h("a", { class: "btn sm", href: "#/policy" }, "Policy") });
}

function confirmDelete() {
  const input = h("input", { class: "input", placeholder: "DELETE", autocomplete: "off", spellcheck: "false", "aria-label": "Type DELETE" });
  const box = h("input", { type: "checkbox" });
  modal({
    title: "Delete recorded data",
    body: [h("p", { class: "muted", text: "Removes events, the baseline, trends, findings, questions and actions. Palamedes starts learning again. Allow rules and settings are kept." }),
      h("label", { class: "check" }, box, h("span", { text: "Also delete the evidence chain and checkpoints. A new chain starts and records the deletion." })),
      h("p", {}, "Type ", h("b", { class: "mono", text: "DELETE" }), " to confirm."), input],
    actions: [{ label: "Cancel", onClick: (c) => c() },
      { label: "Delete", kind: "danger", onClick: (c) => run(async () => {
        await api.post("/api/privacy/delete", { confirm: input.value, include_evidence: box.checked });
        c();
        Object.assign(store, { events: [], findings: [], questions: [], actions: [] });
        toast({ title: "Data deleted", kind: "ok" });
        rerender();
      }) }],
  });
}

views.more = { crumb: "", title: "More", desc: "", render(root) { fill(root); openPalette(); } };

// ═════════════════════════════════════════════════════════════════════════════
// 5  Findings: the investigation workspace
// ═════════════════════════════════════════════════════════════════════════════

let detail = null; // the open finding's full record

views.findings = {
  crumb: "Respond", title: "Findings",
  desc: "Each finding is one origin's activity, scored against what the user was doing, explained and backed by evidence.",
  actions() { return [h("a", { class: "btn", href: "/api/report", download: "" }, icon("report"), "Export report")]; },
  render(root, id) {
    if (id !== store.open) { store.open = id || null; store.tab = "summary"; detail = null; }
    fill(root, h("div", { class: "workspace view-enter" },
      h("div", { class: "ws-list" },
        h("div", { class: "ws-tools" },
          h("div", { class: "search-field" }, icon("search"), h("input", { class: "input", type: "search", placeholder: "Filter findings", value: store.fQuery, "aria-label": "Filter findings",
            onInput: (e) => { store.fQuery = e.target.value.toLowerCase(); this.list(); } })),
          h("div", { class: "row wrap" }, seg([["active", "Active"], ["closed", "Closed"], ["all", "All"]], store.fFilter, (v) => { store.fFilter = v; this.list(); }, true),
            h("span", { class: "spacer" }),
            SEVERITIES.map((k) => h("button", { class: "chip", type: "button", title: `Only ${k}`, "aria-pressed": String(store.fSev.has(k)), style: { height: "24px", padding: "0 8px" },
              onClick: (e) => { store.fSev.has(k) ? store.fSev.delete(k) : store.fSev.add(k); e.currentTarget.setAttribute("aria-pressed", String(store.fSev.has(k))); this.list(); } },
            h("span", { class: `sev sev-${k}` }, glyph(k)), h("span", { class: "n", id: `fc-${k}` }))))),
        h("div", { class: "ws-count", id: "ws-count" }),
        h("div", { class: "ws-items", id: "ws-items", role: "listbox", "aria-label": "Findings" })),
      h("div", { class: `ws-detail ${store.open ? "open" : ""}`, id: "ws-detail" })));
    this.list();
    if (store.open) this.load(store.open); else this.placeholder();
  },
  rows() {
    return store.findings.filter((f) => (store.fFilter === "all" || (store.fFilter === "active" ? active(f) : !active(f)))
      && (store.fSev.size === 0 || store.fSev.has(f.severity))
      && (!store.fQuery || `${f.id} ${f.title} ${f.origin} ${(f.techniques || []).join(" ")}`.toLowerCase().includes(store.fQuery)));
  },
  list() {
    const host = $("#ws-items");
    if (!host) return;
    const rows = this.rows();
    for (const k of SEVERITIES) text(`#fc-${k}`, String(store.findings.filter((f) => f.severity === k && active(f)).length));
    text("#ws-count", `${rows.length} finding${rows.length === 1 ? "" : "s"}, newest activity first`);
    fill(host, rows.length ? rows.map((f) => h("div", { class: `f-row ${f.id === store.open ? "selected" : ""} ${active(f) ? "" : "closed"}`, role: "option", tabindex: 0,
      "aria-selected": String(f.id === store.open), dataset: { id: f.id },
      onClick: () => goto(`findings/${f.id}`), onKeydown: (e) => { if (e.key === "Enter") goto(`findings/${f.id}`); } },
    h("span", { class: "bar", style: { background: `var(--${f.severity})` } }),
    h("div", { class: "f-title", text: f.title }),
    h("div", { class: "f-score", text: two(f.score) }),
    h("div", { class: "f-meta" }, h("span", { class: "mono", text: f.id }), `  ${f.origin}`),
    h("div", { class: "f-side" }, f.status === "open" ? age(f.updated) : STATUS_TEXT[f.status] || f.status)))
      : empty(store.fFilter === "active" ? "No active findings" : "No findings", "When behaviour diverges from intent, a finding appears here.", "shield"));
  },
  placeholder() {
    fill($("#ws-detail"), h("div", { class: "empty", style: { paddingTop: "18vh" } }, icon("shield"), h("b", { text: "Select a finding" }),
      h("span", { text: "Its assessment, signals, process tree, response and evidence open here." })));
  },
  async load(id, keepScroll = false) {
    const pane = $("#ws-detail");
    if (!pane) return;
    if (!detail || detail.finding.id !== id) fill(pane, h("div", { class: "d-body" }, h("div", { class: "skeleton" }), h("div", { class: "skeleton" }), h("div", { class: "skeleton", style: { width: "60%" } })));
    const d = await api.get(`/api/findings/${id}`).catch((e) => { toast({ title: "Finding not available", body: e.message, kind: "critical" }); return null; });
    if (!d || store.open !== id || !$("#ws-detail")) return;
    const top = pane.scrollTop;
    for (const k of ["actions", "evidence", "intents"]) d[k] ||= [];
    d.finding.signals ||= [];
    detail = d;
    try {
      drawDetail();
    } catch (e) { // say so; never leave the loading placeholder standing
      console.error(e);
      fill(pane, h("div", { class: "empty" }, icon("shield"), h("b", { text: "This finding could not be displayed" }), h("span", { text: `${id}: ${e.message}` })));
    }
    if (keepScroll) pane.scrollTop = top; // live updates never throw the reader back to the top
  },
  on(type, data) {
    if (type === "finding") { this.list(); if (data?.id === store.open) refreshDetail(); }
    if ((type === "question" || type === "action") && detail && (data?.finding_id === store.open)) refreshDetail();
  },
};

let detailTimer = 0;
function refreshDetail() {
  clearTimeout(detailTimer);
  detailTimer = setTimeout(() => store.open && views.findings.load(store.open, true), 350);
}
function closeDetail() { goto("findings"); }

function drawDetail() {
  const { finding: f, actions } = detail;
  const q = store.questions.find((x) => x.id === f.question_id);
  const tabs = [["summary", "Summary"], ["signals", "Signals", f.signals.length], ["tree", "Process tree"], ["response", "Response", actions.length],
    ["case", "Case", (f.notes || []).length], ["evidence", "Evidence"]];
  const first = T(f.created), last = T(f.updated);
  fill($("#ws-detail"),
    h("div", { class: "d-head" },
      h("div", { class: "d-top" },
        h("button", { class: "btn sm ghost d-close", type: "button", onClick: closeDetail }, icon("back"), "Findings"),
        sev(f.severity), h("span", { class: "mono", text: f.id }), h("span", { class: "spacer" }),
        h("button", { class: "btn sm ghost icon-only", type: "button", title: "Copy link", "aria-label": "Copy link", onClick: () => navigator.clipboard?.writeText(location.href).then(() => toast({ title: "Link copied", kind: "ok", timeout: 2500 })) }, icon("copy"))),
      h("h2", { class: "d-title", text: f.title }),
      h("dl", { class: "d-facts" },
        fact("Status", STATUS_TEXT[f.status] || f.status), fact("Score", two(f.score)), fact("Risk", `${f.risk.score}, ${f.risk.level}`),
        fact("Origin", f.origin), fact("First seen", when(first)), fact("Duration", span(last - first))),
      q && !q.answered && active(f) && h("div", { class: "ask-bar" }, h("b", { text: q.text }),
        h("button", { class: "btn sm", type: "button", onClick: () => answer(q.id, "expected") }, "That was me"),
        h("button", { class: "btn sm danger", type: "button", onClick: () => answer(q.id, "unexpected") }, "Not me")),
      h("div", { class: "d-actions" },
        active(f) && h("button", { class: "btn sm", type: "button", onClick: () => run(async () => { await api.post(`/api/findings/${f.id}/dismiss`); toast({ title: `${f.id} closed`, kind: "ok" }); }) }, icon("check"), "Close finding"),
        h("button", { class: "btn sm", type: "button", onClick: () => allowDialog(f) }, icon("allow"), "Allow…"),
        h("button", { class: "btn sm", type: "button", onClick: () => run(async () => download(`palamedes-case-${f.id}.md`, await api.text(`/api/findings/${f.id}/case`))) }, icon("download"), "Case file"),
        f.verdict && h("span", { class: "faint small", text: cap(f.verdict) })),
      h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, l, n]) => h("button", { type: "button", role: "tab", "aria-selected": String(store.tab === k),
        onClick: () => { store.tab = k; drawDetail(); } }, l, n ? h("span", { class: "n", text: String(n) }) : null)))),
    h("div", { class: "d-body", role: "tabpanel" }, tabBody(f, q)));
}
const fact = (k, v) => h("div", {}, h("dt", { text: k }), h("dd", { text: v }));

function tabBody(f, q) {
  const { trace, actions, evidence, intents } = detail;
  switch (store.tab) {
    case "summary": return summaryTab(f);
    case "signals": {
      const chart = h("div", { class: "chart" });
      requestAnimationFrame(() => responsive(chart, 220, (w, ht) => signalChart(f, intents, w, ht)));
      return [
        panel({ title: "Signals over time", sub: "Each mark is one behaviour, placed by its score; the line is divergence", body: [chart,
          h("div", { class: "legend", style: { marginTop: "10px" } }, h("span", {}, h("i", { class: "line", style: { background: "var(--accent)" } }), "Divergence"),
            SEVERITIES.map((k) => h("span", {}, h("span", { class: `sev sev-${k}` }, glyph(k)), cap(k))))] }),
        panel({ cls: "mt", title: "Signal log", flush: true, body: h("div", { class: "table-wrap" }, table({ rows: f.signals, sortKey: "time", desc: false, columns: [
          { key: "time", label: "Time", sort: (x) => T(x.time).getTime(), render: (x) => h("span", { class: "faint nowrap", text: clock(x.time) }) },
          { key: "b", label: "Behaviour", cls: "wrap", render: (x) => h("div", {}, h("div", { text: cap(x.behaviour.summary) }), h("div", { class: "small faint", text: human(x.behaviour.class) })) },
          { key: "divergence", label: "Divergence", num: true, sort: (x) => x.divergence, render: (x) => two(x.divergence) },
          { key: "novelty", label: "Novelty", num: true, sort: (x) => x.novelty, render: (x) => two(x.novelty) },
          { key: "score", label: "Score", num: true, sort: (x) => x.score, render: (x) => h("span", { class: "row", style: { justifyContent: "flex-end" } }, h("span", { class: `sev sev-${sevOf(x.score) || "low"}` }, glyph(sevOf(x.score) || "low")), two(x.score)) },
          { key: "d", label: "Techniques", render: (x) => h("div", { class: "row wrap", style: { gap: "4px" } }, (x.detections || []).map((d) => tag(d.technique, "mono"))) },
        ] })) })];
    }
    case "tree":
      return panel({ title: "Process tree", sub: "Where the acting process came from and what it touched", flush: true,
        body: trace && ((trace.ancestry || []).length || (trace.effects || []).length) ? processTree(trace, f) : empty("No process lineage", "This finding has no process tree, for example a sensor-health finding.", "tree") });
    case "response":
      return actions.length ? h("div", {}, actions.map(actionCard))
        : panel({ body: empty("No response actions", active(f) ? "High and critical findings propose containment when the mode is Assist or Execute." : "This finding is closed.", "inbox") });
    case "case": return caseTab(f, actions, q);
    default: return evidenceTab(f, evidence);
  }
}

function summaryTab(f) {
  const strongest = [...f.signals].sort((a, b) => b.score - a.score)[0];
  return h("div", { class: "grid g-12" },
    h("div", { class: "s-7 col", style: { gap: "16px" } },
      panel({ title: "Assessment", body: [h("p", { class: "assess", text: f.summary }),
        (f.explanation || []).length > 1 && h("ul", { class: "bullets", style: { marginTop: "12px" } }, f.explanation.slice(1).map((x) => h("li", { text: x })))] }),
      panel({ title: "Intent compared with behaviour", body: h("div", { class: "versus" },
        h("div", { class: "h" }), h("div", { class: "h", text: "The user" }), h("div", { class: "h", text: "The machine" }),
        h("div", { class: "k", text: "Doing" }), h("div", { text: cap(f.intent.label || "unknown") }), h("div", { text: (f.behaviours || []).map((b) => cap(human(b))).join(", ") || "–" }),
        h("div", { class: "k", text: "Confidence" }), h("div", {}, h("div", { class: "row" }, h("div", { style: { flex: 1 } }, meter(f.intent.confidence)), h("span", { class: "tnum small", text: pct(f.intent.confidence) }))),
        h("div", { class: "small muted", text: `Novelty ${two(f.novelty)}` }),
        h("div", { class: "k", text: "Divergence" }), h("div", { class: "tnum", style: { fontWeight: 600 }, text: two(f.divergence) }), h("div", { class: "small muted", text: f.divergence >= 0.6 ? "Strongly inconsistent with the activity" : f.divergence >= 0.35 ? "Partly inconsistent" : "Mostly consistent" })) }),
      (f.lineage || []).length > 0 && panel({ title: "Lineage", body: h("div", { class: "row wrap", style: { gap: "6px" } }, f.lineage.map((n, i) => [
        i > 0 && h("span", { class: "faint", text: "→" }), tag(n, `mono ${i === f.lineage.length - 1 ? "critical" : ""}`)])) })),
    h("div", { class: "s-5 col", style: { gap: "16px" } },
      panel({ title: "Score breakdown", sub: strongest ? `Strongest signal at ${clock(strongest.time)}` : "", body: breakdown(f, strongest) }),
      panel({ title: "Attack chain", sub: "ATT&CK tactics this finding reached", body: chain(f) }),
      panel({ title: "Risk", sub: "ISO/IEC 27005 rating", body: riskMatrix(f.risk) })));
}

/**
 * breakdown shows where the score came from. The three factors combine as
 * 1 − Π(1 − x), so each one's share is apportioned by −ln(1 − x); damping
 * and the correlation bonus are shown as themselves.
 */
function breakdown(f, sg) {
  const tm = sg?.terms;
  if (!tm) return h("p", { class: "muted small", text: "No breakdown was recorded for this finding (it predates score terms, or is a sensor finding)." });
  const parts = [["Intent divergence", tm.intent, "var(--c-develop)"], ["Rule detections", tm.detection, "var(--c-documents)"], ["Novelty", tm.novelty, "var(--c-browse)"]];
  const logs = parts.map(([, v]) => -Math.log(1 - Math.min(0.9999, v)));
  const total = logs.reduce((a, b) => a + b, 0) || 1;
  const raw = 1 - (1 - tm.intent) * (1 - tm.detection) * (1 - tm.novelty);
  const signal = raw * tm.familiar;
  const bonus = Math.max(0, f.score - sg.score);
  const shares = parts.map((p, i) => ({ name: p[0], color: p[2], value: (logs[i] / total) * signal, raw: p[1] }));
  if (bonus > 0.004) shares.push({ name: "Correlated behaviours", color: "var(--c-admin)", value: bonus, raw: bonus });
  return h("div", {},
    h("div", { class: "row", style: { alignItems: "baseline", marginBottom: "8px" } }, h("span", { style: { fontSize: "28px", lineHeight: "32px" }, class: "tnum", text: two(f.score) }), h("span", { class: "faint small", text: "of 1.00" })),
    h("div", { class: "breakdown", role: "img", "aria-label": shares.map((x) => `${x.name} ${two(x.value)}`).join(", ") },
      shares.filter((x) => x.value > 0.002).map((x) => h("i", { style: { width: pct(x.value), background: x.color }, title: `${x.name}: ${two(x.value)}` }))),
    h("div", { class: "bd-rows" },
      shares.map((x) => h("div", { class: "bd-row" }, h("i", { style: { background: x.color } }), h("span", { text: x.name }), h("span", { class: "v", text: `+${two(x.value)}` }))),
      tm.familiar < 0.999 && h("div", { class: "bd-row" }, h("span"), h("span", { class: "muted", text: "Familiar behaviour, no rule matched" }), h("span", { class: "v", text: `×${two(tm.familiar)}` })),
      h("div", { class: "bd-row", style: { borderTop: "1px solid var(--line)", marginTop: "4px", paddingTop: "8px" } }, h("span"), h("b", { text: "Score" }), h("b", { class: "v", style: { color: "var(--ink)" }, text: two(f.score) }))),
    h("p", { class: "faint small", style: { marginTop: "8px" }, text: `Factors: divergence term ${two(tm.intent)}, detections ${two(tm.detection)}, novelty ${two(tm.novelty)}.` }));
}

function chain(f) {
  const hit = new Map();
  for (const d of f.detections || []) {
    const tac = d.tactic || store.techTactic[d.technique];
    if (!tac) continue;
    if (!hit.has(tac)) hit.set(tac, new Set());
    hit.get(tac).add(d.technique);
  }
  return h("div", {},
    h("div", { class: "stepper" }, TACTICS.map((t) => h("div", { class: `step ${hit.has(t) ? "hit" : ""}`, title: hit.has(t) ? [...hit.get(t)].join(", ") : "Not reached" },
      h("b", { text: t }), hit.has(t) ? [...hit.get(t)].join(" ") : ""))),
    h("p", { class: "faint small", style: { marginTop: "8px" }, text: hit.size ? `${hit.size} of ${TACTICS.length} tactics reached.` : "No rule detections; scored on divergence alone." }));
}

function riskMatrix(r) {
  const lvl = (v) => (v >= 15 ? "critical" : v >= 10 ? "high" : v >= 5 ? "medium" : "low");
  const grid = h("div", { class: "risk", role: "img", "aria-label": `Likelihood ${r.likelihood}, impact ${r.impact}` });
  for (let li = 5; li >= 1; li--) {
    grid.append(h("div", { class: "ax", text: String(li) }));
    for (let im = 1; im <= 5; im++) grid.append(h("div", { class: `c ${li === r.likelihood && im === r.impact ? "on" : ""}`, style: { background: `var(--${lvl(li * im)}-wash)` }, title: `Likelihood ${li} × impact ${im} = ${li * im}` }));
  }
  grid.append(h("div"));
  for (let im = 1; im <= 5; im++) grid.append(h("div", { class: "ax", text: String(im) }));
  return h("div", { class: "row top", style: { gap: "20px" } },
    h("div", { style: { width: "150px", flex: "none" } }, grid, h("div", { class: "faint small", style: { textAlign: "center", marginTop: "2px" }, text: "Impact →" })),
    h("dl", { class: "kv", style: { fontSize: "12.5px" } },
      h("dt", { text: "Rating" }), h("dd", { text: `${r.likelihood} × ${r.impact} = ${r.score}, ${r.level}` }),
      h("dt", { text: "Asset" }), h("dd", { text: r.asset }),
      h("dt", { text: "Threat" }), h("dd", { text: r.threat })));
}

/**
 * processTree lays a finding's trace out as an indented tree: the ancestry
 * (boot-time system processes folded), then the acting process with
 * everything it and its children touched.
 */
function processTree(trace, f) {
  const full = trace.ancestry || [];
  const firstUser = full.findIndex((n) => !SYSTEM.has(exe(n.image) || n.label));
  const anc = firstUser > 0 ? full.slice(firstUser - 1) : full;
  const folded = full.length - anc.length;
  const actor = anc.length ? anc[anc.length - 1].key : f.process_key;
  const kids = new Map();
  for (const e of trace.effects || []) {
    if (!kids.has(e.from.key)) kids.set(e.from.key, []);
    kids.get(e.from.key).push(e);
  }
  const rows = [];
  anc.forEach((n, i) => rows.push({ n, depth: i, rel: i ? "started" : "", actor: n.key === actor }));
  const seen = new Set(anc.map((n) => n.key));
  const walk = (key, depth) => {
    for (const e of kids.get(key) || []) {
      if (seen.has(e.to.key)) continue;
      seen.add(e.to.key);
      rows.push({ n: e.to, depth, rel: e.rel });
      walk(e.to.key, depth + 1);
    }
  };
  walk(actor, anc.length);
  const kindOf = (n) => (["process", "file", "registry", "host", "ip", "network"].includes(n.type) ? n.type : "other");
  const letter = { process: "P", file: "F", registry: "R", host: "N", ip: "N", network: "N", other: "·" };
  return h("div", { class: "tree" },
    folded > 0 && h("div", { class: "faint small", style: { padding: "8px 16px", borderBottom: "1px solid var(--line)" }, text: `${folded} system ancestor${folded > 1 ? "s" : ""} folded: ${full.slice(0, folded).map((n) => exe(n.image) || n.label).join(" → ")}` }),
    rows.map((r) => {
      const name = r.n.type === "process" ? exe(r.n.image) || r.n.label : r.n.label;
      return h("div", { class: `tree-node ${r.actor ? "actor" : ""}`, title: r.n.cmdline || r.n.image || r.n.key },
        h("div", { class: "tree-indent", style: { paddingLeft: "8px" } }, Array.from({ length: r.depth }, () => h("i"))),
        h("div", { class: "tree-name" }, h("span", { class: `tree-ico ${kindOf(r.n)}`, text: letter[kindOf(r.n)] }), h("span", { class: "n", text: name }),
          h("span", { class: "c", text: r.n.type === "process" ? (r.n.cmdline || "") : r.n.type })),
        h("div", { class: "tree-rel" }, r.actor ? tag("Acting process", "critical") : r.rel, r.n.first && !isZero(r.n.first) ? `  ${clock(r.n.first)}` : ""));
    }));
}

function caseTab(f, actions, q) {
  const area = h("textarea", { class: "input", placeholder: "Record what you checked and what you decided", maxlength: 2000, "aria-label": "Note" });
  const out = h("div", {});
  const items = (f.signals || []).map((x) => ({ t: x.time, k: "signal", text: `${cap(x.behaviour.summary)} (score ${two(x.score)})` }));
  if (q) { items.push({ t: q.created, k: "ask", text: `Asked the user: ${q.text}` }); if (q.answered && !isZero(q.answered)) items.push({ t: q.answered, k: "ask", text: q.answer === "expected" ? "User answered: that was me" : "User answered: not me" }); }
  for (const a of actions) for (const x of a.log || []) items.push({ t: x.time, k: "action", text: `${a.title}: ${x.text}` });
  for (const n of f.notes || []) items.push({ t: n.time, k: "note", text: `Note: ${n.text}` });
  items.sort((a, b) => T(a.t) - T(b.t));
  return h("div", { class: "grid g-12" },
    h("div", { class: "s-7 col", style: { gap: "16px" } },
      panel({ title: "Case timeline", sub: "Signals, questions, actions and notes in order", body: h("ol", { class: "timeline" }, items.map((x) => h("li", { class: `k-${x.k}` }, h("time", { text: clock(x.t) }), h("span", { text: x.text })))) })),
    h("div", { class: "s-5 col", style: { gap: "16px" } },
      panel({ title: `Notes`, sub: "Written to the evidence chain", body: h("div", { class: "col", style: { gap: "8px" } },
        (f.notes || []).map((n) => h("div", { class: "note" }, h("time", { text: when(n.time) }), n.text)),
        area, h("div", { class: "row" }, h("span", { class: "spacer" }),
          h("button", { class: "btn sm primary", type: "button", onClick: () => run(async () => { if (!area.value.trim()) return; await api.post(`/api/findings/${f.id}/notes`, { text: area.value }); refreshDetail(); }) }, icon("note"), "Add note"))) }),
      panel({ title: "Plain-language summary", sub: "Local model, optional", body: [out,
        h("button", { class: "btn sm", type: "button", onClick: () => run(async () => {
          fill(out, h("div", { class: "skeleton" }));
          try {
            const r = await api.post(`/api/findings/${f.id}/narrate`);
            fill(out, h("div", { class: "narration" }, r.text, h("small", { text: r.note })));
          } catch (e) { fill(out, h("p", { class: "muted small", style: { marginBottom: "10px" }, text: cap(e.message) + "." })); }
        }) }, icon("spark"), "Summarise with local model")] })));
}

function evidenceTab(f, evidence) {
  return h("div", { class: "col", style: { gap: "16px" } },
    panel({ title: "Detections", sub: "MITRE ATT&CK", flush: true, body: (f.detections || []).length ? table({ rows: f.detections, sortKey: "severity", columns: [
      { key: "rule", label: "Rule", cls: "mono" },
      { key: "technique", label: "Technique", render: (d) => h("a", { href: attackURL(d.technique), target: "_blank", rel: "noopener noreferrer", class: "mono", text: d.technique }) },
      { key: "name", label: "Name" },
      { key: "tactic", label: "Tactic", render: (d) => d.tactic || store.techTactic[d.technique] || "" },
      { key: "intrinsic", label: "Type", render: (d) => d.intrinsic ? tag("Intrinsic", "critical") : tag("Contextual") },
      { key: "severity", label: "Weight", num: true, sort: (d) => d.severity, render: (d) => two(d.severity) },
      { key: "reason", label: "Matched", cls: "wrap", render: (d) => h("span", { class: "small muted", text: d.reason }) },
    ] }) : empty("No rule detections", "Scored on divergence and novelty alone.", "shield") }),
    h("div", { class: "grid g-2" },
      panel({ title: "Controls", sub: "Frameworks this finding maps to", flush: true, body: table({ rows: f.controls || [], dense: true, columns: [
        { key: "framework", label: "Framework" }, { key: "id", label: "Control", cls: "mono" }, { key: "name", label: "Name" }] }) }),
      panel({ title: "Evidence records", sub: "Hash-chained", flush: true, body: table({ rows: evidence, dense: true, columns: [
        { key: "seq", label: "#", num: true }, { key: "hash", label: "Hash", render: (r) => h("span", { class: "hash", text: r.hash }) }] }) })));
}

// ═════════════════════════════════════════════════════════════════════════════
// 6  Shell
// ═════════════════════════════════════════════════════════════════════════════

const NAV = [["overview", "Overview"], ["activity", "Activity"], ["findings", "Findings"], ["questions", "Questions"], ["actions", "Response actions"],
  ["coverage", "ATT&CK coverage"], ["trends", "Trends"], ["baseline", "Baseline"], ["evidence", "Evidence"], ["policy", "Policy"], ["health", "System health"], ["privacy", "Privacy"]];

function commands() {
  const out = NAV.map(([k, l]) => ({ group: "Go to", label: l, icon: "arrow", run: () => goto(k) }));
  for (const m of ["observe", "assist", "execute"]) out.push({ group: "Operating mode", label: `Switch to ${cap(m)}`, icon: "mode", run: () => setMode(m) });
  for (const t of store.tasks || []) out.push({ group: "Declare a task", label: cap(t), icon: "check", run: () => run(() => api.post("/api/task", { task: t })) });
  out.push({ group: "Actions", label: "Export posture report", icon: "report", run: () => { const a = h("a", { href: "/api/report", download: "" }); document.body.append(a); a.click(); a.remove(); } });
  out.push({ group: "Actions", label: "Sign an evidence checkpoint", icon: "shield", run: () => views.evidence.sign() });
  out.push({ group: "Actions", label: "New allow rule", icon: "allow", run: () => allowDialog({}) });
  out.push({ group: "Actions", label: "Export events as CSV", icon: "download", run: () => views.activity.export() });
  out.push({ group: "Actions", label: "Keyboard shortcuts", icon: "cmd", run: shortcutsHelp });
  if (store.state?.demo) out.push({ group: "Actions", label: "Run a scenario", icon: "play", run: () => run(scenarioPicker) });
  return out;
}

function openPalette() {
  if ($(".palette-host")) return;
  const input = h("input", { placeholder: "Search findings and events, or type a command", spellcheck: "false", "aria-label": "Search and commands" });
  const list = h("div", { class: "palette-list", role: "listbox" });
  const host = h("div", { class: "palette-host" }, h("div", { class: "palette", role: "dialog", "aria-label": "Command palette" },
    h("div", { class: "palette-in" }, icon("search"), input, h("kbd", { text: "Esc" })), list,
    h("div", { class: "palette-foot" }, h("span", {}, h("kbd", { text: "↑" }), " ", h("kbd", { text: "↓" }), " to move"), h("span", {}, h("kbd", { text: "Enter" }), " to open"), h("span", {}, h("kbd", { text: "Ctrl" }), " ", h("kbd", { text: "K" }), " to close"))));
  let items = [], sel = 0, timer = 0, seq = 0;
  const close = () => { host.remove(); if (current === "more") goto("overview"); };
  const draw = () => {
    fill(list);
    let group = "";
    items.forEach((it, i) => {
      if (it.group !== group) { group = it.group; list.append(h("div", { class: "p-group", text: group })); }
      list.append(h("div", { class: `p-item ${i === sel ? "on" : ""}`, role: "option", "aria-selected": String(i === sel),
        onMousemove: () => { if (sel !== i) { sel = i; draw(); } }, onClick: () => { close(); it.run(); } },
      it.glyph ? h("span", { class: `sev sev-${it.glyph}` }, glyph(it.glyph)) : icon(it.icon), h("span", { text: it.label }), it.sub && h("span", { class: "sub", text: it.sub })));
    });
    if (!items.length) list.append(h("div", { class: "empty" }, h("span", { text: "No matches" })));
    list.querySelector(".p-item.on")?.scrollIntoView({ block: "nearest" });
  };
  const update = () => {
    const q = input.value.trim().toLowerCase();
    const cmds = commands().filter((c) => !q || `${c.group} ${c.label}`.toLowerCase().includes(q));
    items = cmds.slice(0, q ? 8 : 40);
    sel = 0;
    draw();
    clearTimeout(timer);
    if (q.length < 2) return;
    const my = ++seq;
    timer = setTimeout(async () => {
      const r = await api.get(`/api/search?q=${encodeURIComponent(q)}`).catch(() => null);
      if (!r || my !== seq) return;
      items = [...cmds.slice(0, 5),
        ...r.findings.slice(0, 8).map((f) => ({ group: "Findings", label: f.title, sub: `${f.id}, score ${two(f.score)}`, glyph: f.severity, run: () => goto(`findings/${f.id}`) })),
        ...r.events.slice(0, 10).map((e) => ({ group: "Events", label: describe(e), sub: `${eventProc(e)}, ${clock(e.time)}`, icon: "arrow",
          run: () => { store.query = q; goto("activity"); } }))];
      draw();
    }, 120);
  };
  input.addEventListener("input", update);
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { sel = Math.min(items.length - 1, sel + 1); draw(); e.preventDefault(); }
    else if (e.key === "ArrowUp") { sel = Math.max(0, sel - 1); draw(); e.preventDefault(); }
    else if (e.key === "Enter" && items[sel]) { const it = items[sel]; close(); it.run(); }
    else if (e.key === "Escape") { e.stopPropagation(); close(); }
  });
  host.addEventListener("mousedown", (e) => { if (e.target === host) close(); });
  document.body.append(host);
  update();
  input.focus();
}

function shortcutsHelp() {
  const row = (keys, what) => [h("div", {}, keys.map((k) => h("kbd", { text: k }))), h("div", { class: "muted", text: what })];
  modal({ title: "Keyboard shortcuts", body: h("div", { class: "shortcuts" },
    row(["Ctrl", "K"], "Search and commands"), row(["/"], "Search and commands"), row(["?"], "Show this list"),
    row(["G", "O"], "Overview"), row(["G", "L"], "Activity"), row(["G", "F"], "Findings"), row(["G", "Q"], "Questions"), row(["G", "A"], "Response actions"),
    row(["G", "C"], "ATT&CK coverage"), row(["G", "T"], "Trends"), row(["G", "B"], "Baseline"), row(["G", "E"], "Evidence"), row(["G", "P"], "Policy"), row(["G", "H"], "System health"),
    row(["J"], "Next finding"), row(["K"], "Previous finding"), row(["1", "2", "3"], "Observe, Assist, Execute"), row(["Esc"], "Close")),
  actions: [{ label: "Close", onClick: (c) => c() }] });
}

const GO = { o: "overview", l: "activity", f: "findings", q: "questions", a: "actions", c: "coverage", t: "trends", b: "baseline", e: "evidence", p: "policy", h: "health", v: "privacy" };
let goPending = 0;
function keys(e) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $(".palette-host") ? $(".palette-host").remove() : openPalette(); return; }
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
  if (typing || e.ctrlKey || e.metaKey || e.altKey || $(".palette-host") || $("#modal-host").children.length) return;
  if (e.key === "Escape" && current === "findings" && store.open) { closeDetail(); return; }
  if (e.key === "/") { e.preventDefault(); openPalette(); return; }
  if (e.key === "?") { shortcutsHelp(); return; }
  if (goPending && GO[e.key]) { clearTimeout(goPending); goPending = 0; goto(GO[e.key]); return; }
  if (e.key === "g") { goPending = setTimeout(() => { goPending = 0; }, 900); return; }
  if (current === "findings" && (e.key === "j" || e.key === "k")) {
    const rows = views.findings.rows();
    const i = rows.findIndex((f) => f.id === store.open);
    const next = rows[Math.max(0, Math.min(rows.length - 1, i + (e.key === "j" ? 1 : -1)))];
    if (next) goto(`findings/${next.id}`);
    return;
  }
  if (["1", "2", "3"].includes(e.key)) setMode(["observe", "assist", "execute"][Number(e.key) - 1]);
}

async function setMode(m) {
  if (store.state?.mode === m) return;
  await run(async () => {
    await api.post("/api/mode", { mode: m });
    store.state.mode = m;
    chrome();
    toast({ title: `Mode: ${cap(m)}`, body: { observe: "Palamedes records and scores, and proposes nothing.", assist: "Palamedes explains and proposes responses, and runs none.", execute: "Palamedes runs responses within the permission tiers." }[m], detail: "Until Palamedes next starts. The mode it starts in is chosen in Palamedes Setup." });
    if (current === "actions") rerender();
  });
}

async function scenarioPicker() {
  if (!store.scenarios) store.scenarios = await api.get("/api/demo/scenarios");
  let close;
  const rows = store.scenarios.slice().sort((a, b) => a.label.localeCompare(b.label) || a.title.localeCompare(b.title));
  close = modal({ wide: true, title: "Run a scripted scenario",
    body: [h("p", { class: "muted", text: "The simulated user pauses while a scenario plays. Malicious scenarios should raise a finding within seconds; benign ones should not." }),
      h("div", { class: "table-wrap", style: { maxHeight: "420px", border: "1px solid var(--line)", borderRadius: "3px" } }, table({ rows, dense: true, onRow: (sc) => run(async () => {
        await api.post("/api/demo/inject", { id: sc.id });
        close();
        toast({ title: "Scenario started", body: sc.title, detail: sc.label === "malicious" ? "A finding should appear within seconds." : "Palamedes should stay quiet." });
        goto("overview");
      }), columns: [
        { key: "label", label: "Type", render: (sc) => tag(cap(sc.label), sc.label === "malicious" ? "critical" : "ok") },
        { key: "title", label: "Scenario", cls: "wrap", render: (sc) => h("div", {}, h("div", { style: { fontWeight: 500 }, text: sc.title }), h("div", { class: "small faint", text: sc.description })) },
        { key: "techniques", label: "Techniques", render: (sc) => h("span", { class: "mono small faint", text: (sc.techniques || []).join(" ") }) },
      ] }))],
    actions: [{ label: "Close", onClick: (c) => c() }] });
}

// ── Chrome: rail counts, status bar ──────────────────────────────────────────

function chrome() {
  const st = store.state;
  if (!st) return;
  for (const b of $$("#mode button")) b.setAttribute("aria-checked", String(b.dataset.mode === st.mode));
  $("#scenario-btn").hidden = !st.demo;
  $("#env-tag").hidden = !st.demo;
  count("#count-findings", st.findings.open, st.findings.critical + st.findings.high > 0);
  count("#count-questions", st.questions.pending, st.questions.pending > 0);
  count("#count-actions", st.actions.awaiting, false);
  const bad = (st.sensors || []).filter((x) => x.state !== "ok");
  const banner = $("#banner");
  if (bad.length) {
    banner.hidden = false;
    banner.className = "banner bad";
    fill(banner, icon("alert"), `Sensor ${bad.map((x) => x.name).join(", ")} is ${bad[0].state === "error" ? "failing" : bad[0].state}. Its data is untrusted until it recovers; findings fail closed.`);
  } else if (st.demo) {
    banner.hidden = false;
    banner.className = "banner info";
    fill(banner, icon("play"), "Demonstration mode. A simulated user is working on this machine and scripted scenarios run every few minutes. Use Run scenario to start one now.");
  } else banner.hidden = true;
  const sb = $("#statusbar");
  fill(sb,
    (st.sensors || []).map((x) => h("span", { class: "sb-item", title: x.detail || "Reporting" }, h("span", { class: `dot ${x.state === "ok" ? "" : "bad"}` }), h("b", { text: x.name }), x.state === "ok" ? `reporting, ${age(x.last_beat)}` : x.state)),
    h("span", { class: "sb-item" }, "Data trusted ", h("b", { text: st.trusted ? "yes" : "no" })),
    h("span", { class: "sb-item" }, h("b", { class: "tnum", text: grouped(st.events.per_min) }), " events/min"),
    h("span", { class: "sb-item" }, "Evidence ", h("b", { class: "tnum", text: `#${grouped(st.evidence.records)}` }), h("span", { class: "mono", text: shortHash(st.evidence.head) })),
    h("span", { class: "sb-spacer" }),
    h("span", { class: "sb-item" }, "Mode ", h("b", { text: cap(st.mode) })),
    h("span", { class: "sb-item" }, `${st.product} ${st.version}`, !st.demo && st.build && st.build !== "dev" ? ` (${st.build})` : "", st.demo ? ", demo" : ""),
    h("span", { class: "sb-item tnum", id: "sb-clock", text: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }) }));
}
function count(sel, n, alert) {
  const el = $(sel);
  el.hidden = !n;
  text(el, n > 99 ? "99+" : String(n));
  el.classList.toggle("alert", alert);
}

// ── Router ───────────────────────────────────────────────────────────────────

async function rerender() {
  const v = views[current];
  try { await v.render($("#view"), routeParam); } catch (e) { fill($("#view"), h("div", { class: "page-body" }, panel({ body: empty("This page could not load", e.message, "alert") }))); }
}
let routeParam = null;
function route() {
  const [name, param] = (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  const next = views[name] ? name : "overview";
  // Moving between findings keeps the workspace; anything else is a new page.
  if (next === "findings" && current === "findings" && $("#ws-items")) {
    routeParam = param || null;
    leaveDetail(param);
    return;
  }
  leave();
  tip.hide();
  current = next;
  routeParam = param || null;
  const v = views[current];
  for (const a of $$("#nav a")) a.classList.toggle("active", a.dataset.view === current);
  text("#crumbs", v.crumb);
  text("#view-title", v.title);
  text("#view-sub", v.desc);
  fill($("#page-actions"), v.actions ? v.actions() : null);
  document.title = `${v.title} · Palamedes`;
  if (v === views.overview) views.overview.paint = null;
  rerender();
  $("#view").focus({ preventScroll: true });
  scrollTo(0, 0);
}
/** leaveDetail switches the open finding without rebuilding the list. */
function leaveDetail(id) {
  leave();
  tip.hide();
  const pane = $("#ws-detail");
  if (!id) { store.open = null; detail = null; pane.classList.remove("open"); views.findings.placeholder(); views.findings.list(); return; }
  if (id !== store.open) { store.open = id; store.tab = "summary"; detail = null; }
  pane.classList.add("open");
  for (const r of $$(".f-row")) { const on = r.dataset.id === id; r.classList.toggle("selected", on); r.setAttribute("aria-selected", String(on)); }
  pane.scrollTop = 0;
  views.findings.load(id);
}

// ── Live feed ────────────────────────────────────────────────────────────────

function upsert(list, item) {
  const i = list.findIndex((x) => x.id === item.id);
  if (i >= 0) list[i] = item; else list.unshift(item);
}
const summary = (f) => ({ id: f.id, title: f.title, severity: f.severity, score: f.score, status: f.status, origin: f.origin, intent: f.intent?.label,
  divergence: f.divergence, techniques: f.techniques, created: f.created, updated: f.updated, signals: (f.signals || []).length, risk_level: f.risk?.level });

function notifyBrowser(title, body, tag) {
  if (!document.hidden || !("Notification" in window) || Notification.permission !== "granted") return;
  try { new Notification(title, { body, icon: "/logo.svg", tag }); } catch { /* not supported */ }
}

const handlers = {
  settings(cfg) { store.org = cfg.organization || {}; },
  event(e) { store.events.unshift(e); if (store.events.length > MAX_EVENTS) store.events.length = MAX_EVENTS; },
  finding(f) {
    const known = store.findings.some((x) => x.id === f.id);
    upsert(store.findings, summary(f));
    store.findings.sort((a, b) => T(b.updated) - T(a.updated));
    if (!known && RANK[f.severity] >= 3) {
      notifyBrowser(`${cap(f.severity)} finding`, f.title, f.id);
      if (!f.question_id) toast({ title: `${cap(f.severity)} finding`, body: f.title, detail: f.summary, kind: f.severity, timeout: 9000, id: f.id,
        actions: [{ label: "Investigate", kind: "primary", onClick: () => goto(`findings/${f.id}`) }] });
    }
  },
  question(q) {
    const known = store.questions.some((x) => x.id === q.id);
    upsert(store.questions, q);
    if (q.answered) document.querySelector(`#toasts [data-id="${CSS.escape(q.id)}"]`)?.remove();
    if (!known && q.interrupt && !q.answered) {
      notifyBrowser("Palamedes needs an answer", q.text, q.id);
      // One question card at a time: the newest, with a way to the others.
      document.querySelectorAll("#toasts .toast.ask").forEach((el) => el.remove());
      const open = store.questions.filter((x) => !x.answered).length;
      toast({ title: "Was this you?", body: q.text.replace(/^Was this you\?\s*/, ""), detail: contactLine(q.detail), kind: `${q.severity} ask`, timeout: 0, id: q.id, actions: [
        { label: "That was me", onClick: () => answer(q.id, "expected") },
        { label: "Not me", kind: "danger", onClick: () => answer(q.id, "unexpected") },
        { label: "Investigate", kind: "ghost", onClick: () => goto(`findings/${q.finding_id}`) },
        ...(open > 1 ? [{ label: `All ${open} questions`, kind: "ghost", onClick: () => goto("questions") }] : [])] });
    }
  },
  action(a) {
    const prev = store.actions.find((x) => x.id === a.id);
    upsert(store.actions, a);
    if (a.status === "verified" && prev?.status !== "verified")
      toast({ title: "Action verified", body: a.title, detail: a.log?.at(-1)?.text, kind: "ok", actions: a.reversible ? [{ label: "Undo", onClick: () => run(() => api.post(`/api/actions/${a.id}/undo`)) }] : [] });
  },
  state(st) {
    store.state = st;
    store.rate.push(st.events.per_min);
    if (store.rate.length > 60) store.rate.shift();
    chrome();
  },
  intent(i) { if (store.state) store.state.intent = i; },
  health() {}, evidence() {}, checkpoint() {}, allow() {},
};

// Updates for the current page are batched per type: within 120 ms only the
// newest message of each type is delivered, and none is dropped because a
// message of another type arrived after it.
let flushTimer = 0;
const pending = new Map();
function deliver(type, data) {
  pending.set(type, data);
  clearTimeout(flushTimer);
  flushTimer = setTimeout(() => {
    const v = views[current];
    const batch = [...pending];
    pending.clear();
    if (v.on) for (const [t, d] of batch) v.on(t, d);
  }, 120);
}

function connect() {
  const es = new EventSource("/api/stream");
  for (const type of Object.keys(handlers)) {
    es.addEventListener(type, (msg) => {
      let data;
      try { data = JSON.parse(msg.data); } catch { return; }
      handlers[type](data);
      const v = views[current];
      if (!v.on) return;
      if (type === "event" || type === "evidence") v.on(type, data); else deliver(type, data);
    });
  }
  // EventSource reconnects by itself (the server sends retry: 2000).
}

// ── Start-up ─────────────────────────────────────────────────────────────────

function collapsed(on) {
  document.body.classList.toggle("rail-collapsed", on);
  try { localStorage.setItem("palamedes.rail", on ? "1" : "0"); } catch { /* storage unavailable */ }
  const t = $("#rail-toggle");
  if (t) { t.title = on ? "Expand navigation" : "Collapse navigation"; fill(t.querySelector("span"), on ? "Expand" : "Collapse"); }
}

async function boot() {
  try { if (localStorage.getItem("palamedes.rail") === "1") collapsed(true); } catch { /* storage unavailable */ }
  const [st, events, findings, questions, actions, tasks] = await Promise.all([
    api.get("/api/state"), api.get("/api/events?limit=1000"), api.get("/api/findings"),
    api.get("/api/questions"), api.get("/api/actions"), api.get("/api/tasks")]);
  Object.assign(store, { state: st, events, findings, questions, actions, tasks });
  api.get("/api/settings").then((cfg) => handlers.settings(cfg)).catch(() => {});
  api.get("/api/coverage").then((c) => { for (const t of c.techniques) { store.techNames[t.id] = t.name; store.techTactic[t.id] = t.tactic; } if (current === "overview") views.overview.side(); }).catch(() => {});
  chrome();
  $("#mode").addEventListener("click", (e) => { const b = e.target.closest("button[data-mode]"); if (b) setMode(b.dataset.mode); });
  $("#scenario-btn").addEventListener("click", () => run(scenarioPicker));
  $("#search-btn").addEventListener("click", openPalette);
  $("#help-btn").addEventListener("click", shortcutsHelp);
  $("#rail-toggle").addEventListener("click", () => collapsed(!document.body.classList.contains("rail-collapsed")));
  document.addEventListener("keydown", keys);
  setInterval(() => { text("#sb-clock", new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })); }, 15000);
  setInterval(chrome, 10000); // keeps "last beat" ages honest between state messages
  window.addEventListener("hashchange", route);
  route();
  connect();
}

boot().catch((e) => fill($("#view"), h("div", { class: "page-body" }, panel({ body: empty("Palamedes is not reachable", `${e.message}. Check that it is still running.`, "alert") }))));
