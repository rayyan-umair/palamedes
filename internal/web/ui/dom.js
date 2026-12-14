// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/ui/dom.js
//  Description:  Element builders and icons shared by the console (app.js)
//                and the setup wizard (setup.js). Text is always set as
//                text, never parsed as HTML; styles go through the CSSOM,
//                which the strict Content Security Policy permits.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
export const SVG_NS = "http://www.w3.org/2000/svg";

/** h builds an HTML element, s an SVG one. Attributes: see set(). */
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  set(el, attrs);
  add(el, kids);
  return el;
}
export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  set(el, attrs);
  add(el, kids);
  return el;
}

/**
 * set applies attributes: class, text (textContent), dataset, style (through
 * the CSSOM, which the Content Security Policy permits), on<Event> handlers
 * and plain attributes. null, undefined and false are skipped.
 */
export function set(el, attrs) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.setAttribute("class", v);
    else if (k === "text") el.textContent = String(v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k === "style") for (const [p, val] of Object.entries(v)) el.style.setProperty(p.startsWith("--") ? p : p.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`), val);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
}
export function add(el, kids) {
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}
/** fill replaces an element's children. */
export function fill(el, ...kids) {
  if (!el) return el;
  el.replaceChildren();
  add(el, kids);
  return el;
}
/** text sets textContent only when it changed, sparing a layout. */
export function text(target, value) {
  const el = typeof target === "string" ? $(target) : target;
  if (el && el.textContent !== value) el.textContent = value;
}

export const ICONS = {
  check: "M5 12.5 9.5 17 19 7.5", x: "M6.5 6.5l11 11M17.5 6.5l-11 11", arrow: "M5 12h14M13 6l6 6-6 6",
  back: "M15 6l-6 6 6 6", search: "M11 4.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM20 20l-4.2-4.2",
  shield: "M12 3 4.5 6.5v5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5v-5zM8.8 12l2.2 2.2 4.2-4.4",
  alert: "M12 4 3 20h18zM12 10v4.5M12 17.3v.1", download: "M12 4v11M7.5 10.5 12 15l4.5-4.5M5 19.5h14",
  play: "M7 5v14l11-7z", pause: "M8.5 5v14M15.5 5v14", undo: "M9 14 4 9l5-5M4 9h11a5 5 0 0 1 0 10h-3",
  report: "M7 3.5h7l4 4V20.5H7zM14 3.5v4h4M10 12.5h5M10 16h5", trash: "M5 7h14M10 7V4.5h4V7M7 7l1 13h8l1-13",
  allow: "M12 3 4.5 6.5v5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5v-5zM9 12h6", note: "M5 4h14v11l-5 5H5zM14 20v-5h5",
  spark: "M12 4v3M12 17v3M4 12h3M17 12h3M7 7l1.8 1.8M15.2 15.2 17 17M7 17l1.8-1.8M15.2 8.8 17 7",
  bell: "M6.5 16v-5a5.5 5.5 0 0 1 11 0v5l1.5 2h-14zM10 20a2 2 0 0 0 4 0", cmd: "M4 6h16v12H4zM7 10h.01M11 10h.01M15 10h.01M8 14h8",
  inbox: "M4 13.5h4.5l1.5 2.5h4l1.5-2.5H20M5.5 5h13L20 13.5V19H4v-5.5z", mode: "M4 12h16M12 4v16",
  tree: "M5 4h5v5H5zM14 15h5v5h-5zM7.5 9v8.5H14", copy: "M8 8h11v12H8zM5 16V4h11", external: "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6",
  plus: "M12 5v14M5 12h14", send: "M4 12 20 4l-5 16-3.5-6.5zM11.5 13.5 20 4", key: "M14.5 4a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM10.6 13.4 4 20M6.5 17.5 9 20",
  building: "M5 20.5V4h9v16.5M14 9h5v11.5M3.5 20.5h17M8 8h3M8 11.5h3M8 15h3", lock: "M6 11h12v9.5H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  globe: "M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM3.5 12h17M12 3.5c2.3 2.4 3.4 5.2 3.4 8.5s-1.1 6.1-3.4 8.5c-2.3-2.4-3.4-5.2-3.4-8.5s1.1-6.1 3.4-8.5z",
  chip: "M7 7h10v10H7zM10 3.5V7M14 3.5V7M10 17v3.5M14 17v3.5M3.5 10H7M3.5 14H7M17 10h3.5M17 14h3.5",
  cog: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 3.5v2M12 18.5v2M3.5 12h2M18.5 12h2M6 6l1.4 1.4M16.6 16.6 18 18M6 18l1.4-1.4M16.6 7.4 18 6",
  signout: "M14 4.5H5.5v15H14M10 12h10M16.5 8.5 20 12l-3.5 3.5", refresh: "M19 8a7.5 7.5 0 1 0 .5 6M19 3.5V8h-4.5",
  plug: "M9 3.5V8M15 3.5V8M6.5 8h11v3.5a5.5 5.5 0 0 1-11 0zM12 17v3.5",
  dot: "M12 10.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z",
};
export function icon(name) {
  return s("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, s("path", { d: ICONS[name] || ICONS.arrow }));
}
