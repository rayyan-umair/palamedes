// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/ui/forms.js
//  Description:  The two editors the setup wizard and the console's Policy
//                page share, so both ask the same questions the same way:
//                  aiEditor            which AI provider (if any) writes
//                                      plain-language summaries, with a
//                                      connection test
//                  destinationsEditor  where alerts go: signed webhook,
//                                      Slack, Microsoft Teams, SIEM over
//                                      syslog; each with a test alert
//                Keys and secrets go in through password fields and are
//                never shown again: a saved one reads "Saved", and leaving
//                the field empty keeps it.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

import { h, fill, icon } from "./dom.js";

export const AI_LABEL = { off: "Off", ollama: "Ollama on this computer", openai: "OpenAI-compatible", anthropic: "Anthropic" };
export const KIND_LABEL = { webhook: "Webhook", slack: "Slack", teams: "Microsoft Teams", syslog: "SIEM (syslog)" };
const SEVERITY_LABEL = { low: "Low and above", medium: "Medium and above", high: "High and above", critical: "Critical only" };
const DEFAULT_MODEL = { ollama: "llama3.2", openai: "gpt-4o-mini", anthropic: "claude-sonnet-5-5" };
const LOOPBACK = /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/i;
const MAX_DESTINATIONS = 10;

let uid = 0;
const nextId = (p) => `${p}-${++uid}`;

/** field: a labelled control with optional help and an error line. */
export function field(label, control, help, { wide = false } = {}) {
  const id = control.id || (control.id = nextId("f"));
  const err = h("div", { class: "f-err", role: "alert" });
  const el = h("div", { class: `fld ${wide ? "wide" : ""}` },
    h("label", { class: "f-label", for: id, text: label }),
    control,
    h("div", { class: "f-help", text: help || "" }),
    err);
  return { el, error(msg) { err.textContent = msg || ""; el.classList.toggle("bad", !!msg); } };
}

const input = (attrs) => h("input", { class: "input", spellcheck: "false", autocomplete: "off", ...attrs });
const select = (options, value) => h("select", { class: "input" }, Object.entries(options).map(([v, t]) => h("option", { value: v, text: t, selected: v === value })));

/** testLine shows the result of a test next to its button. */
function testLine() {
  const el = h("div", { class: "test-line", "aria-live": "polite" });
  return {
    el,
    busy(msg) { el.className = "test-line busy"; fill(el, h("span", { class: "spin" }), msg); },
    ok(msg) { el.className = "test-line ok"; fill(el, icon("check"), msg); },
    bad(msg) { el.className = "test-line bad"; fill(el, icon("alert"), msg); },
    clear() { el.className = "test-line"; el.replaceChildren(); },
  };
}

function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ""; }
}

// ── AI ───────────────────────────────────────────────────────────────────────

const PROVIDERS = [
  { id: "off", title: "Off", sub: "Explanations stay as Palamedes writes them. Nothing is sent anywhere.", tag: "Default" },
  { id: "ollama", title: "Ollama", sub: "A model running on this computer rewrites explanations in plain language. Nothing leaves this computer.", tag: "Local" },
  { id: "openai", title: "OpenAI-compatible", sub: "OpenAI, Azure OpenAI, or your company's gateway (any /v1/chat/completions endpoint).", tag: "Remote" },
  { id: "anthropic", title: "Anthropic", sub: "Claude, through the Anthropic API or your gateway.", tag: "Remote" },
];

/**
 * aiEditor edits settings.ai. test(ai, key) returns the reply text or
 * throws. value() returns { ai, key } where key is null to keep the saved
 * one; check() returns the first problem, or "".
 */
export function aiEditor({ ai, defaults, test }) {
  let provider = ai.provider || "off";
  const memory = { [provider]: { url: ai.url, model: ai.model } }; // what was typed per provider
  const url = input({ type: "url", placeholder: "https://" });
  const model = input({});
  const key = input({ type: "password", placeholder: ai.has_key ? "Saved. Leave empty to keep it" : "Paste the API key" });
  const consent = h("input", { type: "checkbox", checked: !!ai.remote_consent });
  const fUrl = field("Address", url); // help depends on the provider: see show()
  const fModel = field("Model", model);
  const fKey = field("API key", key, "Stored encrypted for your Windows account (DPAPI). It is never shown again or written to settings.json.");
  const consentBox = h("label", { class: "consent" }, consent, h("span", {},
    h("b", { text: "Send finding explanations to this provider." }),
    " When you ask for a summary, the finding's title and explanation go to ", h("span", { class: "host mono" }), ". Raw events, command lines, file contents and the evidence chain never do. Each request is recorded in the evidence chain."));
  const result = testLine();
  const testBtn = h("button", { class: "btn", type: "button" }, icon("plug"), "Test connection");
  const cards = h("div", { class: "choice-grid", role: "radiogroup", "aria-label": "AI provider" });
  const details = h("div", { class: "ai-details" });

  const remote = () => provider !== "off" && !LOOPBACK.test(hostOf(url.value.trim()));
  function syncConsent() {
    const host = hostOf(url.value.trim()) || "the provider";
    consentBox.querySelector(".host").textContent = host;
    consentBox.hidden = !remote();
  }
  function remember() { if (provider !== "off") memory[provider] = { url: url.value, model: model.value }; }
  function show() {
    for (const c of cards.children) c.setAttribute("aria-checked", String(c.dataset.id === provider));
    details.hidden = provider === "off";
    if (provider === "off") return;
    const m = memory[provider] || {};
    url.value = m.url || defaults[provider] || "";
    model.value = m.model || DEFAULT_MODEL[provider];
    fUrl.el.querySelector(".f-help").textContent = provider === "ollama"
      ? "Must be on this computer: 127.0.0.1, localhost or [::1]."
      : "HTTPS. Use your gateway's address if your company routes AI traffic through one.";
    fModel.el.querySelector(".f-help").textContent = provider === "ollama" ? "Pull it first: ollama pull llama3.2" : `For example ${DEFAULT_MODEL[provider]}.`;
    fKey.el.hidden = provider === "ollama";
    syncConsent();
    result.clear();
  }
  for (const p of PROVIDERS) {
    cards.append(h("button", { class: "choice", type: "button", role: "radio", dataset: { id: p.id },
      onClick: () => { remember(); provider = p.id; show(); } },
    h("span", { class: "choice-head" }, h("b", { text: p.title }), h("span", { class: `tag ${p.tag === "Remote" ? "warn" : ""}`, text: p.tag })),
    h("span", { class: "choice-sub", text: p.sub })));
  }
  url.addEventListener("input", () => { syncConsent(); result.clear(); });

  function value() {
    if (provider === "off") return { ai: { provider: "off", url: ai.url || defaults.ollama, model: ai.model || DEFAULT_MODEL.ollama, remote_consent: false }, key: null };
    return { ai: { provider, url: url.value.trim(), model: model.value.trim(), remote_consent: remote() && consent.checked }, key: key.value ? key.value : null };
  }
  function check() {
    for (const f of [fUrl, fModel, fKey]) f.error("");
    if (provider === "off") return "";
    const v = value().ai;
    let u;
    try { u = new URL(v.url); } catch { fUrl.error("Enter a full address, for example https://api.openai.com/v1"); return "AI address"; }
    if (provider === "ollama" && !LOOPBACK.test(u.hostname)) { fUrl.error("Ollama must run on this computer. Choose OpenAI-compatible for a remote server."); return "AI address"; }
    if (remote() && u.protocol !== "https:") { fUrl.error("A remote provider must use https."); return "AI address"; }
    if (u.username || u.password) { fUrl.error("Put credentials in the API key field, not the address."); return "AI address"; }
    if (!v.model || /\s/.test(v.model)) { fModel.error("Enter the model name, without spaces."); return "AI model"; }
    if (provider !== "ollama" && !key.value && !ai.has_key) { fKey.error("Paste the API key."); return "AI key"; }
    if (remote() && !consent.checked) { consentBox.classList.add("bad"); return "AI consent"; }
    consentBox.classList.remove("bad");
    return "";
  }
  consent.addEventListener("change", () => consentBox.classList.remove("bad"));
  testBtn.addEventListener("click", async () => {
    if (check()) { result.bad("Fix the highlighted field first."); return; }
    const v = value();
    testBtn.disabled = true;
    result.busy("Asking the model for a one-word reply…");
    try {
      const reply = await test(v.ai, v.key || "");
      result.ok(`Connected. ${v.ai.model} replied “${String(reply).trim().slice(0, 40)}”.`);
    } catch (e) { result.bad(e.message); } finally { testBtn.disabled = false; }
  });

  add(details, fUrl, fModel, fKey);
  details.append(consentBox, h("div", { class: "row test-row" }, testBtn, result.el));
  const el = h("div", { class: "ai-editor" }, cards, details,
    h("p", { class: "fineprint", text: "The AI only rewrites an explanation you ask about. It never detects, scores, decides or acts; findings are the same with it off." }));
  show();
  return { el, value, check, provider: () => provider };
}

function add(host, ...fields) { for (const f of fields) host.append(f.el); }

// ── Alert destinations ───────────────────────────────────────────────────────

const KINDS = [
  { id: "webhook", title: "Webhook", sub: "JSON to any HTTPS endpoint, signed with HMAC-SHA256.", icon: "send" },
  { id: "slack", title: "Slack", sub: "A message in a channel, through an incoming webhook.", icon: "inbox" },
  { id: "teams", title: "Microsoft Teams", sub: "An Adaptive Card, through a Teams workflow webhook.", icon: "inbox" },
  { id: "syslog", title: "SIEM (syslog)", sub: "RFC 5424 over UDP, TCP or TLS: Splunk, Sentinel, QRadar, Elastic and others.", icon: "chip" },
];
const URL_HELP = {
  webhook: "HTTPS (plain http only for this computer). Palamedes POSTs one JSON document per finding.",
  slack: "From Slack: Apps › Incoming Webhooks › Add New Webhook to Workspace. Starts with https://hooks.slack.com/",
  teams: "From Teams: the channel's Workflows › “Post to a channel when a webhook request is received”.",
  syslog: "The collector's host and port, for example siem.example.com:6514",
};

/**
 * destinationsEditor edits settings.destinations. test(destination,
 * secret) sends a test alert or throws. value() returns { destinations,
 * secrets } with secrets[id] null to keep a saved one.
 */
export function destinationsEditor({ list, test }) {
  const rows = [];
  const host = h("div", { class: "dest-list" });
  const none = h("div", { class: "dest-none" }, icon("lock"), h("div", {}, h("b", { text: "No destinations. Alerts stay on this computer." }),
    h("span", { text: "Add one to send each new or escalated finding to your security team." })));
  const addBar = h("div", { class: "dest-add" });
  const countNote = h("span", { class: "faint small" });

  function used(id) { return rows.some((r) => r.id === id); }
  function slug(name, kind) {
    const base = (name || kind).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || kind;
    let id = /^[a-z0-9]/.test(base) ? base : `${kind}-${base}`;
    for (let n = 2; used(id); n++) id = `${base.slice(0, 20)}-${n}`;
    return id;
  }
  function sync() {
    none.hidden = rows.length > 0;
    for (const b of addBar.querySelectorAll("button")) b.disabled = rows.length >= MAX_DESTINATIONS;
    countNote.textContent = rows.length ? `${rows.length} of ${MAX_DESTINATIONS}` : "";
  }

  function row(d, fresh) {
    const r = { id: d.id || slug(d.name, d.kind), kind: d.kind, hasSecret: !!d.has_secret };
    const name = input({ value: d.name || KIND_LABEL[d.kind], maxlength: 60 });
    const url = input({ value: d.url || "", placeholder: d.kind === "syslog" ? "host:port" : "https://", type: d.kind === "syslog" ? "text" : "url" });
    const proto = select({ udp: "UDP (514)", tcp: "TCP (601)", tls: "TLS (6514)" }, d.protocol || "tls");
    const sev = select(SEVERITY_LABEL, d.min_severity || "high");
    const on = h("input", { type: "checkbox", checked: d.enabled !== false });
    const secret = input({ type: "password", placeholder: r.hasSecret ? "Saved. Leave empty to keep it" : "Optional: a shared secret to sign each request" });
    const fName = field("Name", name, "Shown in the console and the Privacy page.");
    const fUrl = field(d.kind === "syslog" ? "Collector" : "Webhook address", url, URL_HELP[d.kind], { wide: true });
    const fProto = field("Protocol", proto, "TLS keeps alerts private on the way.");
    const fSev = field("Send", sev, "Findings at this severity or above, when new or escalated.");
    const fSecret = field("Signing secret", secret, "Receivers check X-Palamedes-Signature with it. Stored encrypted; never shown again.");
    const result = testLine();
    const testBtn = h("button", { class: "btn sm", type: "button" }, icon("send"), "Send test alert");
    const remove = h("button", { class: "btn sm ghost", type: "button", "aria-label": `Remove ${name.value}` }, icon("trash"), "Remove");
    const title = h("b", { text: name.value });
    const kindInfo = KINDS.find((k) => k.id === d.kind);
    const el = h("article", { class: "dest" },
      h("header", { class: "dest-head" }, h("span", { class: "dest-icon" }, icon(kindInfo.icon)),
        h("div", { class: "col dest-title" }, title, h("span", { class: "faint small", text: `${KIND_LABEL[d.kind]} · ${r.id}` })),
        h("label", { class: "row small muted dest-on" }, h("span", { class: "switch" }, on, h("i")), "Enabled"), remove),
      h("div", { class: "dest-grid" }, fName.el, fUrl.el, d.kind === "syslog" && fProto.el, fSev.el, d.kind === "webhook" && fSecret.el),
      h("footer", { class: "row test-row" }, testBtn, result.el));
    name.addEventListener("input", () => { title.textContent = name.value || KIND_LABEL[d.kind]; });
    url.addEventListener("input", () => result.clear());
    remove.addEventListener("click", () => { rows.splice(rows.indexOf(r), 1); el.remove(); sync(); });

    r.value = () => ({ id: r.id, kind: d.kind, name: name.value.trim(), url: url.value.trim(), protocol: d.kind === "syslog" ? proto.value : "",
      min_severity: sev.value, enabled: on.checked });
    r.secret = () => (d.kind === "webhook" && secret.value ? secret.value : null);
    r.check = () => {
      for (const f of [fName, fUrl]) f.error("");
      const v = r.value();
      if (!v.name) { fName.error("Give it a name."); return `${KIND_LABEL[d.kind]} name`; }
      if (d.kind === "syslog") {
        if (!/^[A-Za-z0-9.\-]+:\d{1,5}$|^\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(v.url)) { fUrl.error("Enter host:port, for example siem.example.com:6514"); return `${v.name} collector`; }
        return "";
      }
      let u;
      try { u = new URL(v.url); } catch { fUrl.error("Enter the full https:// address."); return `${v.name} address`; }
      if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK.test(u.hostname))) { fUrl.error("Use https (plain http only for this computer)."); return `${v.name} address`; }
      if (d.kind === "slack" && u.hostname !== "hooks.slack.com") { fUrl.error("Slack webhook addresses start with https://hooks.slack.com/"); return `${v.name} address`; }
      return "";
    };
    testBtn.addEventListener("click", async () => {
      if (r.check()) { result.bad("Fix the highlighted field first."); return; }
      testBtn.disabled = true;
      result.busy("Sending a test alert…");
      try { await test(r.value(), r.secret() || ""); result.ok("Delivered. Look for “Test alert from Palamedes”."); } catch (e) { result.bad(e.message); } finally { testBtn.disabled = false; }
    });
    rows.push(r);
    host.append(el);
    if (fresh) setTimeout(() => { el.scrollIntoView({ block: "nearest", behavior: "smooth" }); url.focus(); }, 30);
    sync();
  }

  for (const k of KINDS) {
    addBar.append(h("button", { class: "add-kind", type: "button", onClick: () => row({ kind: k.id }, true) },
      h("span", { class: "dest-icon" }, icon(k.icon)), h("span", { class: "col" }, h("b", {}, icon("plus"), k.title), h("span", { class: "faint small", text: k.sub }))));
  }
  for (const d of list || []) row(d, false);

  const el = h("div", { class: "dest-editor" }, none, host, h("div", { class: "row dest-add-head" }, h("span", { class: "f-label", text: "Add a destination" }), h("span", { class: "spacer" }), countNote), addBar);
  sync();
  return {
    el,
    value() {
      const secrets = {};
      for (const r of rows) secrets[r.id] = r.secret();
      return { destinations: rows.map((r) => r.value()), secrets };
    },
    check() { for (const r of rows) { const p = r.check(); if (p) return p; } return ""; },
  };
}
