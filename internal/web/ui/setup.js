// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/ui/setup.js
//  Description:  The setup wizard, for people who would rather not use a
//                terminal or scripts. Eight steps, every field named and
//                explained:
//                  1 Welcome       what setup does, and what it never does
//                  2 This computer the system check, and the one fix that
//                                  needs an administrator (a UAC prompt)
//                  3 Organization  company, device name, security contact
//                  4 Protection    mode, interruptions, quiet hours,
//                                  retention, install and start at sign-in
//                  5 AI            optional provider, with a live test
//                  6 Alerts        optional webhook, Slack, Teams, SIEM,
//                                  each with a test alert
//                  7 Review        everything on one page, and exactly what
//                                  will leave this computer
//                  8 Apply         live progress, then the console link
//                Nothing is changed until Apply. Keys and secrets are sent
//                once, stored sealed, and never shown again.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

import { $, h, fill, text, icon } from "./dom.js";
import { aiEditor, destinationsEditor, field, AI_LABEL, KIND_LABEL } from "./forms.js";

// ── API ──────────────────────────────────────────────────────────────────────

const api = {
  async get(path) {
    const r = await fetch(path, { credentials: "same-origin" });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  },
  async post(path, body) {
    const r = await fetch(path, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Palamedes": "1" }, body: JSON.stringify(body || {}) });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  },
};

// ── State ────────────────────────────────────────────────────────────────────

const MODES = [
  { id: "observe", title: "Observe", sub: "Records and scores activity, and proposes nothing. For a first week, or a shared machine." },
  { id: "assist", title: "Assist", sub: "Explains findings and proposes responses. Runs nothing without you.", tag: "Recommended" },
  { id: "execute", title: "Execute", sub: "Runs reversible responses on its own, within the permission tiers. You can undo each one." },
];
const RETENTION = { 7: "7 days", 14: "14 days", 30: "30 days", 60: "60 days", 90: "90 days" };

const st = {
  cur: null,          // GET /api/setup/current
  settings: null,     // the settings being edited
  install: true, startAtSignIn: true, startNow: true,
  checks: null, needsAdmin: false, fixed: null,
  ai: null, dests: null,       // editors, created once so typed values survive navigation
  step: 0, reached: 0, applying: false, done: false,
};

const STEPS = [
  { id: "welcome", title: "Welcome", sub: () => "What setup does" },
  { id: "check", title: "This computer", sub: () => (st.checks ? checkSummary() : "System check") },
  { id: "org", title: "Organization", sub: () => st.settings.organization.name || "Who this computer belongs to" },
  { id: "protect", title: "Protection", sub: () => `${cap(st.settings.mode)} mode` },
  { id: "ai", title: "AI summaries", sub: () => AI_LABEL[st.ai ? st.ai.provider() : st.settings.ai.provider] || "Off" },
  { id: "alerts", title: "Alerts", sub: () => destSummary() },
  { id: "review", title: "Review", sub: () => "Check before applying" },
  { id: "apply", title: "Apply", sub: () => (st.done ? "Finished" : st.applying ? "Working…" : "Make the changes") },
];

const cap = (v) => (v ? v.charAt(0).toUpperCase() + v.slice(1) : "");
function checkSummary() {
  const bad = st.checks.filter((c) => c.state === "fail" || c.state === "warn").length;
  return bad ? `${bad} to fix` : "Ready";
}
function destSummary() {
  const n = st.dests ? st.dests.value().destinations.length : st.settings.destinations.length;
  return n ? `${n} destination${n === 1 ? "" : "s"}` : "Stay on this computer";
}

// ── Small parts ──────────────────────────────────────────────────────────────

function toggle(on, onChange) {
  const input = h("input", { type: "checkbox", checked: on, onChange: (e) => onChange?.(e.target.checked) });
  return { input, el: h("span", { class: "switch" }, input, h("i")) };
}
function toggleRow(title, sub, sw, side) {
  return h("label", { class: "su-toggle" }, sw.el, h("span", { class: "su-toggle-text" }, h("b", { text: title }), h("span", { text: sub })), side && h("span", { class: "su-toggle-side" }, side));
}
function note(kind, ic, ...body) { return h("div", { class: `su-note ${kind}` }, icon(ic), h("div", {}, body)); }
function head(kicker, title, lead) {
  return [h("div", { class: "su-kicker", text: kicker }), h("h1", { class: "su-h1", text: title }), lead && h("p", { class: "su-lead", text: lead })];
}
function section(title, ...kids) { return h("div", { class: "su-section" }, h("div", { class: "su-section-title" }, title), kids); }
const STATE_ICON = { ok: "check", warn: "alert", fail: "x", info: "dot" };
const stateDot = (s) => h("span", { class: `su-state ${s}` }, icon(STATE_ICON[s] || "dot"));

let toastTimer;
function toast(title, body, kind = "info") {
  const host = $("#toasts");
  clearTimeout(toastTimer);
  fill(host, h("div", { class: `toast ${kind}`, role: kind === "critical" ? "alert" : "status" },
    h("div", { class: "t-head" }, h("span", { text: title })), body && h("div", { class: "t-body", text: body })));
  toastTimer = setTimeout(() => host.replaceChildren(), 6000);
}

// ── Pages ────────────────────────────────────────────────────────────────────

const pages = {};

pages.welcome = () => {
  const c = st.cur;
  return [
    ...head("Palamedes setup", "Set up Palamedes on this computer",
      "Palamedes watches what programs do and asks whether it matches what you were doing. This wizard sets it up in a few minutes: no scripts, no terminal."),
    c.configured && h("div", { class: "su-section" }, note("ok", "check", h("b", { text: "Palamedes is already set up here." }),
      ` ${c.settings.setup_completed && !c.settings.setup_completed.startsWith("0001") ? `Last set up ${new Date(c.settings.setup_completed).toLocaleString()}. ` : ""}Your current choices are filled in: change what you need and apply again.`,
      c.running && h("div", { class: "row su-open" }, h("button", { class: "btn sm", type: "button", onClick: openConsole }, icon("external"), "Open the console instead")))),
    h("div", { class: "su-flow" },
      h("div", {}, h("span", { class: "su-flow-n", text: "1" }), h("b", { text: "Check this computer" }), h("span", { text: "Windows, the Sysmon sensor and permission to read its log. One Windows approval fixes what is missing." })),
      h("div", {}, h("span", { class: "su-flow-n", text: "2" }), h("b", { text: "Make your choices" }), h("span", { text: "Your organization, how Palamedes protects, and, if you want them, AI summaries and alerts to your team." })),
      h("div", {}, h("span", { class: "su-flow-n", text: "3" }), h("b", { text: "Apply" }), h("span", { text: "Palamedes is installed for you, starts at sign-in, and opens its console. Nothing changes before this step." }))),
    section([icon("lock"), "Your privacy"],
      note("", "shield", h("b", { text: "Everything stays on this computer by default." }),
        " Palamedes never records keystrokes, typed text, screenshots or document contents. Data leaves this computer only if you add an AI provider elsewhere or an alert destination, and you will see exactly what before you apply.")),
    section([icon("cog"), "This computer"],
      h("div", { class: "su-card" }, h("dl", { class: "su-facts" },
        h("dt", { text: "Computer" }), h("dd", { text: c.computer }),
        h("dt", { text: "Windows account" }), h("dd", { text: c.user }),
        h("dt", { text: "Palamedes" }), h("dd", { class: "mono", text: c.version }),
        h("dt", { text: "Data folder" }), h("dd", { class: "mono", text: c.data_dir })))),
    c.simulated && h("div", { class: "su-section" }, note("warn", "alert", h("b", { text: "Simulated system." }),
      " This computer is not running Windows, so the system check and system changes are simulated. Settings, keys and alert tests are real.")),
  ];
};

/** openConsole opens the running console in this tab and closes the wizard. */
async function openConsole() {
  try {
    const { url } = await api.get("/api/setup/console");
    if (!url) { toast("Palamedes is not running", "Apply your settings to start it.", "medium"); return; }
    await finish(false);
    location.href = url;
  } catch (e) { toast("Could not open the console", e.message, "critical"); }
}

pages.check = () => {
  const list = h("div", { class: "su-checks", id: "su-checks" });
  const out = h("div", { id: "su-check-out" });
  const recheck = h("button", { class: "btn sm", type: "button", onClick: () => runChecks(true) }, icon("refresh"), "Check again");
  const render = () => {
    if (!st.checks) {
      fill(list, [1, 2, 3, 4, 5].map(() => h("div", { class: "su-check loading" }, h("span", { class: "su-state wait" }), h("div", {}, h("div", { class: "su-check-title", text: "." }), h("div", { class: "su-check-detail", text: "." })))));
      return;
    }
    fill(list, st.checks.map((c) => h("div", { class: "su-check" }, stateDot(c.state),
      h("div", {}, h("div", { class: "su-check-title", text: c.title }), h("div", { class: "su-check-detail", text: c.detail })),
      c.state !== "ok" && c.fix && h("span", { class: "tag accent", text: c.fix === "admin" ? "Fixed with approval" : "Sign out once" }))));
    const signOut = st.checks.some((c) => c.fix === "signout" && c.state !== "ok");
    const hard = st.checks.filter((c) => c.state === "fail" && !c.fix);
    fill(out,
      st.needsAdmin && h("div", { class: "su-fixbar" }, h("span", { class: "su-uac" }, icon("shield")),
        h("div", {}, h("b", { text: "One step needs an administrator." }), " Turn on the Sysmon sensor built into Windows, install Palamedes' sensor settings, and let ",
          h("b", { text: st.cur.user }), " read its log. Windows will ask you to approve."),
        h("button", { class: "btn primary", type: "button", id: "su-fix", onClick: fixAdmin }, icon("shield"), "Fix with approval")),
      st.fixed && h("div", { class: "su-section" }, note(st.fixed.ok ? "ok" : "bad", st.fixed.ok ? "check" : "alert", h("b", { text: st.fixed.ok ? "Done." : "That did not finish." }), " ", st.fixed.text)),
      signOut && h("div", { class: "su-section" }, note("warn", "signout", h("b", { text: "Sign out once after setup." }),
        " Windows applies the new permission to read the Sysmon log at your next sign-in. Setup will offer to sign you out at the end.")),
      hard.length > 0 && h("div", { class: "su-section" }, note("bad", "alert", h("b", { text: `${hard.length === 1 ? "One check needs" : `${hard.length} checks need`} your attention.` }),
        " Setup cannot fix these. You can still continue and apply your settings.")),
      !st.needsAdmin && !hard.length && !signOut && h("div", { class: "su-section" }, note("ok", "check", h("b", { text: "This computer is ready." }), " Continue to make your choices.")));
  };
  render();
  pages.check.render = render;
  if (!st.checks) runChecks(false);
  return [
    ...head("Step 2", "This computer", "Palamedes needs Windows 11, the Sysmon sensor built into Windows, and permission to read the sensor's log. Here is what this computer has."),
    h("div", { class: "su-section" }, h("div", { class: "su-section-title" }, "System check", h("span", { class: "spacer" }), recheck), list, out),
  ];
};

async function runChecks(fresh) {
  if (fresh) { st.checks = null; pages.check.render?.(); }
  try {
    const r = await api.get("/api/setup/checks");
    st.checks = r.checks;
    st.needsAdmin = r.needs_admin;
  } catch (e) {
    st.checks = [{ id: "error", title: "The check did not run", state: "fail", detail: e.message }];
  }
  if (STEPS[st.step].id === "check") pages.check.render();
  steps();
}

async function fixAdmin() {
  const b = $("#su-fix");
  b.disabled = true;
  fill(b, h("span", { class: "spin" }), "Waiting for Windows approval…");
  try {
    const r = await api.post("/api/setup/fix");
    st.checks = r.checks;
    st.needsAdmin = r.needs_admin;
    const failed = r.steps.find((x) => x.state === "failed");
    st.fixed = failed ? { ok: false, text: `${failed.title}: ${failed.detail}` } : { ok: true, text: r.steps.map((x) => x.detail ? `${x.title}: ${x.detail}` : x.title).join(". ") + "." };
  } catch (e) {
    st.fixed = { ok: false, text: e.message };
  }
  pages.check.render();
  steps();
}

pages.org = () => {
  const o = st.settings.organization;
  const name = h("input", { class: "input", value: o.name, maxlength: 80, placeholder: "Contoso Ltd", autocomplete: "organization" });
  const device = h("input", { class: "input", value: o.device, maxlength: 80, placeholder: st.cur.computer, spellcheck: "false" });
  const contact = h("input", { class: "input", value: o.contact, maxlength: 120, placeholder: "security@contoso.com or +1 555 0100" });
  const preview = h("div", { class: "mono" });
  const sync = () => {
    Object.assign(o, { name: name.value.trim(), device: device.value.trim(), contact: contact.value.trim() });
    text(preview, `${o.name || "(no organization)"} · ${o.device || st.cur.computer} · contact: ${o.contact || "(none)"}`);
    steps();
  };
  for (const i of [name, device, contact]) i.addEventListener("input", sync);
  sync();
  return [
    ...head("Step 3", "Organization", "These help people recognise this computer and know whom to ask. All three are optional."),
    h("div", { class: "su-section su-card" }, h("div", { class: "su-grid" },
      field("Organization", name, "Your company or team. Shown in the console and in alerts.").el,
      field("Device name", device, `How alerts name this computer. Leave empty to use ${st.cur.computer}.`).el,
      field("Security contact", contact, "Shown with every “Was this you?” question, and in alerts: an email address, phone number or team name.", { wide: true }).el),
    h("div", { class: "su-preview" }, h("div", { class: "su-preview-head" }, icon("send"), "How an alert identifies this computer"), preview)),
  ];
};

pages.protect = () => {
  const s = st.settings;
  const modes = h("div", { class: "choice-grid", role: "radiogroup", "aria-label": "Operating mode" });
  const paint = () => { for (const b of modes.children) b.setAttribute("aria-checked", String(b.dataset.id === s.mode)); steps(); };
  for (const m of MODES) {
    modes.append(h("button", { class: "choice", type: "button", role: "radio", dataset: { id: m.id }, onClick: () => { s.mode = m.id; paint(); } },
      h("span", { class: "choice-head" }, h("b", { text: m.title }), m.tag && h("span", { class: "tag accent", text: m.tag })), h("span", { class: "choice-sub", text: m.sub })));
  }
  paint();
  const budgetOut = h("b", { text: `${s.budget} per day` });
  const budget = h("input", { type: "range", min: 0, max: 10, value: s.budget, "aria-label": "Questions per day",
    onInput: (e) => { s.budget = Number(e.target.value); text(budgetOut, `${s.budget} per day`); } });
  const quietOn = !!s.quiet_start;
  const qs = h("input", { class: "input", type: "time", value: s.quiet_start || "22:00", "aria-label": "Quiet hours start" });
  const qe = h("input", { class: "input", type: "time", value: s.quiet_end || "07:00", "aria-label": "Quiet hours end" });
  const times = h("span", { class: "su-times" }, qs, h("span", { class: "faint", text: "to" }), qe);
  const setQuiet = (on) => { s.quiet_start = on ? qs.value : ""; s.quiet_end = on ? qe.value : ""; times.hidden = !on; };
  qs.addEventListener("change", () => setQuiet(true));
  qe.addEventListener("change", () => setQuiet(true));
  times.hidden = !quietOn;
  const retention = h("select", { class: "input", "aria-label": "Keep raw events for", onChange: (e) => { s.retention_days = Number(e.target.value); } },
    Object.entries(RETENTION).map(([v, t]) => h("option", { value: v, text: t, selected: Number(v) === s.retention_days })));
  if (!RETENTION[s.retention_days]) retention.prepend(h("option", { value: s.retention_days, text: `${s.retention_days} days`, selected: true }));
  return [
    ...head("Step 4", "Protection", "How much Palamedes does on its own, how often it may interrupt, and how it runs on this computer."),
    section("Operating mode", modes, h("p", { class: "fineprint", text: "You can switch modes at any time from the console's masthead." })),
    section("Interruptions",
      h("div", { class: "su-card" },
        h("div", { class: "su-toggle" }, h("span", { class: "su-toggle-text" }, h("b", { text: "Questions per day" }),
          h("span", { text: "High and critical findings always ask. This limits the rest; others wait in the console." })),
        h("span", { class: "su-toggle-side su-range" }, budget, budgetOut)),
        toggleRow("Quiet hours", "Medium findings wait until the period ends. High and critical still interrupt.", toggle(quietOn, setQuiet), times),
        toggleRow("Windows notifications", "A notification for new or escalated high and critical findings.", toggle(s.notifications, (v) => { s.notifications = v; })),
        h("div", { class: "su-toggle" }, h("span", { class: "su-toggle-text" }, h("b", { text: "Keep raw events for" }),
          h("span", { text: "Findings and the evidence chain are kept for audit whatever you choose." })), h("span", { class: "su-toggle-side" }, retention)))),
    section("Running on this computer",
      h("div", { class: "su-card" },
        toggleRow(`Install for ${st.cur.user}`, "Copies palamedes.exe to your programs folder, so this download can be deleted.", toggle(st.install, (v) => { st.install = v; }), h("span", { class: "su-path", text: st.cur.install_dir })),
        toggleRow("Start at sign-in", "Starts hidden each time you sign in, and restarts if it stops. No administrator rights needed.", toggle(st.startAtSignIn, (v) => { st.startAtSignIn = v; })),
        toggleRow("Start when setup finishes", "Then opens the console in this browser.", toggle(st.startNow, (v) => { st.startNow = v; })))),
  ];
};

pages.ai = () => {
  st.ai ||= aiEditor({ ai: st.settings.ai, defaults: st.cur.default_ai_urls, test: async (ai, key) => (await api.post("/api/setup/ai/test", { ai, key })).text });
  return [
    ...head("Step 5", "AI summaries", "Optional. An AI model can rewrite a finding's explanation in plain language when you ask for it. Palamedes detects and decides without it."),
    h("div", { class: "su-section" }, st.ai.el),
  ];
};

pages.alerts = () => {
  st.dests ||= destinationsEditor({ list: st.settings.destinations, test: (destination, secret) =>
    api.post("/api/setup/destinations/test", { organization: st.settings.organization, destination, secret }) });
  return [
    ...head("Step 6", "Alerts to your team", "Optional. Send each new or escalated finding to where your security team works. Only summary fields are sent: never raw events, command lines or evidence."),
    h("div", { class: "su-section" }, st.dests.el),
  ];
};

pages.review = () => {
  const s = collect();
  const edit = (id) => h("button", { class: "btn sm ghost", type: "button", onClick: () => go(STEPS.findIndex((x) => x.id === id)) }, "Edit");
  const card = (title, id, ...kids) => h("div", { class: "su-card" }, h("div", { class: "su-review-head" }, title, edit(id)), kids);
  const facts = (...pairs) => h("dl", { class: "su-facts" }, pairs.flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })]));
  const egress = [];
  if (s.ai.provider !== "off" && s.ai.remote_consent) egress.push({ ic: "spark", title: `AI summaries · ${AI_LABEL[s.ai.provider]}`, host: hostOf(s.ai.url), what: "A finding's title, severity and explanation, only when someone asks for a summary." });
  for (const d of s.destinations.filter((x) => x.enabled)) egress.push({ ic: d.kind === "syslog" ? "chip" : "send", title: d.name === KIND_LABEL[d.kind] ? d.name : `${d.name} · ${KIND_LABEL[d.kind]}`, host: d.kind === "syslog" ? `${d.url} over ${d.protocol.toUpperCase()}` : hostOf(d.url), what: `Summary fields of new and escalated findings, ${d.min_severity} and above.` });
  const plan = [
    "Save your settings; seal keys and secrets for your Windows account",
    st.needsAdmin && "Turn on Sysmon and allow log access (Windows asks for approval)",
    st.install && `Install Palamedes in ${st.cur.install_dir}`,
    st.cur.running && "Stop the running copy of Palamedes, cleanly",
    st.startAtSignIn ? "Start Palamedes at sign-in" : "Remove the start-at-sign-in task, if there is one",
    st.startNow && "Start Palamedes and open the console",
  ].filter(Boolean);
  return [
    ...head("Step 7", "Review", "Nothing has changed yet. Check your choices, then apply."),
    h("div", { class: "su-section su-review" },
      card("Organization", "org", facts(["Organization", s.organization.name || "Not set"], ["Device name", s.organization.device || st.cur.computer], ["Security contact", s.organization.contact || "Not set"])),
      card("Protection", "protect", facts(["Mode", cap(s.mode)], ["Questions per day", String(s.budget)], ["Quiet hours", s.quiet_start ? `${s.quiet_start} to ${s.quiet_end}` : "Off"],
        ["Notifications", s.notifications ? "On" : "Off"], ["Raw events kept", `${s.retention_days} days`],
        ["Start at sign-in", st.startAtSignIn ? "Yes" : "No"])),
      card("Leaves this computer", "alerts", egress.length
        ? h("ul", { class: "su-egress" }, egress.map((e) => h("li", {}, h("span", { class: "dest-icon" }, icon(e.ic)), h("div", {}, h("b", { text: e.title }), h("span", { class: "mono small", text: e.host }), h("div", { class: "muted", text: e.what })))))
        : h("ul", { class: "su-egress" }, h("li", {}, h("span", { class: "su-state ok" }, icon("check")), h("div", {}, h("b", { text: "Nothing" }), h("div", { class: "muted", text: "No AI provider off this computer and no alert destination." }))))),
      card("What setup will do", "protect", h("ol", { class: "su-plan" }, plan.map((p) => h("li", { text: p }))))),
  ];
};

pages.apply = () => {
  const list = h("ol", { class: "su-run", id: "su-run" });
  const out = h("div", { id: "su-apply-out" });
  pages.apply.paint = (p) => {
    fill(list, p.steps.map((x) => h("li", { class: x.state },
      x.state === "running" || x.state === "waiting" ? h("span", { class: "su-state wait" }, h("span", { class: "spin" }))
        : stateDot({ done: "ok", failed: "fail", skipped: "info", pending: "wait" }[x.state] || "wait"),
      h("div", {}, h("div", { class: "su-check-title", text: x.title }), x.detail && h("div", { class: "su-check-detail", text: x.detail })))));
    if (!p.finished) { fill(out); return; }
    if (!p.ok) {
      fill(out, h("div", { class: "su-done bad" }, h("span", { class: "su-done-icon" }, icon("alert")), h("div", {},
        h("h2", { text: "Setup stopped" }), h("p", { text: p.message }),
        h("p", { text: "Steps that finished are kept. Fix the problem and apply again." }),
        h("div", { class: "row" }, h("button", { class: "btn primary", type: "button", onClick: apply }, icon("refresh"), "Try again"),
          h("button", { class: "btn", type: "button", onClick: () => { st.applying = false; go(STEPS.length - 2); } }, "Back to review")))));
      return;
    }
    const opened = h("div", { class: "row" });
    if (p.url) opened.append(h("a", { class: "btn primary", href: p.url, onClick: () => finish(false) }, icon("external"), "Open the console"));
    if (p.sign_out) opened.append(h("button", { class: "btn primary", type: "button", onClick: signOut }, icon("signout"), "Sign out now"));
    opened.append(h("button", { class: "btn", type: "button", onClick: () => finish(true) }, "Close setup"));
    fill(out, h("div", { class: `su-done ${p.sign_out ? "warn" : ""}` }, h("span", { class: "su-done-icon" }, icon(p.sign_out ? "signout" : "check")), h("div", {},
      h("h2", { text: p.sign_out ? "Almost done: sign out once" : p.url ? "Palamedes is running" : "Setup is complete" }),
      h("p", { text: p.sign_out
        ? "Windows applies the new log permission at your next sign-in. Palamedes starts then by itself, and its console link is written to the log in your data folder."
        : p.url ? "It now watches this computer and will ask when something looks unlike you. The console opens in this browser." : "Your settings are saved. Open Palamedes from the Start menu (Palamedes) when you want it running." }),
      opened)));
  };
  return [...head("Step 8", "Applying your choices", "Keep this page open until setup finishes."), h("div", { class: "su-section" }, list, out)];
};

// ── Collect, validate, apply ─────────────────────────────────────────────────

function hostOf(url) { try { return new URL(url).hostname; } catch { return url; } }

/** collect merges the editors into the settings being edited. */
function collect() {
  const s = st.settings;
  if (st.ai) { const v = st.ai.value(); s.ai = v.ai; st.aiKey = v.key; }
  if (st.dests) { const v = st.dests.value(); s.destinations = v.destinations; st.destSecrets = v.secrets; }
  return s;
}

/** valid checks the current page before moving on; returns a problem or "". */
function valid(id) {
  if (id === "ai" && st.ai) return st.ai.check();
  if (id === "alerts" && st.dests) return st.dests.check();
  return "";
}

async function apply() {
  const s = collect();
  st.applying = true;
  steps();
  try {
    await api.post("/api/setup/apply", { settings: s, ai_key: st.aiKey ?? null, destination_secrets: st.destSecrets || {},
      install: st.install, start_at_sign_in: st.startAtSignIn, start_now: st.startNow });
  } catch (e) {
    st.applying = false;
    go(STEPS.length - 2);
    toast("Your settings were not accepted", e.message, "critical");
    return;
  }
  go(STEPS.length - 1);
  poll();
}

async function poll() {
  let p;
  try { p = await api.get("/api/setup/progress"); } catch { setTimeout(poll, 1000); return; }
  pages.apply.paint(p);
  if (!p.finished) { setTimeout(poll, 400); return; }
  st.applying = false;
  st.done = p.ok;
  if (p.ok) st.checks = null;
  steps();
}

async function signOut() {
  try { await api.post("/api/setup/signout"); finish(true); } catch (e) { toast("Could not sign out", e.message, "critical"); }
}

async function finish(showClosed) {
  try { await api.post("/api/setup/finish"); } catch { /* the server may already be closing */ }
  if (showClosed) {
    document.body.classList.add("closed");
    fill($("#su-page"), h("div", { class: "su-closed" }, h("div", {}, h("span", { class: "su-done-icon" }, icon("check")),
      h("b", { text: "Setup is closed" }), h("span", { text: "You can close this tab. Run palamedes.exe again any time to change these settings." }))));
    $("#su-foot").hidden = true;
  }
}

// ── Navigation ───────────────────────────────────────────────────────────────

function steps() {
  const ol = $("#su-steps");
  fill(ol, STEPS.map((x, i) => h("li", { class: `${i === st.step ? "current" : ""} ${i < st.reached || (st.done && i === st.step) ? "done" : ""}` },
    h("button", { type: "button", disabled: i > st.reached || st.applying || st.done || (i === STEPS.length - 1 && i !== st.step), "aria-current": i === st.step ? "step" : false, onClick: () => go(i) },
      h("span", { class: "su-num" }, i < st.step || st.done ? icon("check") : String(i + 1)),
      h("span", { class: "su-step-title", text: x.title }), h("span", { class: "su-step-sub", text: x.sub() })))));
  $("#su-bar").style.setProperty("width", `${Math.round(((st.done ? STEPS.length : st.step) / (STEPS.length - 1)) * 100)}%`);
}

function go(i) {
  const leaving = STEPS[st.step]?.id;
  if (i > st.step) {
    const problem = valid(leaving);
    if (problem) { text("#su-hint", `Check the highlighted field: ${problem}.`); return; }
  }
  if (leaving) collect();
  st.step = Math.max(0, Math.min(STEPS.length - 1, i));
  st.reached = Math.max(st.reached, st.step);
  const id = STEPS[st.step].id;
  const page = $("#su-page");
  fill(page, h("div", { class: "view-enter" }, pages[id]()));
  page.scrollTop = 0;
  page.focus({ preventScroll: true });
  text("#su-hint", "");
  $("#su-foot").hidden = id === "apply";
  const back = $("#su-back"), next = $("#su-next");
  back.hidden = st.step === 0 || id === "apply";
  next.hidden = id === "apply";
  fill(next, id === "review" ? [icon("check"), "Apply"] : id === "welcome" ? ["Get started", icon("arrow")] : ["Continue", icon("arrow")]);
  text("#su-count", id === "apply" ? "" : `Step ${st.step + 1} of ${STEPS.length}`);
  steps();
}

// ── Start-up ─────────────────────────────────────────────────────────────────

async function boot() {
  st.cur = await api.get("/api/setup/current");
  st.settings = structuredClone(st.cur.settings);
  st.settings.destinations ||= [];
  st.settings.organization ||= { name: "", device: "", contact: "" };
  st.startAtSignIn = st.cur.has_task || !st.cur.configured;
  $("#sim-tag").hidden = !st.cur.simulated;
  text("#su-meta", st.cur.version);
  fill($("#su-who"), "Setting up for ", h("b", { text: st.cur.user }), " on ", h("b", { text: st.cur.computer }), ". Nothing changes until you apply.");
  $("#su-back").addEventListener("click", () => go(st.step - 1));
  let pending; // keep the step list's summaries current as people type
  const refresh = () => { clearTimeout(pending); pending = setTimeout(() => { collect(); steps(); }, 150); };
  $("#su-page").addEventListener("input", refresh);
  $("#su-page").addEventListener("click", refresh);
  $("#su-next").addEventListener("click", () => (STEPS[st.step].id === "review" ? apply() : go(st.step + 1)));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && e.ctrlKey && !$("#su-next").hidden) $("#su-next").click();
  });
  window.addEventListener("beforeunload", (e) => { if (st.applying) e.preventDefault(); });
  go(0);
  api.get("/api/setup/checks").then((r) => { st.checks ??= r.checks; st.needsAdmin = r.needs_admin; steps(); }).catch(() => {});
}

boot().catch((e) => fill($("#su-page"), note("bad", "alert", h("b", { text: "Setup could not start." }), ` ${e.message}. Close this tab and run palamedes.exe again.`)));
