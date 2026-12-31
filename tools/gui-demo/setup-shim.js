// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         tools/gui-demo/setup-shim.js
//  Description:  Stands in for the setup server in docs/setup-demo.html, so
//                the real wizard (setup.js, forms.js) runs in any browser
//                with no server. It plays a fresh Windows 11 laptop: Sysmon
//                off, no log access, one administrator approval to fix both.
//                Tests succeed after a realistic pause; nothing is sent and
//                nothing is changed. Validation mirrors internal/config.
//                "Open the console" leads to window.PALAMEDES_CONSOLE_URL
//                (build.py points it at gui-demo.html, next to this page).
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

(() => {
  "use strict";
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const json = (v, status = 200) => new Response(JSON.stringify(v), { status, headers: { "Content-Type": "application/json" } });
  const fail = (msg, status = 400) => json({ error: msg }, status);
  const LOOPBACK = /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/i;
  const hostOf = (u) => { try { return new URL(u).hostname; } catch { return ""; } };

  const USER = "CONTOSO\\rayyan";
  const machine = { admin: false, task: false, running: false };
  let saved = null;
  let progress = { steps: [], running: false, finished: false, ok: false };

  const defaults = () => ({
    mode: "assist", budget: 3, quiet_start: "", quiet_end: "", notifications: true, retention_days: 30,
    organization: { name: "", device: "", contact: "" },
    ai: { provider: "off", url: "http://127.0.0.1:11434", model: "llama3.2", remote_consent: false, has_key: false },
    destinations: [], setup_completed: "0001-01-01T00:00:00Z",
  });

  function checks() {
    const a = machine.admin;
    return [
      { id: "windows", title: "Windows 11", state: "ok", detail: "Build 26200 (25H2)" },
      a ? { id: "sysmon", title: "Sysmon sensor", state: "ok", detail: "The Sysmon service is running" }
        : { id: "sysmon", title: "Sysmon sensor", state: "fail", detail: "Sysmon is not running. Setup turns on the version built into Windows", fix: "admin" },
      a ? { id: "logaccess", title: "Permission to read the Sysmon log", state: "ok", detail: `${USER} can read it` }
        : { id: "logaccess", title: "Permission to read the Sysmon log", state: "fail", detail: `${USER} is not in Event Log Readers`, fix: "admin" },
      { id: "port", title: "Console address 127.0.0.1:7470", state: "ok", detail: "Free" },
      { id: "disk", title: "Disk space", state: "ok", detail: "212.4 GB free" },
    ];
  }
  const needsAdmin = () => checks().some((c) => c.fix === "admin" && c.state !== "ok");

  /** problem mirrors config.Validate for what the wizard edits. */
  function problem(s) {
    if (!["observe", "assist", "execute"].includes(s.mode)) return "mode must be observe, assist or execute";
    const a = s.ai;
    if (a.provider !== "off") {
      const host = hostOf(a.url), local = LOOPBACK.test(host);
      if (!a.model || /\s/.test(a.model)) return "name the AI model, for example llama3.2";
      if (!host) return "AI address: enter a full URL";
      if (a.provider === "ollama" && !local) return "a local model must run on this computer (127.0.0.1 or localhost)";
      if (!local && !a.url.startsWith("https:")) return "an AI provider off this computer must use https";
      if (!local && !a.remote_consent) return `sending finding explanations to ${host} needs consent: tick the confirmation`;
    }
    if (s.destinations.length > 10) return "at most 10 alert destinations";
    return "";
  }

  async function apply(plan) {
    const s = plan.settings;
    const steps = [
      { id: "settings", title: "Save settings and keys" },
      { id: "admin", title: "Turn on Sysmon and log access (administrator approval)" },
      { id: "stop", title: "Stop the running copy" },
      { id: "install", title: `Install for ${USER}` },
      { id: "task", title: "Start at sign-in" },
      { id: "start", title: "Start Palamedes" },
    ].map((x) => ({ ...x, state: "pending" }));
    progress = { steps, running: true, finished: false, ok: false };
    const set = (id, state, detail = "") => Object.assign(steps.find((x) => x.id === id), { state, detail });
    set("settings", "running"); await sleep(700);
    saved = structuredClone(s);
    saved.ai.has_key = !!plan.ai_key || !!s.ai.has_key;
    saved.setup_completed = new Date().toISOString();
    set("settings", "done", "Saved to C:\\Users\\rayyan\\AppData\\Local\\Palamedes\\settings.json; keys sealed for this Windows user");
    if (needsAdmin()) {
      set("admin", "waiting", "Approve the Windows prompt to continue"); await sleep(2200);
      machine.admin = true;
      set("admin", "done", "Turned on built-in Sysmon; Installed Palamedes' Sysmon configuration; Allowed, from now on");
    } else set("admin", "skipped", "Already done");
    set("stop", "skipped", "Not running");
    if (plan.install) { set("install", "running"); await sleep(900); set("install", "done", "C:\\Users\\rayyan\\AppData\\Local\\Programs\\Palamedes\\palamedes.exe"); } else set("install", "skipped", "Runs from Downloads\\palamedes.exe");
    if (plan.start_at_sign_in) { set("task", "running"); await sleep(800); machine.task = true; set("task", "done", "Starts hidden each time CONTOSO\\rayyan signs in"); } else set("task", "skipped", "Not chosen");
    if (plan.start_now) { set("start", "running"); await sleep(1400); machine.running = true; set("start", "done", "Running"); } else set("start", "skipped", "Not chosen");
    Object.assign(progress, { running: false, finished: true, ok: true, url: plan.start_now ? (window.PALAMEDES_CONSOLE_URL || "#console") : "", sign_out: false });
  }

  const routes = [
    ["GET", "/api/setup/current", () => json({
      settings: saved ? structuredClone(saved) : defaults(), configured: !!saved, user: USER, computer: "CONTOSO-LT-042",
      version: "__VERSION__", // filled in by build.py simulated: false, install_dir: "C:\\Users\\rayyan\\AppData\\Local\\Programs\\Palamedes",
      data_dir: "C:\\Users\\rayyan\\AppData\\Local\\Palamedes", has_task: machine.task, running: machine.running,
      default_ai_urls: { ollama: "http://127.0.0.1:11434", openai: "https://api.openai.com/v1", anthropic: "https://api.anthropic.com" } })],
    ["GET", "/api/setup/checks", async () => { await sleep(900); return json({ checks: checks(), needs_admin: needsAdmin() }); }],
    ["POST", "/api/setup/fix", async () => {
      await sleep(2600); // the person approves the UAC prompt
      machine.admin = true;
      return json({ steps: [
        { id: "feature", title: "Turn on built-in Sysmon", state: "done", detail: "Turned on" },
        { id: "config", title: "Install Palamedes' Sysmon configuration", state: "done", detail: "Service installed" },
        { id: "group", title: `Let ${USER} read the Sysmon log`, state: "done", detail: "Allowed, from now on" }],
      checks: checks(), needs_admin: false });
    }],
    ["POST", "/api/setup/ai/test", async (b) => {
      const p = problem({ ...defaults(), ai: { ...b.ai, remote_consent: true } });
      if (p) return fail(p);
      await sleep(1200);
      if (b.ai.provider !== "ollama" && !b.key && !saved?.ai.has_key) return fail(`${hostOf(b.ai.url)} refused the request: 401 Unauthorized (no API key)`, 502);
      return json({ text: "OK" });
    }],
    ["POST", "/api/setup/destinations/test", async () => { await sleep(1000); return json({ result: "delivered" }); }],
    ["POST", "/api/setup/apply", (plan) => {
      const p = problem(plan.settings);
      if (p) return fail(p);
      if (progress.running) return fail("setup is already applying changes", 409);
      apply(plan);
      return json(progress, 202);
    }],
    ["GET", "/api/setup/console", () => json({ url: machine.running ? (window.PALAMEDES_CONSOLE_URL || "#console") : "" })],
    ["GET", "/api/setup/progress", () => json(structuredClone(progress))],
    ["POST", "/api/setup/signout", () => json({ ok: true })],
    ["POST", "/api/setup/finish", () => json({ ok: true })],
  ];

  const real = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url, location.href);
    const method = (init.method || "GET").toUpperCase();
    const route = routes.find(([m, p]) => m === method && p === url.pathname);
    if (!route) return url.pathname.startsWith("/api/") ? fail("not in this demo", 404) : real(input, init);
    const body = init.body ? JSON.parse(init.body) : {};
    await sleep(120);
    return route[2](body);
  };

  document.addEventListener("DOMContentLoaded", () => {
    const tag = document.getElementById("sim-tag");
    tag.textContent = "DEMO";
    tag.title = "A demo: nothing is sent and nothing on this computer changes";
    tag.hidden = false;
    const observer = new MutationObserver(() => { tag.hidden = false; });
    observer.observe(tag, { attributes: true, attributeFilter: ["hidden"] });
  });
})();
