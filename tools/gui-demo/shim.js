// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         tools/gui-demo/shim.js
//  Description:  Stands in for the Palamedes server inside the standalone GUI
//                demo. It replays a recorded session (session.json: the live
//                event stream with its timing, plus snapshots) through mock
//                fetch() and EventSource objects, so the real dashboard code
//                (app.js, app.css) runs unchanged. Timestamps are shifted to
//                "now", and clicks (answer, approve, reject, undo, mode, task,
//                dismiss, verify, checkpoint, delete, allow rules, notes,
//                settings, AI and destination tests) change the mock state
//                the way the engine would.
//                The recording is minutes long, so the charts' earlier history
//                (24 hours of minutes, 7 days of hours) is synthesized from a
//                seeded generator with a plausible working-day rhythm; the
//                demo banner says the whole machine is simulated.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

(() => {
  "use strict";
  const REC = JSON.parse(document.getElementById("palamedes-session").textContent);
  const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
  const recordedAt = Date.parse(REC.recorded_at);
  const timeline = REC.timeline;
  const injections = REC.injections;
  const ambientEnd = injections.length ? injections[0].t : 15000;

  // ── Time: everything recorded is moved so it happens now ──────────────────
  let shiftMs = 0; // set when the dashboard connects
  function shift(v, d) {
    if (typeof v === "string") {
      if (ISO.test(v) && !v.startsWith("0001")) return new Date(Date.parse(v) + d).toISOString();
      return v;
    }
    if (Array.isArray(v)) return v.map((x) => shift(x, d));
    if (v && typeof v === "object") {
      const o = {};
      for (const k of Object.keys(v)) o[k] = shift(v[k], d);
      return o;
    }
    return v;
  }
  const iso = () => new Date().toISOString();
  const hex = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");

  // ── Mock engine state ─────────────────────────────────────────────────────
  const m = {
    state: null, events: [], findings: new Map(), questions: new Map(), actions: new Map(),
    evidence: [], mode: null, declared: undefined,
    minutes: new Map(), intents: [], allows: [], settings: null, ruleSeq: 0,
  };

  function boot() {
    shiftMs = Date.now() - recordedAt;
    const init = shift(REC.initial, shiftMs);
    m.state = init.state;
    m.mode = init.state.mode;
    m.events = init.events;
    for (const q of init.questions) m.questions.set(q.id, q);
    for (const a of init.actions) m.actions.set(a.id, a);
    const recs = shift(REC.final.evidence.records, shiftMs).filter((r) => Date.parse(r.time) <= Date.now());
    m.evidence = recs; // newest first, as the server returns them
    m.settings = settingsOf(REC.final.settings);
    m.allows = shift(REC.final.allow || [], shiftMs);
    history();
  }

  /** settingsOf brings a recorded settings object to the current shape (0.4). */
  function settingsOf(rec) {
    const s = { mode: "assist", budget: 3, quiet_start: "", quiet_end: "", notifications: true, retention_days: 30,
      organization: { name: "Contoso Ltd", device: "RAYYAN-LAB", contact: "soc@contoso.com" },
      ai: { provider: "off", url: "http://127.0.0.1:11434", model: "llama3.2", remote_consent: false, has_key: false },
      destinations: [], ...structuredClone(rec) };
    for (const k of ["narration", "narration_url", "narration_model"]) delete s[k];
    return s;
  }
  /** The "never stored" list as internal/web/api.go has it now (the recording predates 0.4). */
  const NEVER = ["Keystrokes or any typed text", "Document, email or web page contents",
    "Raw window titles (reduced to a category and a salted hash)", "Screenshots, audio or camera",
    "Raw events, command lines or evidence sent off this computer"];
  const LOOPBACK = /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/i;
  const hostOf = (u) => { try { return new URL(u).hostname; } catch { return ""; } };
  /** checkSettings mirrors internal/config's Validate for the fields the preview edits. */
  function checkSettings(b) {
    if (b.budget < 0 || b.budget > 50) return "budget must be 0 to 50";
    const a = b.ai || {};
    if (a.provider && a.provider !== "off") {
      if (!a.model || /\s/.test(a.model)) return "name the AI model, for example llama3.2";
      const local = LOOPBACK.test(hostOf(a.url));
      if (!hostOf(a.url)) return "AI address: enter a full URL";
      if (a.provider === "ollama" && !local) return "a local model must run on this computer (127.0.0.1 or localhost)";
      if (!local && !a.url.startsWith("https:")) return "an AI provider off this computer must use https";
      if (!local && !a.remote_consent) return `sending finding explanations to ${hostOf(a.url)} needs consent: tick the confirmation`;
    }
    if ((b.destinations || []).length > 10) return "at most 10 alert destinations";
    return "";
  }
  /** egress lists what the preview's settings would send off the computer. */
  function egress() {
    const s = m.settings, out = [];
    if (s.ai.provider !== "off" && !LOOPBACK.test(hostOf(s.ai.url)))
      out.push({ kind: "ai", name: `AI summaries (${s.ai.model})`, host: hostOf(s.ai.url), enabled: true, what: "A finding's title, severity and explanation, only when someone asks for a summary", stat: { sent: 0, failed: 0, dropped: 0 } });
    for (const d of s.destinations)
      out.push({ kind: d.kind, name: d.name, host: d.kind === "syslog" ? d.url : hostOf(d.url), enabled: d.enabled,
        what: `Summary fields of new and escalated findings, ${d.min_severity} and above`, stat: { sent: d.enabled ? 2 : 0, failed: 0, dropped: 0 } });
    return out;
  }

  // ── Synthesized history for the charts ────────────────────────────────────
  // A seeded generator (mulberry32) so every visit draws the same past.
  function prng(seed) {
    return () => {
      seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t >>> 0) / 4294967296);
    };
  }
  const MIN = 60000, HOUR = 3600000;
  let pastHours = [];
  function classAt(hr, r) {
    if (hr < 7 || hr >= 23) return "idle";
    if (hr === 12) return r < 0.6 ? "browse" : "media";
    if (hr >= 9 && hr < 17) return ["develop", "develop", "terminal", "documents", "communicate", "browse"][Math.floor(r * 6)];
    return ["browse", "media", "documents", "communicate"][Math.floor(r * 4)];
  }
  function history() {
    const rnd = prng(2026);
    const nowMin = Math.floor(Date.now() / MIN) * MIN;
    const start = Date.parse(m.state.started || iso());
    // 24 hours of minutes before the recording began.
    let cls = "idle", left = 0;
    for (let t = nowMin - 1440 * MIN; t < Math.min(start, nowMin); t += MIN) {
      const hr = new Date(t).getHours();
      if (left-- <= 0) { cls = classAt(hr, rnd()); left = 8 + Math.floor(rnd() * 40); }
      if (hr < 7 || hr >= 23) cls = "idle";
      // Whatever the viewer's clock says, the person was at work in the
      // last ninety minutes before the recording, as the recording shows.
      if (t >= start - 90 * MIN && cls === "idle") cls = rnd() < 0.5 ? "develop" : "documents";
      const busy = cls === "idle" ? 0.15 : 1;
      const ev = Math.round((4 + rnd() * 18) * busy);
      const div = cls === "idle" ? rnd() * 0.05 : Math.pow(rnd(), 3) * 0.32;
      m.minutes.set(t, { t: new Date(t).toISOString(), events: ev, lanes: split(ev, cls, rnd), score: div * 0.8, divergence: div, findings: 0, class: cls, idle: cls === "idle", posture: 100 });
    }
    // Two small findings yesterday, so the 24-hour view has texture.
    for (const back of [19 * 60 + 13, 7 * 60 + 41]) {
      const k = nowMin - back * MIN, x = m.minutes.get(k);
      if (x && k < start) Object.assign(x, { findings: 1, score: back > 600 ? 0.47 : 0.31, divergence: back > 600 ? 0.58 : 0.42 });
    }
    // Seven days of hours, ending where the recording begins.
    const nowHour = Math.floor(Date.now() / HOUR) * HOUR;
    for (let t = nowHour - 167 * HOUR; t < nowHour; t += HOUR) {
      const hr = new Date(t).getHours(), day = new Date(t).getDay();
      const work = hr >= 8 && hr < 23 ? (day === 0 || day === 6 ? 0.55 : 1) : 0.08;
      const h = { t: new Date(t).toISOString(), events: Math.round((700 + rnd() * 900) * work), posture: 100, critical: 0, high: 0, medium: 0, low: 0, max_score: rnd() * 0.25 * work };
      if (work > 0.5 && rnd() < 0.035) { h.low = 1; h.posture = 98; h.max_score = 0.3; }
      if (work > 0.5 && rnd() < 0.012) { h.medium = 1; h.posture = 92; h.max_score = 0.46; }
      pastHours.push(h);
    }
    const tue = pastHours.find((x) => new Date(x.t).getHours() === 15 && Date.parse(x.t) < nowHour - 72 * HOUR);
    if (tue) Object.assign(tue, { high: 1, posture: 82, max_score: 0.66 });
    for (const x of shift(REC.timeline.filter((x) => x.type === "intent").slice(0, 1).map((x) => x.data), shiftMs)) m.intents.push({ ...x, t: iso() });
  }

  // How a minute's events spread over the six lanes (process, network,
  // file, registry, access, user) for each kind of activity.
  const MIX = {
    develop: [0.22, 0.18, 0.2, 0.02, 0.01, 0.37], terminal: [0.3, 0.2, 0.14, 0.03, 0.01, 0.32], documents: [0.06, 0.1, 0.24, 0.03, 0, 0.57],
    browse: [0.04, 0.5, 0.06, 0.01, 0, 0.39], communicate: [0.03, 0.42, 0.05, 0.01, 0, 0.49], media: [0.02, 0.55, 0.02, 0, 0, 0.41],
    files: [0.05, 0.05, 0.5, 0.02, 0, 0.38], admin: [0.25, 0.1, 0.15, 0.15, 0.02, 0.33], idle: [0.4, 0.45, 0.1, 0.05, 0, 0],
  };
  function split(n, cls, rnd) {
    const mix = MIX[cls] || MIX.develop;
    const lanes = mix.map((p) => Math.round(n * p * (0.7 + rnd() * 0.6)));
    return lanes;
  }
  const LANE = { process_start: 0, process_end: 0, network: 1, dns: 1, file_create: 2, file_read: 2, registry: 3, process_open: 4, auth: 4, foreground: 5, input: 5 };

  /** minute returns the live bucket for a time, carrying the intent class. */
  function minute(ts) {
    const k = Math.floor(Date.parse(ts) / MIN) * MIN;
    let x = m.minutes.get(k);
    if (!x) {
      const prev = m.minutes.get(k - MIN);
      const it = m.intents[m.intents.length - 1];
      x = { t: new Date(k).toISOString(), events: 0, lanes: [0, 0, 0, 0, 0, 0], score: 0, divergence: 0, findings: 0,
        class: it?.class || prev?.class || "unknown", idle: !!it?.idle, posture: m.state?.posture ?? 100 };
      m.minutes.set(k, x);
    }
    return x;
  }
  function record(type, data) {
    switch (type) {
      case "event": {
        const x = minute(data.time);
        x.events++;
        if (data.kind in LANE) x.lanes[LANE[data.kind]]++;
        break;
      }
      case "finding": {
        const x = minute(data.updated || iso());
        x.score = Math.max(x.score, data.score);
        x.divergence = Math.max(x.divergence, data.divergence);
        if (!m.findings.has(data.id)) x.findings++;
        break;
      }
      case "intent": m.intents.push({ t: iso(), label: data.label, class: data.class, confidence: data.confidence, idle: data.idle, declared: data.declared });
        Object.assign(minute(iso()), { class: data.class, idle: data.idle }); break;
      case "state": minute(iso()).posture = Math.min(minute(iso()).posture, data.posture); break;
    }
  }
  function liveHours() {
    const out = new Map();
    for (const x of m.minutes.values()) {
      const k = Math.floor(Date.parse(x.t) / HOUR) * HOUR;
      if (Date.parse(x.t) < Date.parse(m.state.started || iso())) continue;
      const h = out.get(k) || { t: new Date(k).toISOString(), events: 0, posture: 100, critical: 0, high: 0, medium: 0, low: 0, max_score: 0 };
      h.events += x.events; h.posture = Math.min(h.posture, x.posture); h.max_score = Math.max(h.max_score, x.score);
      out.set(k, h);
    }
    for (const f of m.findings.values()) {
      const h = out.get(Math.floor(Date.parse(f.created) / HOUR) * HOUR);
      if (h) h[f.severity]++;
    }
    return [...out.values()];
  }

  const lastSeq = () => (m.evidence[0] ? m.evidence[0].seq : 0);
  function addEvidence(kind, ref) {
    const r = { seq: lastSeq() + 1, time: iso(), kind, ref, data: {}, data_hash: hex(32), prev: m.evidence[0]?.hash || "0".repeat(64), hash: hex(32) };
    m.evidence.unshift(r);
    emit("evidence", r);
    return r;
  }

  /** Recompute the counts the dashboard shows, from the mock state. */
  function decorate(st) {
    const s = structuredClone(st);
    s.mode = m.mode;
    if (m.declared !== undefined) s.intent.declared = m.declared;
    const f = { open: 0, critical: 0, high: 0, medium: 0, low: 0, total: 0 };
    let posture = 100;
    for (const x of m.findings.values()) {
      f.total++;
      if (x.status === "open" || x.status === "confirmed") posture -= { critical: 30, high: 18, medium: 8, low: 2 }[x.severity] || 0;
      if (x.status !== "open" && x.status !== "confirmed") continue;
      f.open++;
      f[x.severity]++;
    }
    s.findings = f;
    s.posture = Math.max(0, posture);
    const qs = [...m.questions.values()];
    s.questions.pending = qs.filter((q) => !q.answered).length;
    const as = [...m.actions.values()];
    s.actions = { awaiting: as.filter((a) => a.status === "awaiting_confirmation").length, verified: as.filter((a) => a.status === "verified").length, total: as.length };
    if (m.evidence[0]) { s.evidence.records = m.evidence[0].seq; s.evidence.head = m.evidence[0].hash; }
    s.events.total = m.events.length + 240;
    m.state = s;
    return s;
  }

  function apply(type, data) {
    record(type, data);
    switch (type) {
      case "event": m.events.unshift(data); if (m.events.length > 400) m.events.length = 400; break;
      case "finding": {
        const prev = m.findings.get(data.id);
        // The viewer's own verdicts win over the recording.
        if (prev && prev.status !== "open" && data.status === "open") { data.status = prev.status; data.verdict = prev.verdict; }
        m.findings.set(data.id, data);
        break;
      }
      case "question": { const p = m.questions.get(data.id); if (!(p && p.answered)) m.questions.set(data.id, data); break; }
      case "action": { const p = m.actions.get(data.id); if (!(p && p.status !== data.status && p.status !== "awaiting_confirmation" && p.status !== "proposed")) m.actions.set(data.id, data); break; }
      case "evidence": if (!m.evidence.some((r) => r.seq === data.seq)) m.evidence.unshift(data); break;
      case "state": return decorate(data);
      case "intent": if (m.declared !== undefined) data.declared = m.declared; break;
    }
    return data;
  }

  // ── The live stream ───────────────────────────────────────────────────────
  const sources = [];
  function emit(type, data) {
    for (const es of sources) for (const fn of es.listeners[type] || []) fn({ data: JSON.stringify(data) });
  }

  let started = 0, cursor = 0, jump = 0, loop = 0;
  const elapsed = () => Date.now() - started + jump;

  function tick() {
    const now = elapsed();
    while (cursor < timeline.length && timeline[cursor].t <= now) {
      const msg = timeline[cursor++];
      const data = shift(msg.data, shiftMs - jump); // recorded at t, shown now: a jump ahead moves times back
      emit(msg.type, apply(msg.type, data));
    }
    if (cursor >= timeline.length) ambient(now);
  }

  // After the recording ends the machine keeps "living": the quiet first
  // seconds of the session replay in a loop (events, intent, state only).
  let ambientAt = 0, ambientIdx = 0;
  const quiet = timeline.filter((x) => x.t < ambientEnd && (x.type === "event" || x.type === "state" || x.type === "intent"));
  function ambient(now) {
    if (!quiet.length) return;
    if (!ambientAt) ambientAt = now;
    const t = now - ambientAt;
    while (ambientIdx < quiet.length && quiet[ambientIdx].t <= t) {
      const msg = quiet[ambientIdx++];
      const d = Date.now() - (recordedAt + msg.t);
      emit(msg.type, apply(msg.type, shift(msg.data, d)));
    }
    if (ambientIdx >= quiet.length) { ambientIdx = 0; ambientAt = now; loop++; }
  }

  class MockEventSource {
    constructor() {
      this.listeners = {};
      this.onerror = null;
      sources.push(this);
      if (!started) { started = Date.now(); setInterval(tick, 100); }
    }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    close() {}
  }
  window.EventSource = MockEventSource;

  // ── The API ───────────────────────────────────────────────────────────────
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const fail = (msg, status = 409) => json({ error: msg }, status);

  function summary(f) {
    return { id: f.id, title: f.title, severity: f.severity, score: f.score, status: f.status, origin: f.origin,
      intent: f.intent?.label, divergence: f.divergence, techniques: f.techniques, created: f.created,
      updated: f.updated, signals: (f.signals || []).length, risk_level: f.risk?.level };
  }
  const byNewest = (a, b) => Date.parse(b.updated || b.created) - Date.parse(a.updated || a.created);

  function setAction(a, status, line) {
    a.status = status;
    a.updated = iso();
    a.log = [...(a.log || []), { time: iso(), text: line }];
    m.actions.set(a.id, a);
    emit("action", a);
    addEvidence("action", a.id);
  }

  function run(a) {
    const target = a.target?.ip || a.target?.path || a.target?.image || "this computer";
    a.log = [...a.log, { time: iso(), text: "Executing with the simulated executor." }];
    const verified = { block_destination: `outbound traffic to ${target} is blocked`, suspend_process: `${target} is suspended`,
      quarantine_file: `${target} is in quarantine`, isolate_host: "all outbound traffic is blocked" }[a.kind] || "done";
    setAction(a, "verified", `Verified: ${verified}`);
    const f = m.findings.get(a.finding_id);
    if (f && f.status === "confirmed" && (a.kind === "suspend_process" || a.kind === "isolate_host")) {
      f.status = "resolved";
      emit("finding", f);
    }
  }

  const routes = [
    ["GET", /^\/api\/state$/, () => json(decorate(m.state))],
    ["GET", /^\/api\/events/, () => json(m.events.slice(0, 300))],
    ["GET", /^\/api\/findings$/, () => json([...m.findings.values()].sort(byNewest).map(summary))],
    ["GET", /^\/api\/findings\/([\w-]+)$/, (id) => {
      const f = m.findings.get(id);
      if (!f) return fail("no such finding", 404);
      const rec = REC.final.details[id] ? shift(REC.final.details[id], shiftMs - jump) : {};
      const seqs = new Set(f.evidence_seq || []);
      const since = Date.parse(f.created) - 2 * MIN;
      const before = m.intents.filter((i) => Date.parse(i.t) <= since).at(-1);
      return json({ finding: f, trace: rec.trace || null, actions: [...m.actions.values()].filter((a) => a.finding_id === id),
        evidence: m.evidence.filter((r) => seqs.has(r.seq)),
        intents: [...(before ? [{ ...before, t: new Date(since).toISOString() }] : []), ...m.intents.filter((i) => Date.parse(i.t) > since)] });
    }],
    ["POST", /^\/api\/findings\/([\w-]+)\/dismiss$/, (id) => {
      const f = m.findings.get(id);
      f.status = "dismissed";
      for (const a of m.actions.values()) if (a.finding_id === id && (a.status === "awaiting_confirmation" || a.status === "proposed")) setAction(a, "rejected", "Rejected by the user.");
      emit("finding", f);
      return json(summary(f));
    }],
    ["GET", /^\/api\/questions/, () => json([...m.questions.values()].sort((a, b) => Date.parse(b.created) - Date.parse(a.created)))],
    ["POST", /^\/api\/questions\/([\w-]+)\/answer$/, (id, body) => {
      const q = m.questions.get(id);
      if (!q) return fail("no such question", 404);
      if (q.answered) return fail("assist: question already answered", 400);
      q.answered = iso();
      q.answer = body.answer;
      const f = m.findings.get(q.finding_id);
      if (f) {
        f.status = body.answer === "expected" ? "expected" : "confirmed";
        f.verdict = body.answer;
        if (body.answer === "expected") {
          for (const a of m.actions.values()) if (a.finding_id === f.id && (a.status === "awaiting_confirmation" || a.status === "proposed")) setAction(a, "rejected", "Rejected by the user.");
        }
      }
      addEvidence("feedback", q.finding_id);
      emit("question", q);
      if (f) emit("finding", f);
      emit("state", decorate(m.state));
      return json(q);
    }],
    ["GET", /^\/api\/actions$/, () => json([...m.actions.values()].sort((a, b) => Date.parse(b.created) - Date.parse(a.created)))],
    ["POST", /^\/api\/actions\/([\w-]+)\/confirm$/, (id, body) => {
      const a = m.actions.get(id);
      if (m.mode !== "execute") return fail("action: switch to Execute mode to run actions");
      if (a.status !== "awaiting_confirmation" && a.status !== "proposed") return fail(`action: ${id} is ${a.status}`);
      if (a.tier >= 3 && (body.phrase || "").trim() !== "CONFIRM") return fail(`action: type CONFIRM to approve a ${a.tier_name} action`);
      a.log = [...a.log, { time: iso(), text: "Confirmed by the user." }];
      run(a);
      emit("state", decorate(m.state));
      return json(a);
    }],
    ["POST", /^\/api\/actions\/([\w-]+)\/reject$/, (id) => {
      const a = m.actions.get(id);
      setAction(a, "rejected", "Rejected by the user.");
      emit("state", decorate(m.state));
      return json(a);
    }],
    ["POST", /^\/api\/actions\/([\w-]+)\/undo$/, (id) => {
      const a = m.actions.get(id);
      if (a.status !== "verified") return fail(`action: only verified actions can be undone (${id} is ${a.status})`);
      setAction(a, "undone", "Undone by the user.");
      return json(a);
    }],
    ["POST", /^\/api\/mode$/, (_, body) => {
      m.mode = body.mode;
      addEvidence("config", "mode");
      emit("state", decorate(m.state));
      return json({ mode: body.mode });
    }],
    ["GET", /^\/api\/tasks$/, () => json(REC.initial.tasks)],
    ["POST", /^\/api\/task$/, (_, body) => {
      m.declared = body.task;
      const st = decorate(m.state);
      emit("intent", st.intent);
      emit("state", st);
      return json({ task: body.task });
    }],
    ["GET", /^\/api\/evidence$/, () => json({ ...shift(REC.final.evidence, shiftMs), records: m.evidence.slice(0, 150), seq: lastSeq(), head: m.evidence[0]?.hash })],
    ["POST", /^\/api\/evidence\/verify$/, () => json({ ok: true, records: lastSeq(), head: m.evidence[0]?.hash, checked_at: iso(),
      anchored: m.evidence.filter((r) => r.kind === "checkpoint").length })],
    ["POST", /^\/api\/evidence\/checkpoint$/, () => {
      const head = m.evidence[0];
      const cp = { product: "Palamedes", host: "RAYYAN-LAB", seq: head.seq, head: head.hash, time: iso(),
        public_key: REC.final.evidence.public_key, signature: btoa(hex(64)) };
      addEvidence("checkpoint", `seq-${head.seq}`);
      return json(cp);
    }],
    ["GET", /^\/api\/privacy$/, () => json({ ...shift(REC.final.privacy, shiftMs), never: NEVER, egress: egress(), retention_days: m.settings.retention_days })],
    ["POST", /^\/api\/privacy\/delete$/, (_, body) => {
      if (body.confirm !== "DELETE") return fail("type DELETE to confirm", 400);
      m.events = []; m.findings.clear(); m.questions.clear(); m.actions.clear();
      emit("state", decorate(m.state));
      return json({ deleted: true });
    }],
    // ── Charts, coverage, baseline, health, search ──
    ["GET", /^\/api\/timeline$/, (_, __, url) => {
      const n = Math.min(1440, Number(url.searchParams.get("minutes")) || 60);
      const from = Date.now() - n * MIN;
      const minutes = [...m.minutes.values()].filter((x) => Date.parse(x.t) >= from).sort((a, b) => Date.parse(a.t) - Date.parse(b.t));
      return json({ minutes, intents: m.intents.filter((i) => Date.parse(i.t) >= from), now: iso(), span: n });
    }],
    ["GET", /^\/api\/trends$/, () => {
      const live = liveHours(), keys = new Set(live.map((x) => x.t));
      return json({ hours: [...pastHours.filter((x) => !keys.has(x.t)), ...live].sort((a, b) => Date.parse(a.t) - Date.parse(b.t)) });
    }],
    ["GET", /^\/api\/coverage$/, () => {
      const cov = structuredClone(REC.final.coverage);
      for (const t of cov.techniques) {
        const fs = [...m.findings.values()].filter((f) => (f.techniques || []).includes(t.id));
        t.hits = fs.length;
        if (fs.length) {
          const rank = { critical: 4, high: 3, medium: 2, low: 1 };
          t.severity = fs.reduce((a, f) => (rank[f.severity] > rank[a] ? f.severity : a), "low");
          t.last = fs.map((f) => f.updated).sort().at(-1);
        } else { delete t.severity; delete t.last; }
      }
      return json(cov);
    }],
    ["GET", /^\/api\/baseline$/, () => json(shift(REC.final.baseline, shiftMs))],
    ["GET", /^\/api\/health$/, () => {
      const hr = structuredClone(REC.final.health);
      hr.uptime_secs += (Date.now() - started) / 1000;
      return json(hr);
    }],
    ["GET", /^\/api\/search$/, (_, __, url) => {
      const q = (url.searchParams.get("q") || "").toLowerCase();
      const hit = (o) => JSON.stringify(o).toLowerCase().includes(q);
      return json({ findings: q ? [...m.findings.values()].filter(hit).sort(byNewest).slice(0, 25) : [], events: q ? m.events.filter(hit).slice(0, 25) : [] });
    }],
    // ── Allow rules, notes, case files, narration, settings ──
    ["GET", /^\/api\/allow$/, () => json(m.allows)],
    ["POST", /^\/api\/allow$/, (_, body) => {
      const f = body.finding_id ? m.findings.get(body.finding_id) : null;
      const program = (body.program || f?.origin || "").trim().toLowerCase();
      if (!program) return fail("allow: name a program", 400);
      const classes = body.classes || [];
      if (classes.some((c) => c === "credential_access" || c === "defense_evasion")) return fail("allow: credential access and anti-forensics can never be allowed", 400);
      // As the engine: a finding with an intrinsic detection, credential
      // access or anti-forensics is never closed by an allow rule.
      if (f && ((f.detections || []).some((d) => d.intrinsic) || (f.behaviours || []).some((c) => c === "credential_access" || c === "defense_evasion")))
        return fail(`allow: ${f.id} cannot be allowed; close it or answer its question instead`, 400);
      const rule = { id: `R-${String(++m.ruleSeq).padStart(4, "0")}`, program, classes, reason: body.reason || "", finding_id: body.finding_id || "",
        created: iso(), expires: body.days ? new Date(Date.now() + body.days * 864e5).toISOString() : "0001-01-01T00:00:00Z", hits: 0, last_hit: "0001-01-01T00:00:00Z" };
      m.allows.push(rule);
      addEvidence("config", rule.id);
      if (f) {
        f.status = "dismissed"; f.verdict = `allowed by ${rule.id}`;
        for (const a of m.actions.values()) if (a.finding_id === f.id && (a.status === "awaiting_confirmation" || a.status === "proposed")) setAction(a, "rejected", `Rejected: allowed by ${rule.id}.`);
        emit("finding", f);
      }
      emit("allow", rule);
      emit("state", decorate(m.state));
      return json(rule);
    }],
    ["DELETE", /^\/api\/allow\/([\w-]+)$/, (id) => {
      m.allows = m.allows.filter((r) => r.id !== id);
      emit("allow", { id, removed: true });
      return json({ removed: true });
    }],
    ["POST", /^\/api\/findings\/([\w-]+)\/notes$/, (id, body) => {
      const f = m.findings.get(id);
      const t = (body.text || "").trim();
      if (!f || !t) return fail("a note needs text", 400);
      f.notes = [...(f.notes || []), { time: iso(), text: t.slice(0, 2000) }];
      addEvidence("note", id);
      emit("finding", f);
      return json(f.notes);
    }],
    ["GET", /^\/api\/findings\/([\w-]+)\/case$/, (id) => {
      const md = REC.final.cases?.[id];
      if (!md) return fail("no such finding", 404);
      const notes = (m.findings.get(id)?.notes || []).map((n) => `- ${n.time}: ${n.text}`).join("\n");
      return new Response(md + (notes ? `\n\n## Notes added in this preview\n\n${notes}\n` : ""), { headers: { "Content-Type": "text/markdown" } });
    }],
    ["POST", /^\/api\/findings\/([\w-]+)\/narrate$/, () => fail(m.settings.ai.provider !== "off"
      ? "this preview cannot reach an AI provider; run Palamedes on your computer for summaries"
      : "AI summaries are off; choose a provider on the Policy page")],
    ["GET", /^\/api\/settings$/, () => json(m.settings)],
    ["POST", /^\/api\/settings$/, (_, body) => {
      const problem = checkSettings(body);
      if (problem) return fail(`settings: ${problem}`, 400);
      const { ai_key: key, destination_secrets: secrets, ...rest } = body;
      const hadKey = m.settings.ai.has_key;
      m.settings = { ...m.settings, ...rest };
      m.settings.ai.has_key = key == null ? hadKey : key !== "";
      for (const d of m.settings.destinations) d.has_secret = !!(secrets || {})[d.id] || !!d.has_secret;
      addEvidence("config", "settings");
      emit("settings", m.settings);
      return json(m.settings);
    }],
    ["POST", /^\/api\/ai\/test$/, (_, body) => fail(`this preview cannot reach ${hostOf(body.ai?.url) || "the provider"}; on your computer this asks the model for a one-word reply`, 502)],
    ["POST", /^\/api\/destinations\/test$/, (_, body) => fail(`this preview sends nothing; on your computer a test alert goes to ${body.destination?.kind === "syslog" ? body.destination.url : hostOf(body.destination?.url) || "the destination"}`, 502)],
    ["GET", /^\/api\/rules$/, () => json(REC.final.rules)],
    ["GET", /^\/api\/demo\/scenarios$/, () => json(injections.map((i) => REC.final.scenarios.find((s) => s.id === i.id)).filter(Boolean))],
    ["POST", /^\/api\/demo\/inject$/, (_, body) => {
      // A recorded session plays on its own clock: jump ahead to the
      // moment the chosen scenario was injected, if it has not played yet.
      const at = injections.find((i) => i.id === body.id);
      if (!at) return fail("this preview replays one recorded session; run `palamedes demo` for every scenario", 400);
      const now = elapsed();
      if (at.t <= now) return fail("that scenario has already played in this recorded session; run `palamedes demo` to replay any scenario live", 400);
      jump += at.t - now - 300;
      return json({ injected: body.id });
    }],
  ];

  const realFetch = window.fetch.bind(window); // kept for blob: URLs the page creates
  window.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url, location.href);
    const method = (init.method || "GET").toUpperCase();
    let body = {};
    try { body = init.body ? JSON.parse(init.body) : {}; } catch { /* not JSON */ }
    for (const [verb, re, handler] of routes) {
      const match = verb === method && url.pathname.match(re);
      if (match) return handler(match[1], body, url); // every route has at most one path parameter
    }
    return fail("not available in this preview", 404);
  };

  // ── Things a sandboxed preview cannot do ──────────────────────────────────
  // Downloads are blocked in the preview frame. Every download (the report,
  // case files, CSV exports, signed checkpoints) opens in a dialog with a
  // Copy button instead.
  document.addEventListener("click", async (e) => {
    const a = e.target.closest?.("a[download], a[href='/api/report']");
    if (!a) return;
    e.preventDefault();
    e.stopPropagation();
    const href = a.getAttribute("href");
    let title = a.getAttribute("download") || "Download";
    let content;
    if (href === "/api/report") { title = "Posture and evidence report"; content = shift(REC.final.report, 0); }
    else if (href.startsWith("blob:")) content = await (await realFetch(href)).text();
    else return;
    showFile(title, content);
  }, true);

  function showFile(title, content) {
    const host = document.getElementById("modal-host");
    const el = (tag, cls, text) => { const x = document.createElement(tag); if (cls) x.className = cls; if (text) x.textContent = text; return x; };
    const close = () => host.replaceChildren();
    const box = el("div", "modal wide");
    box.setAttribute("role", "dialog");
    const head = el("div", "modal-head");
    head.append(el("h2", "", title));
    const body = el("div", "modal-body");
    body.append(el("p", "muted small", "Downloads are blocked in this preview, so the file is shown here. In Palamedes it downloads."), el("pre", "report", content));
    const foot = el("div", "modal-foot");
    const shut = el("button", "btn", "Close");
    shut.type = "button";
    shut.onclick = close;
    const copy = el("button", "btn primary", "Copy");
    copy.type = "button";
    copy.onclick = () => navigator.clipboard?.writeText(content).then(() => { copy.textContent = "Copied"; }, () => { copy.textContent = "Copy blocked"; });
    foot.append(shut, copy);
    box.append(head, body, foot);
    host.replaceChildren(box);
    host.onmousedown = (ev) => { if (ev.target === host) close(); };
  }

  boot();
})();
