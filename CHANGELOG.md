<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         CHANGELOG.md
  Description:  Release history.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Changelog

## 0.4.0-m1 · December 2026 (setup and integrations)

Palamedes can now be set up without a terminal, and can work with a company's AI and security tools.

**Setup wizard**
- **Double-click `palamedes.exe`** (or run `palamedes setup`) to open an eight-step wizard in the
  browser: welcome, system check, organization, protection, AI summaries, alerts, review, apply.
  Every field is named and explained; nothing changes until Apply, which reports each step live.
- **One administrator approval.** Only the fix that needs it runs elevated (`setup-admin`, started
  with a UAC prompt): turn on built-in Sysmon, install the embedded configuration, and grant read
  access to the log, both through *Event Log Readers* and on the log itself, so no sign-out is needed.
- **Installs for the user** to `%LOCALAPPDATA%\Programs\Palamedes` and registers a least-privilege
  sign-in task that starts Palamedes hidden (`run --background`) and restarts it if it stops.
- Re-running the wizard edits the current settings; a running copy is stopped cleanly (a
  `stop.request` file) and restarted.
- On Linux and macOS the wizard runs with a simulated system, for development and the demo.

**Integrations (all opt-in)**
- **Organization** name, device name and security contact, shown with questions and in alerts.
- **AI summaries** from Ollama (local), any OpenAI-compatible endpoint, or Anthropic, with a
  connection test. Remote providers need HTTPS and explicit consent; only the finding's explanation
  is sent, on request. Replaces 0.3's local narration (old settings migrate automatically).
- **Alert destinations**: signed webhooks (HMAC-SHA256), Slack, Microsoft Teams (Adaptive Card) and
  SIEM over RFC 5424 syslog (UDP, TCP, TLS), with minimum severity, test alerts, a bounded queue and retries.
- API keys and secrets are sealed with DPAPI and never returned by any API.
- **Privacy page** lists everything that leaves the computer, with delivery counts; each delivery
  and each remote AI request is an `egress` evidence record. ADR 0011 and ADR 0012 record the decisions.

**Console**
- Policy edits organization, AI and destinations with the same editors as the wizard (`forms.js`);
  element builders moved to `dom.js`, shared by both.
- Questions show the security contact.
- Saved settings now also decide `run`'s mode, budget and retention unless a flag is given.

**Repository**
- `docs/setup-demo.html`: the wizard as a standalone demo. `CONTRIBUTING.md`; generated demo pages
  marked as generated for GitHub.
- README rewritten; every screenshot regenerated from the demos by `tools/gui-demo/screenshots.py`.

**Ready for testing on Windows** (a review of every Windows-only path before the VM tests)
- Fixed: setup could not find the console link it waits for after starting Palamedes (the log quotes
  it), so its last step would always time out. A test now checks the link exactly as `run` writes it.
- Fixed: a cleared Sysmon log restarts record numbers, which silently blinded the collector; it now
  follows the log from the start. The event reader waits as Microsoft documents (`INFINITE`).
- Fixed: Palamedes no longer scores its own process tree (service checks, notifications, opening the
  browser, alert deliveries), and checks the Sysmon service through the Service Control Manager
  instead of starting `sc.exe` every 30 seconds.
- Fixed: a sensor that fails (Sysmon not started yet at sign-in) is restarted with backoff instead of
  staying down until the next start.
- Fixed: the sign-in task stays alive under `conhost --headless`, so Task Scheduler can restart it.
- Fixed in setup and `enable-sysmon.ps1`: Sysmon's stderr no longer aborts the install; a needed
  restart is reported plainly; the log permission goes into the DACL even when an SACL follows; the
  standalone-Sysmon check works in Windows PowerShell 5.1; account names in any script are accepted;
  the elevation flags are the documented ones.
- New: `palamedes open` and Start menu entries (**Palamedes**, **Palamedes Setup**), so the console is
  one click away after a restart; setup writes `setup.log`; `scripts/test-live.ps1` runs the live
  detection tests and writes a report; diagnostics include setup, log permissions and listeners and
  keep webhook addresses private.
- New tests: the Sysmon parser on rendered event XML; the Event Log API, Service Control Manager and
  DPAPI on the CI's Windows runner; collector restart; the interruption budget (urgent questions no
  longer count against it on the System health page).

**Second review before the VM tests** (with the Windows build run under Wine, which has no Event Log, Sysmon or PowerShell)
- **A quiet new machine.** Thirty kinds of ordinary Windows activity (Defender's bookkeeping, network
  leases, recent-file shortcuts, Edge and OneDrive registering and updating themselves, VMware Tools)
  no longer raise findings on a computer Palamedes has just met. The same actions by an impostor, from
  another folder or by an interpreter, still do; both lists are tests.
- The live test plan (L1 to L7) is replayed through the engine in the tests, so `test-live.ps1` and
  `docs/TESTING.md` promise what Palamedes does.
- Fixed: losing power during a write to the evidence log kept Palamedes from ever starting again. The
  incomplete record is now set aside and the recovery recorded. A damaged baseline or key store no
  longer prevents a start either, and all state files are forced to disk before they replace the old one.
- Fixed: `checkpoint` or `report` while Palamedes was running wrote to the same evidence chain and
  broke it. One process holds the log at a time; `verify` only reads.
- Fixed: everything done in the browser window Palamedes opened was left out of monitoring.
- Fixed: opening the console through `rundll32` matched Palamedes' own critical rule.
- Fixed: re-running setup could fail to restart Palamedes, because the old process had not quite exited.
- Hardened: elevated steps no longer run a script from the Temp folder; trust in LSASS readers and other
  system programs depends on their folder, not their name.
- Final review. Fixed: closing a finding, and "delete my data" without the evidence, were forgotten at the
  next restart; a restored finding could show another finding's question; its evidence records and the
  recent activity were missing. Waking from sleep no longer reports silent sensors, and one that keeps
  failing makes one finding instead of many. Setting the clock back no longer freezes estimates.
- Hardened: isolation is two firewall rules instead of a changed default policy; suspending is verified
  thread by thread and refused for programs Windows depends on; quarantine works between drives; alerts
  and AI requests do not follow redirects; a stored AI key stays with its address; text in Slack and
  Teams alerts cannot act as markup; an allow rule never covers credential access or tampering; the
  console and the wizard no longer share a session cookie.
- Tested on Windows 11 25H2 in a virtual machine: L1 to L7, suspend and isolate with undo, interruption and
  uninstall passed on the final build.
- New: a case study, `docs/CASE-STUDY.md` and `docs/Palamedes-Case-Study.pdf`.
- Fixed after the live tests in the VM: a script that opened its own terminal window was scored as if the
  user had been working in that terminal (0.26 instead of 0.65 or more), because Sysmon reports a program
  a moment after its window appears. Behaviour is now weighed against what was in front before it, and a
  window that opens by itself no longer makes an empty chair look busy.
- The status bar names the exact build.
- Fixed after the live tests in the VM: low and medium findings did not open in the console (it expected
  a list of actions where there was none); a test now asks every API for missing lists. One question
  card shows at a time instead of a stack over the page. `test-live.ps1` downloads with PowerShell,
  because Defender blocks `certutil` before it starts; the test plan says what a recently used
  terminal does to the scores.
- Fixed after the first VM test: granting access to the Sysmon log failed when Windows had not started
  the log yet; setup now waits, and asks for a restart only when one is needed. The Windows check looks
  at the full build number, because early 24H2 and 25H2 builds have no built-in Sysmon.
- Setup: works with both documented ways of installing Sysmon and checks that the service runs;
  recognises a standalone Sysmon by the state of the Windows feature; copes with existing group members;
  falls back to the Run key where the sign-in task is not allowed.
- Reading Sysmon's log costs the same however large it is, and a restarted collector misses nothing.
- New: `palamedes stop` and `palamedes uninstall`. `run` always writes its log, so `open`, the test
  script and the diagnostics also find a copy started by hand.
- `test-live.ps1` works in Windows PowerShell 5.1, starts tests through Explorer itself, always cleans
  up, and is included in release zips.

## 0.3.0-m1 · December 2026 (the console)

The dashboard is rebuilt as an enterprise security console, and the engine is faster.

**Design system**
- **IBM Plex Sans and Plex Mono**, bundled in the binary (SIL Open Font License, `third_party/ibm-plex`).
  Nothing is fetched from the internet.
- A neutral slate palette with one blue accent; light and dark themes follow the operating system.
  Hairline borders, 3 to 4 px corners, no gradients or glow.
- **Status colours are kept for status.** Severity always pairs a colour with a shape and a word
  (diamond critical, triangle high, dot medium, ring low), so it never rests on colour alone.
- Intent categories use a categorical palette **validated for colour-vision deficiency** in both
  themes (worst adjacent ΔE 11.8 light, 10.1 dark). Twelve intent classes fold into seven categories
  so no chart ever needs an eighth hue.
- A masthead with search and the operating mode, a collapsible navigation rail grouped as Monitor,
  Respond, Analyze and Govern, page headers with breadcrumbs, and a **status bar** (sensors, trusted
  data, event rate, evidence head, mode, version, clock).
- ADR 0010 records these decisions.

**New ways to read the data**
- **Activity swimlanes** (Overview): on one time axis, what the user was doing, six heat lanes of what
  the machine did (processes, network, files, registry, process access, user input), divergence
  against the severity thresholds, and the findings raised. One crosshair reads every lane at once.
- **Summary bars**: one panel per page with the numbers that matter, including posture change over
  the selected range.
- **Work queue**: questions, approvals and urgent findings in one list, most urgent first, answerable
  in place.
- **Findings workspace**: a queue on the left and the case on the right, with deep links
  (`#/findings/F-00012`) and `J`/`K` to move between findings.
- **Score breakdown**: each finding shows how its score was built: intent divergence, rule
  detections, novelty, familiarity damping and the correlation bonus. The engine now records these
  terms on every signal (`Signal.terms`), and a test checks they reproduce the score.
- **Attack chain**: the ATT&CK tactics a finding reached, in order.
- **Risk matrix**: the ISO/IEC 27005 likelihood × impact grid with the finding's cell marked.
- **Process tree**: an indented tree from the first user process to everything the acting process
  touched, replacing the wide graph.
- **Punch card** (Trends): events by day and hour, with the worst finding in each hour marked.
- **Chart or table**: every chart panel switches to a table of the same numbers.
- **Activity** is a virtualised table (2,000 events kept, only visible rows rendered) with an event
  inspector and CSV export. Evidence and the event stream export as CSV too.
- Sortable columns throughout; mean time to answer on Questions and Trends.

**Performance**
- Event ingest is **2.1× faster** (8.9 → 4.3 µs per event) and allocates **10.5× less**
  (18.8 → 1.8 KB per event): the time-series recorder no longer reallocates its 24-hour buffer
  each minute. `BenchmarkIngest` measures the whole per-event pipeline.
- Static files are read once at start-up, gzipped once, and served with content-hash ETags: a
  reload revalidates with 304s instead of re-downloading (the console's JavaScript and CSS travel at
  about a quarter of their size).
- The live stream coalesces bursts: queued messages are written together and flushed once.
- Resize observers and timers are released when a page is left, so navigating never leaks.

**Testing and release engineering**
- **GitHub Actions CI** (`.github/workflows/ci.yml`): formatting, vet for Linux and Windows, race
  tests and the scenario evaluation on Linux; tests, a PowerShell parse and ASCII check, a build with
  `scripts\build.ps1` and a smoke run on a real Windows runner.
- **Release workflow** (`.github/workflows/release.yml`): pushing a `v*` tag checks the tag against the
  source and the changelog, re-runs every check, builds Windows amd64 and arm64 zips with
  `SHA256SUMS`, signs build provenance on public repositories, and publishes the release (draft first,
  so it is complete before it can become immutable). `docs/RELEASING.md` is the checklist.
- `scripts/package.sh` and `make dist` build the same downloads locally.
- `run --log FILE` also writes the log, and each start's sign-in link, to a file (rotated at 10 MB).
  `install-startup.ps1` uses it, so a hidden start at sign-in is reachable.
- `scripts/collect-diagnostics.ps1` gathers a shareable diagnostics zip; raw events, keys and the
  privacy salt are never included, and sign-in tokens are redacted.
- `docs/TESTING.md`: the test plan for a Windows 11 VM, with harmless live stand-ins and their undo.
- Issue forms (Test report, Bug report), a pull request template, Dependabot for Actions.
- Allow rules can no longer close a finding that holds an intrinsic detection, credential access or
  anti-forensics (the engine refuses; the console explains why).

**Other**
- `/api/timeline` minutes carry per-lane counts (`lanes`).
- Pages renamed: Live activity → Activity, Actions → Response actions, Tuning → Policy,
  Health → System health. `G` `P` opens Policy.
- The sign-in notice and logo are redrawn to match.


## 0.2.0-m1 · December 2026 (the premium pass)

A redesigned dashboard and the features that make Palamedes something you keep open.

**Design.** A new design system: near-black surfaces with hairline borders, a single gold accent,
tabular numerals, one icon family, a light theme that follows the system, and a phone layout with a
bottom bar. Every chart is SVG drawn at real pixel size and redrawn on resize, with one tooltip.

**Signature visuals**
- **Intent versus behaviour**, the Overview's centrepiece: an intent lane (what you were doing), event
  volume, the divergence line and finding markers over 1, 6 or 24 hours, with a hover crosshair.
- **The story of a finding**: the intent lane around it, every signal placed by time and score, the
  divergence path between them, and severity bands.
- **Process graph**: where the process came from and everything it touched, as a laid-out graph
  (boot-time system ancestors folded).
- **Divergence glyph**: intent and behaviour as two lines leaving one point.

**Coverage and trends**
- **ATT&CK coverage**: a matrix of every technique Palamedes covers, lit by severity where a finding
  matched it; intrinsic and contextual rules marked; the full rule table and scoring formulas.
- **Trends**: posture by hour, findings by day stacked by severity, and events by hour for seven days
  (`internal/series`, persisted to `trends.json`).
- **Baseline explorer**: when programs start by hour, the learning curve, and the most frequent
  behaviours by kind, with the seven-day stability meter.
- **Health**: Palamedes against its own budgets (CPU, memory, disk growth, interruptions, p95 latency),
  runtime numbers and every sensor's heartbeat.

**Tuning and cases**
- **Allow rules** ("Always allow…" on any finding, or New rule in Tuning): by program and behaviour,
  with expiry, hit counts and a reason. They never quiet intrinsic detections and refuse credential
  access and anti-forensics (ADR 0008).
- **Case notes**, written to the evidence chain and restored on restart; a merged **case timeline**;
  **case file** export as Markdown.
- **Quiet hours**: medium findings wait in the digest overnight; high and critical still interrupt.
- **Windows desktop notifications** for new or escalated high and critical findings, and browser
  notifications when the dashboard is in a background tab.
- **Local narration** (optional, off by default): a model served by Ollama on this computer retells a
  finding in plain words. It never detects, scores or acts, and the address must be loopback (ADR 0009).
- Answers and notes now survive a restart.

**Power-user tools**
- **Command palette** (Ctrl K or /): every view, mode and command, plus live search across findings
  and events.
- **Keyboard shortcuts**: `g` then a letter to jump, `1` `2` `3` for modes, `?` for the list.

**API.** `/api/timeline`, `/api/trends`, `/api/coverage`, `/api/baseline`, `/api/health`,
`/api/search`, `/api/allow`, `/api/settings`, and per finding `/notes`, `/case` and `/narrate`.


## 0.1.1-m1 · December 2026 (review pass)

Fixes found in a full review, each covered by a test or a browser check.

- **Dashboard updates dropped.** Live updates shared one debounce timer, so an action update followed within 120 ms by a state tick was lost (an approved action kept showing "Awaiting confirmation"). Updates are now batched per type.
- **"Not me" findings vanished.** A finding the user disowned (status *confirmed*) dropped out of the open list and the open count, although it is the most urgent kind. It now counts as active everywhere (`Finding.Active`).
- **Overview rebuilt every 2 seconds.** The posture ring replayed its animation, the task picker closed mid-use and hover effects reset. The Overview is now built once and patched in place.
- **Questions and Actions rebuilt every 2 seconds**, so a click could land on a replaced button. They now refresh only on their own events.
- **Drawer scroll jumped** to the top on every live update. It now keeps its position, and refreshes are debounced.
- **Two prompts per critical finding** (a toast, then the question). The finding is now published after its question is attached, so there is one prompt.
- **Repeat questions after "That was me".** Follow-up activity from the same program now folds into the answered finding instead of opening a new one.
- **Unbounded memory on long runs.** Correlation windows, findings (capped at 2,000 in memory; all stay in the evidence log), signals per finding (200), discovery-burst state and questions (1,000) are now bounded. Recent evidence lookups no longer scan the file.
- **Stopped Sysmon service went unnoticed.** The collector now checks the service every 30 s and fails closed.
- **Sysmon "-" placeholders** (unknown host or user) are normalized to empty.
- **"Sensor sysmon is error"** now reads "is failing".
- **Second instance.** The dashboard port is claimed before the data directory is opened, with a clear "already running" message.
- **`run --retention <days>`** flag added.
- **Phone layout.** The top bar stacks, and pop-ups clear the bottom navigation.
- **Standalone GUI demo** (`docs/gui-demo.html`, built by `tools/gui-demo`): the real dashboard replaying a recorded session, no server needed.

## 0.1.0-m1 · December 2026

The first working build: a vertical slice through all six engines.

- **Context Engine.** Schema v1; Sysmon collector over the Windows Event Log API; foreground and input collector with privacy reduction; deterministic simulator; scenario replay.
- **Context Graph.** Ancestry and one-call trace of a process's origin and effects.
- **Intent Engine v1.** Rule-based intent with confidence and reasons; declared tasks; away detection.
- **Divergence.** Reviewable compatibility table, lineage, confidence damping.
- **Security Engine.** Three-signal scoring, correlation by origin, 14 ATT&CK-mapped detections (intrinsic and contextual), personal baseline with 7-day stability.
- **GRC.** NIST CSF 2.0, ISO/IEC 27001:2022 and CIS v8.1 mapping; ISO/IEC 27005 risk; hash-chained evidence; Ed25519 checkpoints sealed with DPAPI; Markdown report.
- **Assistance and Action.** Questions with a daily interruption budget; Observe, Assist and Execute modes; tiers T0–T4; simulated and Windows executors with verify and undo.
- **Integrity.** Sensor heartbeats; fail-closed integrity findings.
- **Dashboard.** Loopback-only, token and cookie sign-in, strict CSP, live updates over SSE, dark and light themes.
- **Evaluation.** 20 scenarios: 10/10 malicious detected, 0/10 benign false positives.
