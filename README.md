<!--
  Palamedes - Documentation
  README.md - Project overview

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Purpose : What Palamedes is, how it is built, and how to set it up and run it.
  Updated : 2026-12-14 - README rewritten; fresh screenshots of 0.4.0-m1.
  Updated : 2026-12-13 - The setup wizard; AI providers; alert destinations.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/palamedes

  --- Palamedes (codename OSIA) · © 2026 Rayyan Umair. All rights reserved. ---
-->

<img src="internal/web/ui/logo.svg" width="72" alt="Palamedes logo">

# Palamedes

**Intent-aware endpoint security for Windows 11.**

Traditional endpoint security asks *"does this match something known to be bad?"* Palamedes asks a different question: *"does this match what the person at this computer was trying to do?"*

It watches two things at once. The first is what you are doing: the window in front, whether you are typing, the task you declared. The second is what the machine is doing: processes, files, network, registry, memory access. When the two diverge, it scores the gap, explains it in plain language, asks you before it interrupts again, and acts only within the limits you set.

- You open a PDF, and seconds later the PDF reader starts hidden PowerShell that calls an unknown host. Nothing you were doing explains that, so Palamedes raises a **critical** finding.
- You declare *system administration* and run `whoami`, `ipconfig` and `systeminfo`. An intruder runs the same tools, but here your intent explains them, so Palamedes stays **quiet**.
- Nobody has touched the keyboard for six minutes, yet something reads Chrome's saved passwords. That is a **critical** finding.

Every finding is mapped to MITRE ATT&CK and to NIST CSF 2.0, ISO/IEC 27001:2022 and CIS v8.1 controls. Each one is also sealed into a hash-chained evidence log anchored by Ed25519-signed checkpoints. Everything stays on the computer unless you choose otherwise.

---

## What it does

| Area | What you get |
|---|---|
| **Context** | Sysmon (read through the Windows event log API) plus foreground-window and input sensors, normalised into one timestamped schema. A live graph links processes, files, hosts and registry keys, so any process traces to its origin and its effects in one call. |
| **Intent** | Rule-based intent from the window in front, how recently you typed, recent activity and any task you declared. Each estimate carries a confidence and its reasons. |
| **Detection** | Divergence between intent and behaviour, novelty against your own baseline, and 14 ATT&CK-mapped detections, combined into one score. Activity is correlated into findings, each explained step by step. |
| **Questions** | *"Was this you?"* for medium findings and above, within a daily interruption budget and quiet hours. Every answer teaches the baseline. High and critical findings always ask. |
| **Response** | Three modes: Observe, Assist, Execute. Permission tiers T0 to T4, reversible actions first, each action verified after it runs and undoable. Credential theft and anti-forensics can never be allow-listed. |
| **Evidence** | Append-only, hash-chained, with Ed25519-signed checkpoints that can be written to removable media. `palamedes verify` checks the whole chain. Signing keys are sealed with DPAPI. |
| **Compliance** | Each finding mapped to NIST CSF 2.0, ISO/IEC 27001:2022 and CIS v8.1, with ISO 27005-style risk. An exportable posture and evidence report. |
| **Self-monitoring** | Sensor heartbeats. A sensor that goes silent is itself a high-severity finding: Palamedes fails closed. |
| **Setup wizard** | Double-click `palamedes.exe`. Eight steps in the browser: system check, one administrator approval for Sysmon, organisation, protection, AI, alerts, review, apply. Nothing changes until Apply, which reports each step live. |
| **AI** | Optional plain-language summaries from Ollama on the same computer, any OpenAI-compatible endpoint (OpenAI, Azure OpenAI, a company gateway) or Anthropic. Off by default. A remote provider needs HTTPS and explicit consent. The AI never detects, scores, decides or acts. |
| **Alerts** | Optional destinations: signed webhooks (HMAC-SHA256), Slack, Microsoft Teams and SIEM over syslog (UDP, TCP or TLS), each with a minimum severity and a test button. Deliveries are queued and retried, and each one is recorded as evidence. |
| **Privacy** | No keystrokes, typed text, screenshots or document contents, ever. The console listens on 127.0.0.1 only. Keys and secrets are sealed and never shown again. The Privacy page lists everything that leaves the computer. |

---

## The console

The console is built for long sessions: an operations layout, quiet colour, and numbers you can read without hovering.

- **Layout.** A masthead, a navigation rail, a page header, the content and a status bar. Findings open in a split workspace with deep links, not in a drawer over a list.
- **Colour.** A neutral slate scale with one blue accent. Severity colours appear only where they mean severity, and always with a shape and a word. Category colours were checked for colour-vision deficiencies in both themes.
- **Charts.** Hairline grids, thin marks and one crosshair that reads every series. Every chart panel has a Chart / Table switch, so every value can be read without hovering.
- **Type.** IBM Plex Sans for text and IBM Plex Mono for hashes, paths and identifiers, bundled so the console works fully offline.
- **Light and dark** follow the operating system. The dark values are chosen and checked for the dark surface, not inverted.
- **Keyboard.** <kbd>Ctrl</kbd> <kbd>K</kbd> opens a command palette that searches findings, events and commands.

![Overview: posture, open findings, and the activity timeline with intent, events by kind and divergence](docs/images/overview.png)

| | |
|---|---|
| ![A finding under investigation](docs/images/finding.png) | ![Process tree: where the acting process came from and what it touched](docs/images/tree.png) |
| ![ATT&CK coverage](docs/images/coverage.png) | ![Privacy: everything that leaves this computer](docs/images/privacy.png) |

![Overview in the dark theme](docs/images/overview-dark.png)

### The setup wizard

| | |
|---|---|
| ![Welcome](docs/images/setup-welcome.png) | ![System check, with one administrator approval to fix Sysmon](docs/images/setup-check.png) |
| ![AI provider with consent and a live test](docs/images/setup-ai.png) | ![Review: every choice, and exactly what will leave this computer](docs/images/setup.png) |

Try both with no install at all. Open these files in a browser:

- [`docs/setup-demo.html`](docs/setup-demo.html): the setup wizard on a simulated Windows 11 laptop.
- [`docs/gui-demo.html`](docs/gui-demo.html): the console replaying a recorded session in which a simulated user is attacked. Answer its questions, approve or undo actions, switch modes, investigate findings and press <kbd>Ctrl</kbd> <kbd>K</kbd>.

Both are the real UI code running against recorded or simulated data. Nothing in them is a real record.

---

## Architecture at a glance

```
   sensors                         core loop (one event at a time, in order)
 ┌──────────────────────┐      ┌──────────────────────────────────────────────────────┐
 │ Sysmon (wevtapi)     │      │ observe → understand → predict → score → ask         │
 │ foreground + input   │ ───▶ │   → assist / act → verify → learn                    │
 │ simulator, scenarios │      │                                                      │
 └──────────────────────┘      └───┬──────────────┬──────────────┬─────────────────┬──┘
                                   │              │              │                 │
                           ┌───────▼──────┐ ┌─────▼──────┐ ┌─────▼───────┐ ┌───────▼─────────┐
                           │ journal      │ │ context    │ │ evidence    │ │ alerts (opt-in) │
                           │ (day files)  │ │ graph,     │ │ chain +     │ │ webhook, Slack, │
                           │              │ │ baseline   │ │ checkpoints │ │ Teams, syslog   │
                           └──────────────┘ └────────────┘ └─────────────┘ └─────────────────┘
                                   │
                    console on 127.0.0.1:7470 (Server-Sent Events) · setup wizard on :7471
```

Palamedes is one Go binary built from the standard library only: no third-party modules and no cgo. Events pass through the loop one at a time, in arrival order. That keeps the pipeline deterministic, and determinism is what makes the evaluation reproducible. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Engine | Package |
|---|---|
| Context | `internal/collect`, `internal/event`, `internal/graph` |
| Intent | `internal/intent` |
| Security | `internal/security`, `internal/divergence`, `internal/detect`, `internal/baseline` |
| Assistance | `internal/assist`, `internal/web`, `internal/series` |
| Action | `internal/action` |
| Compliance and evidence | `internal/grc`, `internal/evidence` |
| Integrations | `internal/config`, `internal/secrets`, `internal/ai`, `internal/forward` |
| Setup | `internal/setup`, `internal/web/setup.go` |

---

## Running it

**Requirements:** Windows 11 24H2 or 25H2 with the updates of March 2026 or later (build 26100.7922 / 26200.7922 or higher, for the Sysmon built into Windows). Building from source needs Go 1.24+. The demo and the evaluation also run on Linux and macOS.

### With a release build

1. Download `Palamedes-<version>-windows-amd64.zip` from **Releases** and unzip it.
2. Double-click `bin\palamedes.exe`. The setup wizard opens in your browser.
3. Work down the steps. Use **Fix with approval** on the system check, **Test connection** and **Send test alert** where they apply, then **Apply**.

Palamedes installs itself for your Windows account, starts hidden at every sign-in, and opens the console. Afterwards, **Start → Palamedes** opens the console and **Start → Palamedes Setup** changes your choices. The console's **Policy** page edits the same settings while it runs.

### From source

```powershell
.\scripts\build.ps1                  # vet, test, build bin\palamedes.exe
.\bin\palamedes.exe setup            # the setup wizard
.\bin\palamedes.exe demo             # the full product on a simulated user
```

```bash
make check && make build             # Linux / macOS
./bin/palamedes demo
```

For people who prefer scripts to the wizard:

```powershell
.\scripts\enable-sysmon.ps1          # once, as administrator: built-in Sysmon + log access
.\scripts\install-startup.ps1        # start hidden at every sign-in
.\bin\palamedes.exe run              # or run it in the foreground
```

### Commands

```text
palamedes setup       Set Palamedes up in a guided wizard (also: double-click palamedes.exe)
palamedes open        Open the running console (the Start menu's "Palamedes"), starting it if needed
palamedes stop        Stop the copy that runs in the background
palamedes uninstall   Remove Palamedes from this account (asks first)
palamedes run         Watch this Windows 11 machine
palamedes demo        The full product on a simulated user, with scripted attacks
palamedes eval        Replay the scenarios and publish detection metrics
palamedes verify      Verify the evidence chain against its signed checkpoints
palamedes checkpoint  Sign the chain head and write it to a file (for example on a USB drive)
palamedes report      Write the posture and evidence report (Markdown)
palamedes version     Print the version
```

### Tests

```bash
make check     # gofmt, go vet for Linux and Windows, go test
make race      # the tests again under the race detector
make eval      # the detection evaluation; fails if a scenario regresses
```

The Windows test plan, for a VMware VM with snapshots, is in [docs/TESTING.md](docs/TESTING.md). It covers the wizard (W1 to W9), setup by script, live detection, response, privacy and upgrade. CI (`.github/workflows/ci.yml`) runs the checks on Linux and Windows for every push.

### Evaluation

`palamedes eval` replays 10 malicious and 10 benign scripted scenarios through a real engine, with a baseline trained on a simulated week.

| Measure | Result |
|---|---|
| Malicious scenarios reaching medium or higher | **10 of 10** |
| Benign scenarios reaching medium or higher | **0 of 10** |
| Mean processing latency to alert | **under 1 ms** |
| Interruptions across benign scenarios | **0** |

These scenarios were written alongside the engine, so this is a regression suite, not independent proof. Independent measurement with Atomic Red Team in the lab VM comes next. See [docs/EVALUATION.md](docs/EVALUATION.md).

### Releases

Pushing a tag `vX.Y.Z` (or a milestone such as `v0.4.0-m1`) builds Windows zips for amd64 and arm64, with `SHA256SUMS`, and publishes a release page whose notes come from `CHANGELOG.md`. See [docs/RELEASING.md](docs/RELEASING.md).

---

## Documentation

| Document | Covers |
|---|---|
| [USAGE.md](docs/USAGE.md) | The setup wizard, install, run, the console tour, every flag |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | The engines, the core loop, scoring, storage |
| [SECURITY.md](docs/SECURITY.md) | Threat model, guard rails, secrets, known limits |
| [PRIVACY.md](docs/PRIVACY.md) | What is stored, what never is, what can leave the computer, deletion |
| [EVALUATION.md](docs/EVALUATION.md) | Method, results and caveats |
| [CASE-STUDY.md](docs/CASE-STUDY.md) · [PDF](docs/Palamedes-Case-Study.pdf) | What was tested on Windows 11, what was found, what is not proven yet |
| [TESTING.md](docs/TESTING.md) | The test plan for a Windows 11 VM |
| [RELEASING.md](docs/RELEASING.md) | Version numbers and how a release is published |
| [ROADMAP.md](docs/ROADMAP.md) | What is done and what is left |
| [adr/](docs/adr/) | Decision records: why the code is the way it is |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Building, conventions and pull requests |

---

## Status

**Milestone 0.4.0-m1.** All six engines, the compliance layer, the integrity checks, the setup wizard and the opt-in integrations are working, and the demo and evaluation run anywhere. On Windows 11, setup, live detection, the response actions with undo, and uninstalling passed in a virtual machine. A full working day, the performance budget and attacks written by others have not been tested yet. See the [case study](docs/CASE-STUDY.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

---

## Licence

Proprietary. © 2026 Rayyan Umair. All rights reserved. See [LICENSE](LICENSE).

The console bundles IBM Plex Sans and IBM Plex Mono (© IBM Corp., SIL Open Font License 1.1, see `third_party/ibm-plex/OFL.txt`). Everything else is original to this project. MITRE ATT&CK® is a trademark of The MITRE Corporation.

<sub>Palamedes exposed Odysseus's feigned madness by watching what he did, not what he claimed. He was later destroyed by forged evidence. Hence this project: intent against behaviour, and evidence that cannot be forged.</sub>

*Rayyan Umair · rayyanxumair@gmail.com · github.com/rayyan-umair/palamedes*
