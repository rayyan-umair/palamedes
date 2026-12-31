<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/USAGE.md
  Description:  Installing, running and using Palamedes, with every flag.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Usage

## 0. The setup wizard (recommended)

Double-click `palamedes.exe`, or run `palamedes setup`. The wizard opens in your browser at
`http://127.0.0.1:7471` (its own sign-in link, like the console's) and walks through eight steps.
Nothing changes on the computer until the last one.

| Step | What it asks or does |
| --- | --- |
| **Welcome** | What setup does, what Palamedes never records, this computer and account |
| **This computer** | Checks Windows 11 (24H2 or 25H2, revision 7922 or later, for built-in Sysmon), the Sysmon service, read access to its log, the console port and disk space. **Fix with approval** shows one Windows (UAC) prompt and then turns on built-in Sysmon, installs `configs/sysmon-palamedes.xml` (embedded in the binary) and lets you read the log, at once, with no sign-out |
| **Organization** | Organization name, device name (default: the computer name), security contact. The contact is shown with every "Was this you?" question and in alerts |
| **Protection** | Operating mode, questions per day, quiet hours, Windows notifications, raw-event retention; install for this user, start at sign-in, start when setup finishes |
| **AI summaries** | Off (default), Ollama on this computer, OpenAI-compatible (OpenAI, Azure OpenAI, a company gateway) or Anthropic. Address, model, API key, and for a provider off this computer an explicit consent box. **Test connection** asks the model for a one-word reply |
| **Alerts** | Up to ten destinations: **Webhook** (JSON, signed with HMAC-SHA256 if you set a secret), **Slack** (incoming webhook), **Microsoft Teams** (workflow webhook, Adaptive Card), **SIEM** (RFC 5424 syslog over UDP, TCP or TLS). Each has a minimum severity, an on/off switch and **Send test alert** |
| **Review** | Every choice on one page, **exactly what will leave this computer**, and the list of actions setup will take |
| **Apply** | Saves settings and seals keys; runs the administrator step if still needed; stops a running copy cleanly; copies `palamedes.exe` to `%LOCALAPPDATA%\Programs\Palamedes`; registers the sign-in task; starts Palamedes and opens the console |

![Apply, step by step](images/setup-done.png)

Keys and signing secrets are write-only: they are sealed with DPAPI for your Windows account in
`secrets.json`, never written to `settings.json`, and never returned to the browser. A saved one
shows as "Saved"; leave the field empty to keep it.

The sign-in task starts Palamedes **hidden** 30 seconds after you sign in (through
`conhost --headless`, so no window appears), in your desktop session, without administrator rights,
and restarts it up to three times if it stops. Run the wizard again to change anything; the console's
**Policy** page edits the same settings while Palamedes runs.

**Getting back to the console.** The sign-in link changes at every start, so setup adds two Start
menu entries: **Palamedes** opens the console of the running copy (starting it first if it is not
running), and **Palamedes Setup** opens the wizard. From a terminal, `palamedes open` does the same
(`palamedes open --print` prints the link instead). Setup records what it checked and did in
`%LOCALAPPDATA%\Palamedes\setup.log`.

**Stopping and removing it.** `palamedes stop` stops the copy in the background until the next sign-in.
`palamedes uninstall` asks first, then removes the start at sign-in, the Start menu entries, the
installed copy and the data; `--keep-data` keeps the data and `--yes` skips the question. Files in
quarantine are yours and are never deleted. Run it from the unzipped folder rather than the installed
copy, so that nothing is left behind.

Where Windows does not let a standard user create the sign-in task, setup uses the account's Run key
instead; everything works the same, except that Windows does not restart Palamedes if it stops.

| `setup` flag | Default | Meaning |
| --- | --- | --- |
| `--data` | `%LOCALAPPDATA%\Palamedes` | data directory |
| `--addr` | `127.0.0.1:7471` | wizard address (loopback only) |
| `--no-open` | off | print the link instead of opening a browser |

On Linux and macOS the wizard runs too, for development: system checks and changes are simulated
(it says so in a banner), while settings, keys and alert tests are real.

## 1. Build

```powershell
.\scripts\build.ps1            # gofmt check, go vet, go test, then bin\palamedes.exe
.\scripts\build.ps1 -SkipTests # faster rebuilds
```

The binary is static and cgo-free and carries the dashboard and the scenarios inside it.

## 2. Try the demo (any OS)

```powershell
.\bin\palamedes.exe demo
```

The dashboard opens at `http://127.0.0.1:7470` through a one-time sign-in link printed in the
terminal. Demo data lives in a temporary folder that is removed on exit unless you pass `--data`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--mode` | `execute` | `observe`, `assist` or `execute` (actions are simulated in the demo) |
| `--every` | `150s` | inject a random scenario this often; `0` disables |
| `--seed` | time | simulation seed, for a repeatable session |
| `--data` | temp dir | keep demo data here |
| `--addr` | `127.0.0.1:7470` | dashboard address (loopback only) |
| `--no-open` | off | do not open a browser |

## 3. Watch your real machine (Windows 11), with scripts

The setup wizard (section 0) does all of this. These are the same steps by hand.

1. **Enable Sysmon and log access.** Run this once from an elevated PowerShell:

   ```powershell
   .\scripts\enable-sysmon.ps1
   ```

   It enables Windows 11's built-in Sysmon feature and installs it with
   `configs\sysmon-palamedes.xml`. It also adds you to *Event Log Readers* and grants you read
   access on the Sysmon log itself, so Palamedes can read it at once without running as administrator.

2. **Run.**

   ```powershell
   .\bin\palamedes.exe run            # assist mode: explains and proposes, never acts
   .\bin\palamedes.exe run --mode execute
   ```

   Run from an elevated prompt if you want Execute mode to be able to change the firewall.
   Otherwise firewall actions fail cleanly and say why.

3. **Start at sign-in (optional).**

   ```powershell
   .\scripts\install-startup.ps1 -Mode assist
   .\scripts\install-startup.ps1 -Uninstall
   ```

| `run` flag | Default | Meaning |
| --- | --- | --- |
| `--mode` | `assist` | operating mode |
| `--budget` | `3` | interrupting questions per day |
| `--data` | `%LOCALAPPDATA%\Palamedes` | data directory |
| `--addr` | `127.0.0.1:7470` | dashboard address |
| `--no-open` | off | do not open a browser |
| `--retention` | `30` | days of raw events to keep |
| `--log` | `palamedes.log` in the data directory | where to write the log, with each start's sign-in link (rotated at 10 MB). `palamedes open` and the scripts read the link from there |
| `--background` | off | let go of the console window and do not open a browser (used by the sign-in task) |

Mode, questions per day and retention come from the saved settings (setup or Policy) unless the flag
is given. A running Palamedes stops cleanly when `stop.request` appears in its data folder; setup uses
this to restart it with new settings.

Set `PALAMEDES_LOG=debug` for verbose logs.

When Palamedes starts hidden at sign-in, open its console with **Start → Palamedes**, or:

```powershell
.\bin\palamedes.exe open           # opens the newest sign-in link from the log
.\bin\palamedes.exe open --print   # prints it instead
```

The link carries a one-run token; do not paste it into issues or chats.

4. **Collect diagnostics** when something goes wrong:

   ```powershell
   .\scripts\collect-diagnostics.ps1            # add -IncludeEvidence to include the evidence log
   ```

   It writes `palamedes-diagnostics-<time>.zip` to the Desktop: Windows build, Sysmon state, version,
   chain verification, the log with tokens redacted, settings and allow rules. Raw events, the
   baseline, keys and the privacy salt are never included. Its `README.txt` lists the contents.

To test on a virtual machine, follow [TESTING.md](TESTING.md).

## 4. The console

The masthead holds search (`Ctrl K`) and the operating mode. The rail groups the pages; collapse it
with the button at its foot. The status bar along the bottom shows every sensor, whether data is
trusted, the event rate, the evidence head, the mode and the version.

| Page | What it is for |
| --- | --- |
| **Overview** | summary bar (posture and its change, open findings, what is waiting for you, current activity, events per minute); **activity swimlanes** over 1, 6 or 24 hours; the **work queue**; techniques observed; the most active processes |
| **Activity** | every event, virtualised; text and kind filters, pause, an event inspector, CSV export |
| **Findings** | the investigation workspace: the queue on the left, the case on the right. Tabs: **Summary** (assessment, intent compared with behaviour, **score breakdown**, **attack chain**, **risk matrix**, lineage), **Signals** (chart and log), **Process tree**, **Response**, **Case** (timeline, notes, plain-language summary) and **Evidence** (detections, controls, evidence hashes) |
| **Questions** | "Was this you?" answered in one click; interruption budget; mean time to answer |
| **Response actions** | waiting approvals (T3 needs `CONFIRM` typed), history with step logs, undo |
| **ATT&CK coverage** | the matrix of covered techniques, highlighted where matched; scoring; the rule table |
| **Trends** | posture by hour, activity by day and hour (punch card), findings by day, seven days |
| **Baseline** | learning status, program starts by hour, the learning curve, the most frequent behaviours |
| **Evidence** | chain integrity, the newest blocks, signing details, all records (CSV) |
| **Policy** | allow rules; interruptions per day, quiet hours, notifications; organization; AI summaries; alert destinations (with connection tests) |
| **System health** | latency, memory, uptime, budgets as bullet charts, sensors |
| **Privacy** | what is stored and never stored, storage use, **what leaves this computer** (each AI provider and destination, what it receives, deliveries and failures), delete my data |

Every chart panel has a **Chart / Table** switch. Tables sort by any column marked sortable.
**Declare a task** ("system administration", "installing software", ...) on the Overview timeline
or in the command palette when you are about to do something that would otherwise look odd. The
declaration lasts four hours.

| | |
| --- | --- |
| ![Overview](images/overview.png) | ![Finding](images/finding.png) |
| ![Signals](images/signals.png) | ![Activity](images/activity.png) |
| ![Questions](images/questions.png) | ![Trends](images/trends.png) |
| ![Baseline](images/baseline.png) | ![Evidence](images/evidence.png) |
| ![Policy](images/policy.png) | ![Command palette](images/palette.png) |
| ![Dark theme](images/overview-dark.png) | ![Setup wizard, dark](images/setup-dark.png) |

The screenshots come from the standalone demos. `python3 tools/gui-demo/screenshots.py` regenerates
them all after a UI change.

**Keyboard.** `Ctrl K` or `/` opens the command palette (pages, modes, tasks, commands, and search
across findings and events). `G` then `O` `L` `F` `Q` `A` `C` `T` `B` `E` `P` `H` opens a page;
`J` and `K` move between findings; `1` `2` `3` switch to Observe, Assist, Execute; `?` lists the
shortcuts; `Esc` closes.

**Allow rules.** When a finding is something you trust and will do again (a build tool that starts
scripts, a backup agent that talks to its server), choose **Allow…** on the finding. The rule names a program
and, optionally, behaviours and an expiry. Activity it covers is still recorded and learned, but
scores nothing. Intrinsic detections (credential theft, log clearing, recovery inhibition) are never
covered, and credential access and anti-forensics cannot be allowed at all.

**AI summaries.** Choose a provider in setup or Policy. With **Ollama** (install
[Ollama](https://ollama.com), then `ollama pull llama3.2`) nothing leaves the computer. With an
**OpenAI-compatible** or **Anthropic** provider you must tick consent; the address must be HTTPS. On
request, from a finding's Case tab, Palamedes sends that finding's title, severity and explanation
(never raw events or command lines) and shows the reply labelled as a summary. Each request to a
provider off the computer is recorded in the evidence chain. The model never detects, scores or acts.

**Alerts.** Each new or escalated finding at or above a destination's minimum severity is queued
for every enabled destination (256 at most; the oldest is dropped when full) and retried after 2 and
8 seconds. Webhook bodies are `{"type":"palamedes.finding","sent":…,"alert":{…}}` with headers
`X-Palamedes-Event`, `X-Palamedes-Timestamp` and, with a secret, `X-Palamedes-Signature:
sha256=<hex>`: HMAC-SHA256 over `<timestamp>.<body>`. Syslog lines use facility local2 (`<83>1 …`
for high) with octet counting over TCP and TLS. Every delivery is recorded in the evidence chain.

## 5. Evidence off the machine

Copy a signed checkpoint somewhere the computer cannot rewrite, then verify against it later:

```powershell
.\bin\palamedes.exe checkpoint --out E:\           # e.g. a USB drive
.\bin\palamedes.exe verify --checkpoints E:\ --pubkey <key printed above>
```

`verify` fails if any record was altered, removed or reordered, or if the chain was rebuilt since
the checkpoint. It only reads, so it works while Palamedes is running. Commands that write to the
evidence log or read all data (`checkpoint`, `report`) need Palamedes stopped; the console offers both
while it runs. If power is lost in the middle of a write, the incomplete last record is set aside in
`evidence.log.torn-<time>` at the next start and the recovery is recorded; any other damage still stops
Palamedes from extending the log.

## 6. Reports and evaluation

```powershell
.\bin\palamedes.exe report --out posture.md        # or Export report in the console
.\bin\palamedes.exe eval --out eval\results        # exit code 1 if any scenario regresses
```
