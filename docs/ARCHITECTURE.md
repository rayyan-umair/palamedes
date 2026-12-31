<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/ARCHITECTURE.md
  Description:  How Palamedes is built: engines, data flow, the core loop,
                scoring, storage and timers, mapped to packages.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Architecture

Palamedes is one Go binary with no third-party dependencies. Sensors emit events in a single schema.
The engine runs each event through the core loop, one at a time. Findings, questions and actions
reach the dashboard over Server-Sent Events.

```mermaid
flowchart LR
  subgraph Sensors
    S1[Sysmon<br/>wevtapi.dll]
    S2[Foreground + input<br/>user32.dll]
    S3[Simulator / scenarios]
  end
  S1 & S2 & S3 --> CE[Context Engine<br/>schema v1]
  CE --> J[(Journal<br/>day files)]
  CE --> G[Context Graph]
  CE --> IE[Intent Engine]
  G & IE --> SE[Security Engine]
  B[(Baseline)] --> SE
  D[Detections<br/>ATT&CK] --> SE
  SE --> EV[(Evidence chain<br/>+ signed checkpoints)]
  SE --> AE[Assistance Engine<br/>questions, budget]
  SE --> AC[Action Engine<br/>modes, tiers]
  AE -- answers --> B
  AC --> EV
  SE & AE & AC --> UI[Dashboard<br/>127.0.0.1 + SSE]
  H[Self-monitoring] --> SE
```

## The core loop

`internal/engine/engine.go` runs every event through these eight steps in order:

| Step | What happens | Package |
| --- | --- | --- |
| Observe | validate, number, store in the journal, add to the graph | `store`, `graph` |
| Understand | classify the behaviour, trace its lineage | `behaviour`, `graph` |
| Predict | estimate intent as of this event's time | `intent` |
| Score | divergence, novelty and detections → one score; correlate into findings | `divergence`, `baseline`, `detect`, `security` |
| Ask | a question for medium+ findings, within the interruption budget | `assist` |
| Assist / Act | plan reversible-first responses; gate by mode and tier | `engine/plan.go`, `action` |
| Verify | every executed action is checked independently | `action` |
| Learn | the baseline learns the event *after* scoring; answers teach it more | `baseline` |

Events are processed one at a time behind a mutex, in arrival order. That makes the pipeline
deterministic, and determinism is what makes the evaluation reproducible.

## Scoring

Divergence (`internal/divergence`) compares a classified behaviour with every activity still in play
(the current one, a declared task, and recent ones at 0.7 weight):

```text
div = (1 − best compatibility) × (0.4 + 0.6 × intent confidence) + lineage adjustment
```

Compatibility comes from a fixed table of how well each activity explains each behaviour. For
example, developing software explains a script host (0.85), reading documents does not (0.05). The
table is code, so it can be reviewed and tested. A document, browser or mail app starting a
script host adds 0.25. Uncertain intent damps the score.

The finding score (`internal/security`) combines three independent signals:

```text
s = 1 − (1 − div × (0.55 + 0.3 × novelty)) × (1 − det) × (1 − 0.15 × novelty)
```

`novelty` here is weighted by the baseline's maturity (0 to 1 over its first 3,000 observations): on a
machine Palamedes has just met, everything is new and that says little.

`det` combines the matched detections. **Intrinsic** detections (LSASS access, cleared logs, shadow
copy deletion) count in full whatever the user is doing. **Contextual** ones (discovery commands,
scheduled tasks, downloads) are damped by how well intent explains them. Without any detection,
familiar behaviour is damped further. Bands: critical ≥ 0.80, high ≥ 0.60, medium ≥ 0.40,
low ≥ 0.25. Related activity from the same user-facing origin within ten minutes becomes one finding.

## Storage

| What | Where | Format |
| --- | --- | --- |
| Events | `events/events-YYYY-MM-DD.jsonl` | JSON Lines, one file per UTC day, buffered and flushed each second |
| Baseline | `baseline.json` | feature counts, hour histogram; saved every 5 minutes and at exit |
| Evidence | `evidence.log` | hash-chained JSON Lines, fsync on every record |
| Checkpoints | `checkpoints/checkpoint-NNNNNN.json` | Ed25519-signed chain heads |
| Signing key | `evidence.key` | Ed25519 seed sealed with DPAPI on Windows |
| Title salt | `privacy.salt` | 32 random bytes for HMAC of window titles |
| Trends | `trends.json` | 24 h of per-minute and 7 days of per-hour buckets, plus intent changes; saved every 5 minutes and at exit |
| Settings | `settings.json` | interruption budget, quiet hours, notifications, narration |
| Allow rules | `allow.json` | program, behaviours, expiry, hits |

The data directory is `%LOCALAPPDATA%\Palamedes` on Windows. Findings and actions are rebuilt from
the evidence log at start-up, and the context graph from the last 24 hours of events.

## Timers

`housekeeping` runs every second: it flushes the journal, checks sensor heartbeats and publishes
idle transitions. It also publishes state every 2 s, saves the baseline every 5 min, applies
retention hourly and signs a checkpoint every 24 h and at shutdown.

## Serving the console

The console is embedded in the binary (`internal/web/ui`). At start-up every file is read once,
given a content-hash ETag and, when it pays, gzipped once (`internal/web/assets.go`). A reload
revalidates with `304 Not Modified`. The live stream writes queued bus messages together and
flushes once per burst. In the browser, pages patch themselves in place from the stream; charts
are SVG drawn at their real width and redrawn on resize, and every observer or timer a page
starts is released when it is left.

## Setup and integrations

`palamedes setup` serves the wizard (`internal/web/setup.go`, `ui/setup.*`) on `127.0.0.1:7471`.
`internal/setup` does the work behind a `System` interface: Windows for real, a simulator elsewhere.
Only `setup-admin`, started through a UAC prompt, runs elevated. See ADR 0012.

Settings live in `settings.json` (`internal/config`, validated on every save), secrets in
`secrets.json` (`internal/secrets`, sealed). When a finding is raised or escalated, the engine
queues an alert for each enabled destination that wants its severity; `internal/forward` delivers
from a bounded queue with retries and reports each delivery, which the engine records as an
`egress` evidence record. AI summaries (`internal/ai`) run only on request. See ADR 0011.

## Explaining a score

Each signal records the factors of its score (`security.Terms`): the intent term
`div·(0.55 + 0.3·nov)`, the combined detection term, the novelty term `0.15·nov`, and the
familiarity damping applied when no rule fired. The finding's Summary tab apportions the score
among them by their share of `−ln(1 − x)` (the factors combine as `1 − Π(1 − x)`), then shows the
damping and the correlation bonus separately. `TestTermsReproduceScore` keeps this honest.

## Package map

```text
cmd/palamedes      CLI: setup, run, demo, eval, verify, checkpoint, report, version
internal/event     schema v1                    internal/bus        non-blocking fan-out
internal/collect   sensors + simulator          internal/scenario   scripted stories
internal/store     day-file journal             internal/graph      context graph
internal/intent    Intent Engine                internal/behaviour  behaviour classes
internal/divergence  divergence scoring         internal/baseline   personal baseline
internal/detect    ATT&CK rules                 internal/security   findings
internal/grc       frameworks, ISO 27005 risk   internal/evidence   chain, checkpoints
internal/assist    questions, budget            internal/action     modes, tiers, executors
internal/health    self-monitoring              internal/privacy    categories, salted hashes
internal/platform  data dir, DPAPI, browser     internal/engine     orchestration, report
internal/web       console, setup server, API   internal/eval       evaluation harness
internal/series    bounded time series, per-lane counts for the swimlanes
internal/config    settings and validation      internal/secrets    DPAPI-sealed keys
internal/ai        AI providers (summaries)     internal/forward    alert destinations, queue
internal/setup     the setup wizard's engine: checks, elevated step, install, sign-in task
configs            the Sysmon configuration, embedded
```

Every file starts with a header naming the project, the file, its purpose and its author.
