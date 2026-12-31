<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/ROADMAP.md
  Description:  Honest status of every milestone in the v1.1 plan: what this
                build does, what is verified, and what is left.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Roadmap and status

Legend: **done** = implemented and covered by tests or the evaluation · **built** = implemented and
compiled for Windows, not yet run there · **open** = not started.

| Milestone | Status | In this build | Left to do |
| --- | --- | --- | --- |
| M1 Collector, baseline, harness | **built / done** | Sysmon collector (wevtapi, IDs 1 3 5 10 11 13 22), foreground/input collector, schema v1, journal, baseline with 7-day stability, evaluation harness | Runs on Windows 11 25H2 since December 2026; still to do: 24 h within the performance budget; measure CPU, memory, disk |
| M2 Context Graph | **done** | Entities and relations, ancestry and one-call `Trace`, rebuilt from 24 h of events | Persist the graph (today it is rebuilt from the journal) |
| M3 Intent Engine v1 | **done** | Rules on category, input recency, dwell, recent activity and declared tasks; confidence and reasons | Learned model (ADR 0004), scored in pure Go |
| M4 Divergence detection | **done** | Compatibility table, lineage, damping; 20 scenarios, 10/10 and 0/10 | Atomic Red Team in the lab VM; 7 days of real use |
| M5 Security Engine + GRC | **done** | Combined scoring, correlation, 14 ATT&CK rules, NIST/ISO/CIS mapping, ISO 27005 risk, hash chain, signed checkpoints, report | Live `file_read` source: Security log 4663 with audit rules on credential stores |
| M6 Assistance + Action | **done** | Questions and budget, modes and tiers, simulated and Windows executors, verify, undo | Suspend and isolate, with undo, passed in the lab VM; blocking one address and quarantine still to be tried there |
| M7 Integrity + vantage point | **partly** | Heartbeats, fail-closed findings, untrusted-data banner; the collector interface is ready for a second sensor | The independent network observer (Raspberry Pi or router VM) and automatic checkpoint anchoring on it |
| M8 Hardening + release | **partly** | Static binary, version stamping, privacy controls, documentation | Ed25519-signed staged updates with rollback (GitHub Releases), Authenticode signing, installer |

## Added in 0.2.0-m1 (beyond the plan)

Dashboard redesign; intent-versus-behaviour timeline; finding story chart and process graph; ATT&CK
coverage matrix; seven-day trends; baseline explorer; health budgets; allow rules (ADR 0008); case
notes, timeline and export; quiet hours; Windows and browser notifications; optional local narration
(ADR 0009); command palette and keyboard shortcuts.

## Added in 0.3.0-m1

The console redesign (ADR 0010): IBM Plex, validated palettes, activity swimlanes, findings
workspace, score breakdown, attack chain, risk matrix, process tree, punch card, chart/table
switches, virtualised activity, CSV exports. Ingest 2.1× faster with 10.5× fewer bytes allocated;
precompressed, ETag-validated static files; coalesced live stream.

## Added in 0.4.0-m1

The setup wizard (ADR 0012): double-click to set up, one UAC approval, per-user install and a hidden
sign-in task. Opt-in integrations (ADR 0011): organization details, AI summaries from Ollama,
OpenAI-compatible or Anthropic providers with consent, and alerts to webhooks, Slack, Teams and
syslog, all sealed, tested and recorded as evidence.

## Ideas for later

- **Weekly digest**: a Monday summary of posture, findings and what the baseline learned.
- **Attack replay**: scrub through a finding's events second by second on the graph.
- **Sigma import**: load community Sigma rules as contextual detections, weighed by intent.
- **Multi-machine view**: several Palamedes instances reporting to one owner's dashboard, end-to-end signed.
- **Learned intent** (ADR 0004): a small on-device model trained on the user's own answers.
- **Canary files**: decoy documents whose access is an intrinsic detection.
- **Baseline diff**: what this machine started doing this week that it never did before, as a review list.
- **Response playbooks**: ordered, tiered action sequences per finding type, each step verified.
- **Saved views**: named filter sets for Findings and Activity, pinned to the rail.

## Differences from the plan, and why

| Plan | This build | Reason |
| --- | --- | --- |
| SQLite (modernc.org/sqlite) | Day-file JSON Lines journal behind the same role | Built with the standard library only; see ADR 0003 |
| Service + per-user session helper | One per-user process started at sign-in | Simplest correct first step; see ADR 0002 |
| Input "counts per minute" | Seconds with input per 10 s | `GetLastInputInfo` reports recency, not counts, and recency is what intent needs |

## Next five steps

1. Finish the test plan in the lab VM (`docs/TESTING.md`): L8 (a normal day) and the performance tests M1 and M2.
2. Run Atomic Red Team for the techniques in `eval/scenarios` and publish per-technique coverage.
3. Live credential-store reads (Security 4663) to make PAL-D006 live.
4. Split into a LocalSystem service and a session helper (ADR 0002, phase 2).
5. The M7 network observer, which also anchors checkpoints automatically.
