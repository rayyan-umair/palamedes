<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/EVALUATION.md
  Description:  How detection quality is measured, the current results and
                what they do and do not prove.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Evaluation

## Method

`palamedes eval` (code in `internal/eval`) works in four steps:

1. Trains a personal baseline on a **simulated normal week** (about 27,000 events from
   `internal/collect/sim.go`: browsing, study, coding, documents, chat, media, time away, and the
   machine's background routine of updates, sync and antivirus).
2. For each of the 20 scenarios in `eval/scenarios/`, starts a **fresh engine** with its own copy
   of that baseline and replays the scenario on the simulated machine.
3. Scores each run. A malicious scenario is *detected* if any finding reaches **medium or higher**.
   A benign one is a *false positive* if any finding does.
4. Writes `results.json` and `RESULTS.md`, and exits non-zero if any scenario is wrong. The same
   check runs as a Go test (`internal/eval/harness_test.go`), so a regression fails the build.

Each scenario is a JSON file: a label, the ATT&CK techniques it exercises, and timed steps in the
event schema. Addresses come from the documentation ranges (198.51.100.0/24 benign, 203.0.113.0/24
malicious), never real servers.

## Results

From the latest run ([eval/results/RESULTS.md](../eval/results/RESULTS.md), seed 7):

| Measure | Result | Plan target |
| --- | --- | --- |
| Malicious detected (medium+) | 10 of 10 | all scripted techniques |
| Benign false positives (medium+) | 0 of 10 | under 1 per machine-day |
| Processing latency to alert | 0.5 ms mean, 0.7 ms worst | under 10 s |
| Interruptions in benign runs | 0 | 3 or fewer per day |

Benign scenarios do produce **low** findings. Low is informational: no question, no action, two
posture points. Examples: `go.exe` writing a test binary to Temp, and `node.exe` reaching npm for the
first time. That is honest novelty on a new machine, and it fades as the baseline learns.

The most telling pair is **ben-04** against **mal-06**. Both run five discovery tools in quick
succession, and the burst rule fires on both. With *system administration* declared, ben-04 scores
0.33 (low). With a fake updater doing it during a study session, mal-06 scores 1.00 (critical). That
gap is the product's thesis, measured.

## What this does and does not show

It **shows** that the method works end to end, through the real engine, deterministically, and that
intent changes outcomes in the intended direction.

It does **not** show real-world accuracy. The scenarios were written alongside the engine and its
compatibility table, so passing them is necessary, not sufficient. The plan's next steps are:

1. Run **Atomic Red Team** tests in the isolated Windows 11 lab VM with `palamedes run`, and record
   coverage per ATT&CK technique.
2. Run Palamedes on the development machine for **7+ days** of real use and count medium+ findings
   per machine-day.
3. Have a reviewer rate explanation clarity (target: 80% rated clear).
4. Publish all three, including the failures.
