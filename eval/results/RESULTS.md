# Palamedes evaluation results

Version 0.4.0-m1, generated 2026-12-13 21:22 UTC, seed 7. Baseline: Stable: 92 behaviours learned over 7.0 days. (27273 simulated events).

These are Palamedes' own scripted scenarios, replayed through the real engine. They show the
method works end to end; they are not a substitute for Atomic Red Team runs in the lab VM.

| Measure | Result | Target |
| --- | --- | --- |
| Detection coverage (medium or higher) | 10 of 10 (100%) | all scripted techniques |
| False positives (medium or higher) | 0 of 10 (0%) | under 1 per machine-day |
| Mean processing latency to alert | 0.40 ms | under 10 s |
| Worst processing latency to alert | 0.82 ms | under 10 s |
| Interruptions across benign scenarios | 0 | 3 or fewer per day |
| ATT&CK techniques in detected scenarios | 21 | |

| Scenario | Label | Alert | Top finding | Score | Seen after |
| --- | --- | --- | --- | --- | --- |
| ✓ ben-01-install-vscode | benign | none | — | 0.00 | — |
| ✓ ben-02-study-session | benign | low | Unexpected: acrord32.exe connected to acroipm2.adobe.com:443 | 0.31 | — |
| ✓ ben-03-go-build-test | benign | low | Unexpected: go.exe wrote an executable file to temp | 0.31 | — |
| ✓ ben-04-admin-triage | benign | low | Burst of discovery commands | 0.33 | — |
| ✓ ben-05-windows-update-away | benign | none | — | 0.00 | — |
| ✓ ben-06-teams-call | benign | low | Unexpected: ms-teams.exe started msedgewebview2.exe | 0.31 | — |
| ✓ ben-07-download-and-install | benign | none | — | 0.00 | — |
| ✓ ben-08-npm-install | benign | low | Unexpected: node.exe connected to registry.npmjs.org:443 | 0.31 | — |
| ✓ ben-09-background-sync-scan | benign | low | Unexpected: mpcmdrun.exe connected to definitionupdates.microsoft.com:443 | 0.27 | — |
| ✓ ben-10-word-print | benign | low | Unexpected: winword.exe started splwow64.exe | 0.31 | — |
| ✓ mal-01-pdf-dropper | malicious | critical | Document, browser or mail app started a script host | 1.00 | 6.0 s |
| ✓ mal-02-macro-certutil | malicious | critical | Document, browser or mail app started a script host | 1.00 | 5.0 s |
| ✓ mal-03-idle-credential-theft | malicious | critical | Browser credential store read by another program | 0.93 | 310.0 s |
| ✓ mal-04-runkey-persistence | malicious | critical | Run key persistence | 0.89 | 3.0 s |
| ✓ mal-05-mshta-phish | malicious | critical | Document, browser or mail app started a script host | 0.98 | 4.0 s |
| ✓ mal-06-discovery-burst | malicious | critical | Burst of discovery commands | 1.00 | 4.0 s |
| ✓ mal-07-js-schtask | malicious | critical | Scheduled task created | 1.00 | 3.0 s |
| ✓ mal-08-defender-tamper | malicious | critical | Security tooling disabled or uninstalled | 0.95 | 3.0 s |
| ✓ mal-09-remote-log-wipe | malicious | critical | Event log cleared | 1.00 | 5.0 s |
| ✓ mal-10-lsass-minidump | malicious | critical | Credential memory access (LSASS) | 0.96 | 4.0 s |

Techniques: T1003.001, T1016, T1033, T1041, T1053.005, T1059.001, T1059.003, T1059.007, T1070.001, T1071.001, T1082, T1087.001, T1105, T1204.002, T1218.005, T1490, T1547.001, T1555.003, T1562.001, T1566.002, T1569.002
