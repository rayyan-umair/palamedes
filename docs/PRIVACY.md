<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/PRIVACY.md
  Description:  What Palamedes records, what it never records, where it
                lives and how to delete it.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Privacy

Palamedes models what you are doing, so it has to be trustworthy about it. These are the rules,
and the code enforces them.

## Stored, on this computer only

- Process starts and exits: program path, command line, parent, user, integrity level
- Outbound connections: program, destination address, host name, port
- File creations in staging locations, and sensitive file reads: program and path
- Registry writes to persistence and defence keys: program, key, value truncated to 256 characters
- Foreground application: program name and an activity **category** ("browser: study")
- Input activity: **seconds with input** per ten seconds, nothing else

## Never stored

- Keystrokes or any typed text
- Document, email or web page contents
- **Raw window titles.** In `internal/privacy` a title is reduced to a category and a 16-character
  HMAC-SHA-256 digest (keyed with a per-install random salt) and then dropped. The digest can
  tell that a window changed; it cannot be reversed by lookup.
- Screenshots, audio, camera
- Raw events, command lines, file contents or the evidence log sent off the computer. The console
  and the setup wizard listen on 127.0.0.1 only.

## Leaves the computer, only if you choose it

By default Palamedes makes no outbound connections. Two features can send data, both off until you
turn them on, both listed on the **Privacy** page with what they receive and how many deliveries
succeeded or failed:

| Feature | Sends | When |
| --- | --- | --- |
| AI summaries with a provider off this computer | One finding's title, severity and explanation | Only when someone asks for a summary of that finding, after you ticked consent for that provider |
| Alert destinations (webhook, Slack, Teams, syslog) | Summary fields of a finding: id, title, severity, score, status, ATT&CK techniques, summary, times; organization, device and contact | When a finding at or above the destination's minimum severity is raised or escalated |

Every request to a remote AI provider and every alert delivery is recorded in the evidence chain
(kind `egress`, with the destination's host, never the content). API keys and signing secrets are
sealed with DPAPI for your Windows account and never shown again. A provider on this computer
(Ollama on 127.0.0.1) counts as nothing leaving.

## Retention

Raw events are kept for 30 days by default (7 to 90, set in setup or Policy) in day files, and
whole days are removed. Findings and the evidence
log are kept for audit until you delete them.

## Deleting your data

**Privacy → Delete my data** removes stored events, the baseline, findings, questions and actions.
By default the evidence log is kept and gains a record saying the deletion happened. Tick the box
to delete the evidence chain and checkpoints as well; a fresh chain then starts with a record noting it.
