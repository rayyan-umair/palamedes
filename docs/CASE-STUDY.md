<!--
  Palamedes - Documentation
  docs/CASE-STUDY.md - Case study

  Author  : Rayyan Umair
  Date    : 2026-12-31
  Purpose : What Palamedes set out to prove, how it works, what happened when
            it met a real Windows 11 machine, and what is still unproven.
            docs/Palamedes-Case-Study.pdf is made from this file by
            tools/case-study/build.py.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/palamedes

  --- Palamedes (codename OSIA) · © 2026 Rayyan Umair. All rights reserved. ---
-->

# Palamedes: judging a computer by what its user is doing

*Case study · Rayyan Umair · December 2026 · version 0.4.0-m1*

Palamedes is an endpoint security tool for Windows 11 that compares what the machine is doing with what the person at the keyboard appears to be doing. In a Windows 11 virtual machine it detected five of six harmless attack stand-ins. Windows blocked the sixth before it ran, and a replacement for it was detected. The same action scored 0.65 as a surprise and 0.44 once the user had declared the task it belonged to.

The tests also exposed faults that no simulation had shown. The most serious let an attack hide behind its own window. With those faults fixed, the final version passed the attack tests again, along with tests of its responses and its removal.

| | |
|---|---|
| **Problem** | Attackers use the same built-in tools as administrators, so the tool alone says little |
| **Approach** | Score the gap between user intent and machine behaviour, and explain every score |
| **Built with** | Go, standard library only; Sysmon as built into Windows 11 |
| **Tested on** | Windows 11 25H2, build 26200.10253, in VMware |
| **Status** | Working milestone, not a finished product; see [What is not proven yet](#what-is-not-proven-yet) |

## The problem

Running `whoami`, creating a scheduled task or starting PowerShell is a normal afternoon for an administrator and an early step for an intruder. A rule that flags the command is noisy for one and a rule that ignores it is blind to the other.

What separates the two is context that most tools leave out: whether somebody is there, and what they are working on. A scheduled task created while the user writes a letter deserves a question. The same task created by someone doing system administration mostly does not.

## The approach

![What the person does and what the machine does meet in one score](images/case-loop.svg)

Palamedes reads two streams. Sysmon supplies the machine's side: processes, network connections, files, registry changes and memory access. Two light sensors supply the person's side: which application is in front and whether there is keyboard or mouse activity. Keystrokes and document contents are never recorded, and window titles are reduced to a category.

Rules turn the second stream into an estimate such as *working on documents, 80% confidence*. A fixed, readable table then says how well that activity explains each kind of behaviour. The gap is combined with fourteen detections mapped to MITRE ATT&CK and with how unusual the behaviour is for that computer.

Three decisions shaped the rest:

- **Some things are never explained away.** Clearing event logs, reading credential memory and disabling security tools count in full, whatever the user is doing.
- **The user stays in charge.** Palamedes asks *"Was this you?"*, proposes reversible responses, and runs the disruptive ones only after approval.
- **AI does not decide anything.** An optional language model can reword an explanation. It never detects, scores or acts.

![A finding in the console, with its explanation and score breakdown (demonstration data)](images/case-finding.png)

## What happened in the virtual machine

Setup came first, and all nine setup tests passed in the end. The administrator step failed twice on the way. Windows 11 25H2 at build 26200.6584 did not yet contain Sysmon, and once Sysmon was installed its event log did not work until Windows had restarted. Setup now checks the full build number and asks for the restart.

A script then performed harmless versions of common attack steps while Notepad was in front:

| Test | Stand-in for | Result in the first round | Score |
|---|---|---|---|
| L1 | Encoded PowerShell command | Detected, medium | 0.45 |
| L2 | Download with a built-in tool | `certutil` blocked by Windows before it ran; a PowerShell version, run later, was detected, medium | 0.40 |
| L3 | Program added to start-up | Detected, high | 0.69 |
| L4 | Scheduled task created | Detected, high | 0.65 |
| L5 | Burst of discovery commands | Detected, low | 0.25 |
| L6 | Event log cleared | Detected, critical | ≥&nbsp;0.80 |
| L7 | L4 again, with *system administration* declared | Scored lower, medium | 0.44 |

L4 and L7 are the idea in one pair: the same command, a different stated purpose, a different score.

L1 and L5 scored lower than planned, because the tests were started from a terminal and Palamedes counted that recent terminal as part of the explanation. Replayed without it, the discovery burst scores 0.87 instead of 0.39. That is a real trade-off: for about five minutes after someone uses a terminal, an attacker benefits from it too.

These scores come from the first round. The fault described next was found after it and fixed.

## The fault that mattered most

A follow-up test started encoded PowerShell from the Run dialog and kept scoring low, even though nothing about it looked like the user's work.

![The script's own window came to the front before Sysmon reported the script](images/case-window.svg)

Sysmon reports a program a moment after it starts. By then PowerShell's own window was in front, so Palamedes concluded that the user was working in a terminal and that PowerShell was therefore expected. The attack supplied its own alibi.

Behaviour is now judged by what was in front *before* it began, and a terminal must stay in front for three seconds before it explains anything. A window that opens by itself no longer makes an empty chair look occupied either. In a replay of the same events the score rises from 0.26 to 0.65. The replay is now an automated test.

No scripted scenario had found this, because the scripts delivered every event on time.

## The final version

After the fixes and a last code review, the final version went back into the virtual machine and passed every test that was run:

| Test | What it showed |
|---|---|
| Attack stand-ins, L1 to L7 | Every one that should be detected was, and declaring the task still lowered the score |
| Freeze a program | The suspicious PowerShell stopped, confirmed thread by thread, and undo resumed it |
| Isolate the computer | Network traffic stopped, and undo restored it |
| Interruption | Palamedes handled losing power or its sensor being stopped |
| Uninstall | Program, start-up entry, shortcuts and data were removed |

## Other faults worth recording

- **27 of 31 ordinary Windows events raised false alarms** on a computer Palamedes had only just met, in a replay made before the virtual machine tests. Trust now depends on where a program is installed rather than on its name. All of them stay quiet now, and 17 imitations of such events are still reported.
- **Losing power could end protection for good.** A half-written line in the evidence log stopped Palamedes from starting again. It now sets the damaged line aside and records that it did.
- **Findings without a proposed action would not open** in the console. The demonstration data always had one, so only real use showed it.
- **Closed findings came back** after a restart, and waking from sleep looked like a failed sensor. The final code review found both.

## Results in simulation

Twenty scripted scenarios run through the same engine: ten attacks and ten ordinary work sessions. All ten attacks score medium or higher, and none of the ordinary sessions does. The project wrote these scenarios itself, so they show that the method works as designed. They are not an independent measure of detection.

## What is not proven yet

The test plan covered setup, detection, response and removal, in one virtual machine. These points are still open:

- A long, ordinary working day: how often Palamedes interrupts, and what it costs in processor time and memory.
- Attacks written by someone else. Atomic Red Team is the natural next step.
- Other computers. Every Windows result here comes from a single virtual machine, tested by the author.
- Exact scores for the final version. Its tests were recorded as passed or failed only.

Two limits are part of the design. Someone who already has administrator rights can stop Palamedes, which it can report but not prevent. And intent is an estimate from a few signals, not knowledge of what a person means to do.

## What this project taught

**Simulations test the logic and not the timing.** The events were right and their order was wrong, and that was enough to hide an attack.

**Context can be forged like anything else.** Any signal that lowers a score is worth something to an attacker, so each one needs the question: who can cause this?

**Quiet is a feature that needs tests.** A list of ordinary events that must stay silent, next to a list of imitations that must not, has been more useful than any single detection rule.

## Try it

`palamedes demo` runs the whole product on a simulated user, on Windows, Linux or macOS. The code, the test plan and the decision records are at [github.com/rayyan-umair/palamedes](https://github.com/rayyan-umair/palamedes).
