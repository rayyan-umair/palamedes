<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/TESTING.md
  Description:  The test plan for a Windows 11 test machine (a VMware VM):
                setup checks, live detections with harmless stand-ins and
                their clean-up, fail-closed, response actions, restart and
                upgrade, performance, and how to report each result.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Testing on a Windows 11 machine

Run these on a **test VM, never on a computer you depend on**. Take a VMware snapshot named
`clean-palamedes` after setup (T1 to T3) and revert to it whenever a test leaves the machine changed.
Every live test uses a harmless stand-in (Notepad, a public web page, a printed message) and says how
to undo it. Record each result in a **Test report** issue on GitHub (the form asks for exactly these
fields), with `scripts\collect-diagnostics.ps1` attached when something fails.

Open PowerShell in the unzipped Palamedes folder for every command. "Admin" means
**Terminal (Admin)**.

## Setup wizard

Revert to a snapshot taken **before** anything Palamedes was installed, so the wizard sees a fresh machine.

| ID | Test | Steps | Pass when |
| --- | --- | --- | --- |
| W1 | Opens on double-click | Double-click `bin\palamedes.exe` in the unzipped folder | A console window prints the wizard link and the browser opens **Set up Palamedes**; no "SIMULATED" tag |
| W2 | System check | Continue to **This computer** | Windows 11 is green; Sysmon and log permission are red with **Fixed with approval**; port and disk are green |
| W3 | Administrator step | **Fix with approval**, approve the UAC prompt | All five checks turn green without signing out. Declining the prompt instead shows "the administrator prompt was declined; nothing was changed" |
| W4 | AI test, local and remote | Choose Ollama (not installed) and **Test connection**; then OpenAI-compatible with a wrong key | Both fail with a clear message; Continue on a remote provider without consent is refused |
| W5 | Alert test | Add a Webhook to `https://webhook.site/<your id>` with a secret; **Send test alert** | "Delivered"; webhook.site shows the JSON and an `X-Palamedes-Signature` header |
| W6 | Apply | Review, then **Apply** | Every step turns green; **Open the console** works; `%LOCALAPPDATA%\Programs\Palamedes\palamedes.exe` exists; Task Scheduler has **Palamedes** |
| W7 | Start at sign-in | Sign out and back in; wait one minute | No window appears; the log has a new `dashboard ready` line; the console link from it works |
| W8 | Run again | Double-click `bin\palamedes.exe` again, change the mode, Apply | The welcome page says it is already set up; the running copy is stopped cleanly and restarted with the new mode; keys show as "Saved" |
| W9 | Secrets stay sealed | Open `%LOCALAPPDATA%\Palamedes\settings.json` and `secrets.json` in Notepad | No key or secret appears in either in plain text |

## Setup by script

| ID | Test | Steps | Pass when |
| --- | --- | --- | --- |
| T1 | Sysmon ready | Admin: `.\scripts\enable-sysmon.ps1`. Then `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 3` (not admin) | Three recent events print with no "access denied" |
| T2 | First run | `.\bin\palamedes.exe run` | The console opens in the browser; the status bar shows `sysmon reporting` and **Data trusted yes** within 30 s |
| T3 | Baseline starts | Leave it running 30 min while you use the VM normally | Baseline page shows behaviours learned rising; no medium or higher findings |

## Live detections (harmless stand-ins)

Run each from a normal PowerShell window unless marked Admin. Wait up to 10 s, then check Findings.
Palamedes weighs every action against what you appear to be doing, so the *same* action can rightly
score lower while a terminal is in front. Expected severities are for the action done right after
working in Notepad or a browser.

| ID | Rule | Do this | Pass when | Undo |
| --- | --- | --- | --- | --- |
| L1 | PAL-D001 encoded PowerShell | `powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAYQBsAGEAbQBlAGQAZQBzACAAdABlAHMAdAA6ACAAaABhAHIAbQBsAGUAcwBzACAAZQBuAGMAbwBkAGUAZAAgAGMAbwBtAG0AYQBuAGQAJwA=` (prints a harmless message) | A finding naming T1059.001 | none |
| L2 | PAL-D004 download with a built-in tool | `certutil -urlcache -split -f https://example.com "$env:PUBLIC\palamedes-test.html"` | A finding naming T1105 (Defender may also warn: expected) | `Remove-Item "$env:PUBLIC\palamedes-test.html"; certutil -urlcache * delete` |
| L3 | PAL-D007 Run key | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v PalamedesTest /d C:\Windows\System32\notepad.exe /f` | A finding naming T1547.001 | `reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v PalamedesTest /f` |
| L4 | PAL-D008 scheduled task | `schtasks /create /tn PalamedesTest /tr notepad.exe /sc once /st 23:59 /f` | A finding naming T1053.005 | `schtasks /delete /tn PalamedesTest /f` |
| L5 | PAL-D011 discovery burst | Within one minute: `whoami /all; ipconfig /all; systeminfo; net user; tasklist; hostname` | A low finding, or none while the terminal is in front (both pass: note which) | none |
| L6 | PAL-D010 event log cleared (intrinsic) | Admin: `wevtutil cl "Windows PowerShell"` | A **critical** finding naming T1070.001, an interrupting question, and (Assist or Execute) proposed containment | none (that log was test data) |
| L7 | Intent works | Declare "System administration" on the Overview, then repeat L4 | Lower score than in L4, or no finding | as L4 |
| L8 | A normal day | Use the VM 1 to 2 hours: browse, edit documents, install an app with `winget install 7zip.7zip` after declaring "Installing software" | **No** medium or higher findings | `winget uninstall 7zip.7zip` |

Credential-memory (PAL-D005) and shadow-copy deletion (PAL-D014) are covered by the built-in
scenarios (`palamedes eval`). Do not reproduce them live: Defender blocks the first, and the second
destroys restore points.

## Fail-closed, response, persistence

| ID | Test | Steps | Pass when |
| --- | --- | --- | --- |
| F1 | Sensor silenced | Admin: `sc.exe stop Sysmon64` (if the service is named `Sysmon`, use that) | A critical finding naming T1562.001, and within 30 s a red banner and **Data trusted no**. Then `Start-Service Sysmon64`: the banner clears |
| R1 | Suspend (T2) | Switch the mode to Execute. Click into Notepad, then run `powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAYQBsAGEAbQBlAGQAZQBzACAAdABlAHMAdAA6ACAAaABhAHIAbQBsAGUAcwBzACwAIAB3AGEAaQB0AHMAIAA1ACAAbQBpAG4AdQB0AGUAcwAnADsAIABTAHQAYQByAHQALQBTAGwAZQBlAHAAIAAtAFMAZQBjAG8AbgBkAHMAIAAzADAAMAA=` (a harmless message, then it waits 5 minutes). On the finding's Response tab, approve **Suspend powershell.exe** | The action shows Verified and the window stops responding; Undo resumes it. If no suspend is proposed (the finding scored below high), record the score and move on |
| R2 | Isolate (T3) | Run Palamedes from an **Admin** terminal in Execute mode; trigger L6; approve **Isolate this computer** by typing `CONFIRM` | Web browsing fails; Undo restores it. Revert to the snapshot if it does not |
| P1 | Start at sign-in | `.\scripts\install-startup.ps1 -Mode assist`, restart the VM, sign in | `Get-Process palamedes` shows it; `Select-String "$env:LOCALAPPDATA\Palamedes\palamedes.log" -Pattern "dashboard ready" \| Select-Object -Last 1` gives a working link; earlier findings are still listed |
| P2 | Evidence intact | `.\bin\palamedes.exe verify` | `chain verified` with no broken record |
| P3 | Upgrade | Stop Palamedes, replace the folder with a newer release, start it | Same findings, baseline and settings; `verify` still passes |
| P4 | Uninstall | `.\scripts\install-startup.ps1 -Uninstall`; delete the folder and `%LOCALAPPDATA%\Palamedes` | No task, no process, no data left |

## Performance (after at least one hour)

| ID | Test | Pass when |
| --- | --- | --- |
| M1 | System health page | Every budget shows **Within** (CPU, memory, disk growth, interruptions, p95 latency) |
| M2 | Task Manager | `palamedes.exe` averages under 2% CPU and under 150 MB memory while idle |

## Reporting

For every test: its ID, pass or fail, the Palamedes version (`.\bin\palamedes.exe version`), the
Windows build (`winver`), and for failures what you saw and the diagnostics zip
(`.\scripts\collect-diagnostics.ps1`; read its `README.txt` before sharing). The GitHub **Test report**
form has these fields.
