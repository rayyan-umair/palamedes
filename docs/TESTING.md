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

Run these on a **test VM, never on a computer you depend on**. Keep two VMware snapshots:
`clean-windows` (updated Windows 11 with VMware Tools, nothing Palamedes) for the setup tests, and
`palamedes-installed` (taken after W1 to W9 pass) for everything else. Revert whenever a test leaves
the machine changed.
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
| W6 | Apply | Review, then **Apply** | Every step turns green; **Open the console** works; `%LOCALAPPDATA%\Programs\Palamedes\palamedes.exe` exists; Task Scheduler has **Palamedes**; the Start menu has **Palamedes** and **Palamedes Setup** |
| W7 | Start at sign-in | Sign out and back in; wait one minute; then **Start → Palamedes** | No window appears at sign-in; the shortcut opens the console without asking you to sign in |
| W8 | Run again | Double-click `bin\palamedes.exe` again, change the mode, Apply | The welcome page says it is already set up; the running copy is stopped cleanly and restarted with the new mode; keys show as "Saved" |
| W9 | Secrets stay sealed | Open `%LOCALAPPDATA%\Palamedes\settings.json` and `secrets.json` in Notepad | No key or secret appears in either in plain text |

## Setup by script

| ID | Test | Steps | Pass when |
| --- | --- | --- | --- |
| T1 | Sysmon ready | Admin: `.\scripts\enable-sysmon.ps1`. Then `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 3` (not admin) | Three recent events print with no "access denied" |
| T2 | First run | `.\bin\palamedes.exe run` (after the wizard: `.\bin\palamedes.exe stop` first) | The console opens in the browser; the status bar shows `sysmon reporting` and **Data trusted yes** within 30 s |
| T3 | Baseline starts | Leave it running 30 min while you use the VM normally | Baseline page shows behaviours learned rising; no medium or higher findings |

## Live detections (harmless stand-ins)

**Automated:** with Palamedes running, `.\scripts\test-live.ps1` runs L1 to L5 and L7 in a normal
terminal (L6 separately, from **Terminal (Admin)**: `.\scripts\test-live.ps1 -Tests L6`). For each
test it puts Notepad in front (leave the mouse and keyboard alone while it runs), starts the stand-in through Explorer so it is a program of its own,
waits for the finding, undoes the change, and writes a report to the Desktop to paste into the
**Test report** form. The table below is the same tests by hand.

Run each from a normal PowerShell window unless marked Admin. Wait up to 10 s, then check Findings.
Palamedes weighs every action against what you appear to be doing, so the *same* action can rightly
score lower while a terminal is in front. Expected results are for the action done right after
working in Notepad or a browser. A terminal used in the last five minutes
still explains part of what follows, so `test-live.ps1`, which starts from one, gives **medium or high**
for L1 to L4, **low or medium** for L5, **critical** for L6, and a lower score for L7 than for L4.
Started from the Start menu or **Win+R** after ten minutes in Notepad, the same actions score high or
critical.

| ID | Rule | Do this | Pass when | Undo |
| --- | --- | --- | --- | --- |
| L1 | PAL-D001 encoded PowerShell | `powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAYQBsAGEAbQBlAGQAZQBzACAAdABlAHMAdAA6ACAAaABhAHIAbQBsAGUAcwBzACAAZQBuAGMAbwBkAGUAZAAgAGMAbwBtAG0AYQBuAGQAJwA=` (prints a harmless message) | A finding naming T1059.001 | none |
| L2 | PAL-D004 download with a built-in tool | `powershell -NoProfile -Command "Invoke-WebRequest -UseBasicParsing https://example.com -OutFile $env:PUBLIC\palamedes-test.html"` (Defender blocks the better-known `certutil` form before it runs) | A finding naming T1105 | `Remove-Item "$env:PUBLIC\palamedes-test.html"` |
| L3 | PAL-D007 Run key | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v PalamedesTest /d C:\Windows\System32\notepad.exe /f` | A finding naming T1547.001 | `reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v PalamedesTest /f` |
| L4 | PAL-D008 scheduled task | `schtasks /create /tn PalamedesTest /tr notepad.exe /sc once /st 23:59 /f` | A finding naming T1053.005 | `schtasks /delete /tn PalamedesTest /f` |
| L5 | PAL-D011 discovery burst | Within one minute: `whoami /all; ipconfig /all; systeminfo; net user; tasklist; hostname` | By the script (Notepad in front): a finding naming T1082. By hand, with the terminal in front: a low finding or none also passes (note which) | none |
| L6 | PAL-D010 event log cleared (intrinsic) | Admin: `wevtutil cl "Windows PowerShell"` | A **critical** finding naming T1070.001, an interrupting question, and (Assist or Execute) proposed containment | none (that log was test data) |
| L7 | Intent works | Declare "System administration" on the Overview, then repeat L4 | Lower score than in L4, or no finding | as L4 |
| L8 | A normal day | Use the VM 1 to 2 hours: browse, edit documents, install an app with `winget install 7zip.7zip` after declaring "Installing software" | **No** medium or higher findings | `winget uninstall 7zip.7zip` |

Credential-memory (PAL-D005) and shadow-copy deletion (PAL-D014) are covered by the built-in
scenarios (`palamedes eval`). Do not reproduce them live: Defender blocks the first, and the second
destroys restore points.

## Fail-closed, response, persistence

| ID | Test | Steps | Pass when |
| --- | --- | --- | --- |
| F1 | Sensor silenced | Admin: `Get-Service Sysmon*` shows the name (built-in: `Sysmon`), then `sc.exe stop Sysmon`. If Windows refuses to stop it, use `sysmon -u` instead | A critical finding naming T1562.001, and within 30 s a red banner and **Data trusted no**. Then `Start-Service Sysmon` (after `sysmon -u`: run the wizard's **Fix with approval** again): the banner clears within a minute |
| R1 | Suspend (T2) | Switch the mode to Execute, close every terminal and work in Notepad for ten minutes. Then **Win+R** and `powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAYQBsAGEAbQBlAGQAZQBzACAAdABlAHMAdAAnADsAIABTAHQAYQByAHQALQBTAGwAZQBlAHAAIAAzADAAMAA=` (prints a harmless message, then waits 5 minutes). On the finding's Response tab, approve **Suspend powershell.exe** | A high finding; the action shows Verified and the window stops responding; Undo resumes it. If the finding is below high, no action is proposed: a terminal was used too recently |
| R2 | Isolate (T3) | `.\bin\palamedes.exe stop`, then from an **Admin** terminal `.\bin\palamedes.exe run --mode execute` (the firewall needs administrator rights); trigger L6 from a second Admin terminal; approve **Isolate this computer** by typing `CONFIRM` | Web browsing fails; Undo restores it. Revert to the snapshot if it does not. Afterwards stop it with Ctrl+C and use **Start → Palamedes** |
| P1 | Start at sign-in | Set up with the wizard (without it: `.\scripts\install-startup.ps1 -Mode assist`), restart the VM, sign in | `Get-Process palamedes` shows it; `.\bin\palamedes.exe open` opens the console; earlier findings are still listed |
| P2 | Evidence intact | `.\bin\palamedes.exe verify` | `chain verified` with no broken record |
| P2b | Power loss | In VMware: **VM → Power → Power Off** (not Shut Down Guest) while Palamedes runs; start the VM and sign in | Palamedes starts, `palamedes.exe verify` passes, earlier findings are listed |
| P3 | Upgrade | Unzip a newer release elsewhere, double-click its `bin\palamedes.exe` and Apply | Same findings, baseline and settings; `verify` still passes |
| P4 | Uninstall | From the unzipped folder: `.\bin\palamedes.exe uninstall`, type `yes` | No task, no process, no Start menu entries; `%LOCALAPPDATA%\Programs\Palamedes` and `%LOCALAPPDATA%\Palamedes` are gone. Sysmon stays on: it belongs to Windows |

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
