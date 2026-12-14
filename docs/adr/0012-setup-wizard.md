<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0012-setup-wizard.md
  Description:  Architecture decision record 0012: a browser setup wizard inside the binary, with one elevated step.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0012: A setup wizard in the binary, with one elevated step

Status: accepted · December 2026 · refines ADR 0002

**Decision.** `palamedes setup`, and a double-click on `palamedes.exe` (a process that owns its
console was started from Explorer), serves an eight-step wizard on `127.0.0.1:7471` with the
console's own guard (token, cookie, Host check, CSRF header, strict CSP) and opens it in the browser.
The wizard process stays unelevated. The one step that needs an administrator (turn on built-in
Sysmon, install the embedded configuration, grant read access to the log) runs in a second copy,
`palamedes setup-admin`, started with `ShellExecuteExW` and the `runas` verb: one UAC prompt, fixed
steps, a JSON report back. Read access is granted twice: membership of *Event Log Readers* (standard
and lasting) and an access entry for the user's SID on the Sysmon channel (effective at once, so no
sign-out). Palamedes installs per user to `%LOCALAPPDATA%\Programs\Palamedes` and registers a
scheduled task (`schtasks /XML`, logon trigger, `InteractiveToken`, `LeastPrivilege`, restart on
failure) that runs `conhost --headless palamedes.exe run --background`.

**Why.** Many of the people Palamedes is for will never open PowerShell. A browser wizard reuses the
console's design system and security, needs no installer framework or GUI toolkit (ADR 0007), and
works the same in the lab VM and on a laptop. One elevated helper keeps the privileged surface to a
few fixed commands. A per-user install and task fit the per-user process model of ADR 0002.

**Consequences.** The scripts remain for automation and are documented as the manual route. The
wizard's system work sits behind an interface with a simulated implementation, so the wizard is
tested on Linux in CI and can be shown as a standalone demo. A group added during setup still
needs a sign-in to enter the token; the channel entry covers the meantime, and the wizard offers
sign-out only if the log is still unreadable.
