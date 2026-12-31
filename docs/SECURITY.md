<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/SECURITY.md
  Description:  Threat model, the guard rails Palamedes puts on itself, and
                its known limits, stated plainly.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Security

## What Palamedes defends against

Malicious activity on a single Windows endpoint that is **not explained by what the user is doing**:
document-borne execution, downloaded implants, persistence, credential theft, discovery,
anti-forensics and command-and-control. Palamedes complements antivirus and EDR; it does not
replace them.

## Guard rails on Palamedes itself

| Risk | Guard |
| --- | --- |
| Someone else uses the dashboard | Listens on loopback only (refuses other addresses). A random per-run token is exchanged once for an `HttpOnly`, `SameSite=Strict` cookie, compared in constant time. |
| DNS rebinding | Every request's `Host` must be `127.0.0.1`, `localhost` or `[::1]` on the right port. |
| Cross-site requests | Every write needs the `X-Palamedes: 1` header (a cross-site form cannot set it) and a strictly decoded JSON body of at most 16 KB. |
| Script injection via event data | The UI never parses event text as HTML (all text goes through `textContent`). A strict CSP forbids inline script and every outside origin. |
| Automated actions cause harm | Modes and tiers: Observe never proposes, Assist never acts, T1 only is automatic, T3 needs a typed phrase, T4 is never proposed. Blocking refuses private and loopback addresses. Suspension re-checks that a PID still runs the expected image. |
| Evidence is altered | Hash chain plus fsync per record. A broken chain is never silently extended, and only one process can write to it. Ed25519-signed checkpoints anchor the head off the machine. |
| The signing key is stolen | Sealed at rest with DPAPI (current user) on Windows; useless on another account or machine. |
| API keys and alert secrets leak | Sealed with DPAPI in `secrets.json`, never in `settings.json`; write-only through the API (no response contains one); test calls use the saved value server-side. |
| Data leaves the computer unintended | Off by default. A remote AI provider needs HTTPS and recorded consent; addresses with credentials in them are refused; destinations need HTTPS except to loopback. Every delivery is an `egress` evidence record and is listed on the Privacy page. |
| Setup is abused to gain rights | The wizard runs unelevated. Only `setup-admin` runs elevated, after a UAC prompt, with fixed steps; the user name is validated and passed to PowerShell as an environment variable, never spliced into a command. No script is written to disk, tools are started by their full path in System32, PowerShell loads Windows' own modules only, and the Sysmon configuration passes through a folder only administrators can write to. The sign-in task runs with least privilege. |
| Another program drives the wizard | Same guard as the console on its own port (7471): per-run token, cookie, `Host` check, CSRF header, strict CSP. |
| A sensor is silenced | Heartbeats per sensor. Silence or error is a high-severity finding and the dashboard marks data untrusted (fail closed). |
| Supply chain | Go standard library only: no third-party modules. |

## Known limits

- **A user-mode agent cannot defend itself against an administrator.** Malware with admin rights can
  stop Palamedes or edit its files. Real self-protection on Windows (Protected Process Light, ELAM)
  needs Microsoft-signed kernel components and is out of scope. What Palamedes does instead:
  silencing is detected while it runs; the evidence chain cannot be rebuilt without failing against
  off-machine checkpoints; and from milestone M7 an independent network observer covers a lying host.
- **Isolation adds two firewall block rules**, one for each direction, named after the action. Undo removes
  them and leaves the rest of the firewall as it was. Uninstalling does not remove rules you approved:
  undo them first, or run `Remove-NetFirewallRule -DisplayName 'Palamedes-*'` as administrator.
- **Processes Windows cannot run without are never suspended** (LSASS, the desktop, service hosts and
  similar), and neither is a program that is newer than the finding, which would mean its number was reused.
- **Redirects are not followed** when Palamedes sends an alert or an AI request, and a stored AI key is
  used only for the address it was entered for.
- **Credential-store reads** (`file_read`) need a source Sysmon does not provide. Today they come from
  the simulator and scenarios; the live source (Security log 4663 with audit rules on the stores) is
  planned (see ROADMAP).
- **Scenario metrics are not independent evidence.** See EVALUATION.
- **Palamedes does not score its own work.** Its status checks, notifications and alert deliveries
  would otherwise become findings about itself. Its processes are recognised by process ID and path,
  or by the SHA-256 Sysmon records, and only the Windows tools they start are followed (by process
  GUID). The browser it opens is watched like any other. A program cannot join by name; code injected
  into Palamedes itself would, which is the general limit above.
- **Installed software gets the benefit of the doubt for routine work.** Programs in folders only
  administrators can write to (Windows, Program Files), and OneDrive in its own, score low for starting
  helpers, connecting and updating themselves. Detection rules, credential access, persistence and
  tampering are not affected, and interpreters such as PowerShell never get it. Malware that already
  has administrator rights could install itself there.
- **New machines weigh novelty less.** Until about 3,000 observations everything is new, so "never
  seen before" counts for little and detections and intent carry the score.
- **Slack and Teams webhook addresses act as passwords** and are stored in `settings.json`, readable
  only by your account. Diagnostics keep only their host.

## Reporting a problem

Report a vulnerability privately: when the repository is public, use **Security → Report a
vulnerability** (private vulnerability reporting); while it is private, contact the author directly.
Do not open a public issue for it. Other defects go in an issue
using the **Bug report** form. Never paste a console sign-in link anywhere: it carries a token.
