<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0002-process-model.md
  Description:  Architecture decision record 0002: One per-user process now; service + session helper next.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0002: One per-user process now; service + session helper next

Status: accepted · December 2026

The foreground and input sensors must run in the user's desktop session. A Windows service runs
in Session 0 and cannot see the user's foreground window.

**Decision (phase 1, this build).** Palamedes runs as one per-user process, started at sign-in by a
scheduled task (`scripts/install-startup.ps1`). The user is added to *Event Log Readers* so Sysmon
can be read without elevation. Firewall actions need an elevated run and fail cleanly otherwise.

**Decision (phase 2).** Split into a LocalSystem service (sensors, engines, evidence, actions) and
a per-user session helper (foreground, input, questions), joined by a named pipe restricted to that
user and SYSTEM.

**Why phase 1 first.** It is correct and simple, and it already proves every engine. The `Collector`
interface and the engine API do not change in phase 2.

**Consequences.** In phase 1 the user can stop Palamedes, and so can malware running as the user.
Self-monitoring and off-machine checkpoints make that visible (docs/SECURITY.md).
