<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0007-standard-library-only.md
  Description:  Architecture decision record 0007: Standard library only.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0007: Standard library only

Status: accepted · December 2026

**Decision.** No third-party Go modules and no front-end frameworks.

**Why.** A security tool's dependencies are part of its attack surface. The standard library covers
HTTP, JSON, Ed25519, SHA-256, HMAC and Windows syscalls. The dashboard needs about a thousand lines
of plain JavaScript.

**Cost.** Some code that a library would supply (the Event Log bindings, the DPAPI wrapper, the
journal) is written here, kept small and documented in place.
