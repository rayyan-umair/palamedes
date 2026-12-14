<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0003-storage.md
  Description:  Architecture decision record 0003: A day-file journal instead of SQLite, for now.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0003: A day-file journal instead of SQLite, for now

Status: accepted · December 2026

The plan chose SQLite in WAL mode (modernc.org/sqlite). This build was produced in an environment
without access to third-party Go modules.

**Decision.** Store events as JSON Lines, one file per UTC day (`internal/store`), with a buffered
writer flushed each second and an in-memory ring for the dashboard. The context graph lives in
memory and is rebuilt from the last 24 hours at start-up. Evidence is its own hash-chained log.

**Why it is acceptable.** Retention and deletion become whole-file operations. Writes are batched.
Nothing queries events by arbitrary predicates yet. And the code has no dependencies.

**When to revisit.** When the graph must persist, or ad-hoc queries over weeks of events are needed.
At that point swap in `modernc.org/sqlite` behind the journal's methods; the engine depends only
on `Append`, `Recent`, `Replay`, `Prune`, `DeleteAll` and `Stats`.
