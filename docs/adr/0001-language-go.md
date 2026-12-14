<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0001-language-go.md
  Description:  Architecture decision record 0001: Go for everything that runs; Python only offline.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0001: Go for everything that runs; Python only offline

Status: accepted · December 2026

The agent, sensors, engines and dashboard server are one product and should be one binary.

**Decision.** Go 1.24 for everything that runs on the endpoint. The dashboard is plain HTML, CSS and
an ES module, embedded with `go:embed`. Python is allowed only for offline work (model training,
analysis).

**Why.** One static binary, cross-compilation from any OS, a good standard library for HTTP, JSON,
crypto and Windows syscalls, and the race detector.

**Consequences.** Windows APIs are called through `syscall.NewLazyDLL` (wevtapi, user32, kernel32,
crypt32, ntdll) rather than a binding library. These calls sit in `_windows.go` files and compile on
every build (`GOOS=windows go vet ./...`).
