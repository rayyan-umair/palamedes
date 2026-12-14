<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         CONTRIBUTING.md
  Description:  How to build, test and change Palamedes, and the conventions every file follows.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Contributing

Thank you for helping. Palamedes is a security tool that watches people's computers, so changes are
held to a high bar for privacy, correctness and clarity.

## Build and test

```bash
make check        # gofmt, go vet (Linux and Windows), go test
make race         # the tests again under the race detector
make eval         # the detection evaluation (fails if a scenario regresses)
make build        # bin/palamedes for this system
make windows      # bin/palamedes.exe
python3 tools/gui-demo/build.py        # rebuild docs/gui-demo.html and docs/setup-demo.html after UI changes
python3 tools/gui-demo/screenshots.py  # then regenerate docs/images (needs Playwright)
```

On Windows, `.\scripts\build.ps1` does the same checks and builds `bin\palamedes.exe`. Try UI
changes with `palamedes demo` (console) and `palamedes setup --data <temp folder>` (wizard; simulated
outside Windows). Changes that touch sensors, setup or actions must also pass the relevant tests in
[docs/TESTING.md](docs/TESTING.md) on a Windows 11 VM.

## Rules the code keeps

- **Go standard library only.** No third-party modules and no cgo (ADR 0007). Windows APIs are
  called through `syscall.NewLazyDLL`.
- **Local first.** Nothing leaves the computer unless the person turned it on; new egress needs the
  same consent, sealing, evidence record and Privacy-page entry as ADR 0011.
- **The LLM never detects, scores, decides or acts** (ADR 0005).
- **Secrets are write-only**: sealed with `platform.Seal`, never written to `settings.json`, never in
  an API response or a log line.
- **The UI sets text with `textContent`**, never `innerHTML`, and adds no inline script or style:
  the Content Security Policy forbids both.
- **Every file starts with the header**: product line, File, Description, Author: Rayyan Umair,
  Copyright © 2026 Rayyan Umair. All rights reserved. Copy one from a neighbouring file.
- **Formatting** follows `.editorconfig`: `gofmt` for Go; two spaces for JS, CSS, HTML, JSON, YAML
  and Markdown; four spaces and CRLF for PowerShell, which must stay ASCII (Windows PowerShell 5.1).
- **Decisions get a record.** A change of direction adds an ADR in `docs/adr/`.

## Pull requests

1. Branch from `main` (`feature/…` or `fix/…`).
2. Keep a pull request to one change, with tests. CI must be green.
3. Fill in the pull request template, including what you tested on Windows.
4. Update `CHANGELOG.md` under the next version, and the docs the change affects.

Report vulnerabilities privately, as [docs/SECURITY.md](docs/SECURITY.md) explains. Never paste a
console or setup sign-in link anywhere: each carries a token.
