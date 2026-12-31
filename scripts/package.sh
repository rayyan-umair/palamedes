#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
#
#  File:         scripts/package.sh
#  Description:  Builds the release downloads for one version: a zip per
#                Windows architecture (amd64, arm64) laid out exactly like
#                the repository (bin\, configs\, scripts\), so every script
#                works unchanged from the unzipped folder, plus SHA256SUMS.
#                Used by the release workflow and by `make dist`.
#                Usage:  scripts/package.sh 0.4.0-m1 [commit]
#  Author:       Rayyan Umair
#  Copyright:    © 2026 Rayyan Umair. All rights reserved.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

version="${1:?usage: scripts/package.sh VERSION [COMMIT]}"
commit="${2:-$(git rev-parse --short HEAD 2>/dev/null || echo dev)}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dist"
rm -rf "$out"
mkdir -p "$out"
cd "$root"

for arch in amd64 arm64; do
  name="Palamedes-$version-windows-$arch"
  stage="$out/stage/$name"
  mkdir -p "$stage/bin" "$stage/scripts" "$stage/docs" "$stage/third_party"
  echo "> building $name ($commit)"
  CGO_ENABLED=0 GOOS=windows GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X palamedes/internal/version.Version=$version -X palamedes/internal/version.Commit=$commit" \
    -o "$stage/bin/palamedes.exe" ./cmd/palamedes
  cp README.md LICENSE CHANGELOG.md "$stage/"
  mkdir -p "$stage/configs" && cp configs/*.xml "$stage/configs/"
  cp scripts/enable-sysmon.ps1 scripts/install-startup.ps1 scripts/collect-diagnostics.ps1 scripts/test-live.ps1 "$stage/scripts/"
  cp docs/USAGE.md docs/SECURITY.md docs/PRIVACY.md docs/TESTING.md docs/setup-demo.html docs/gui-demo.html docs/Palamedes-Case-Study.pdf "$stage/docs/"
  cp -r third_party/ibm-plex "$stage/third_party/"
  (cd "$out/stage" && zip -qr -X "$out/$name.zip" "$name")
done
rm -rf "$out/stage"
(cd "$out" && sha256sum ./*.zip | sed 's# \./# #' > SHA256SUMS)
echo "> dist/"
ls -l "$out"
cat "$out/SHA256SUMS"
