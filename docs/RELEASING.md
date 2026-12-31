<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/RELEASING.md
  Description:  How versions are numbered and how a release is published:
                the checklist, the commands, what the release workflow
                does, and how to verify or withdraw a release.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# Releasing

A release is a tagged commit plus the downloads built from it, published on the repository's
**Releases** page. Pushing a tag that starts with `v` runs `.github/workflows/release.yml`, which
checks, builds, signs (on a public repository) and publishes. Nobody uploads files by hand.

## Version numbers

`MAJOR.MINOR.PATCH`, optionally with a suffix, following [Semantic Versioning](https://semver.org).

| Part | Raise it when | Example |
| --- | --- | --- |
| MAJOR | Data or behaviour changes incompatibly (an old data folder will not load) | `1.0.0` → `2.0.0` |
| MINOR | New features, compatible | `0.3.0` → `0.4.0` |
| PATCH | Fixes only | `0.3.0` → `0.3.1` |
| `-mN` suffix | A milestone build of the plan, before 1.0 | `0.4.0-m1` |
| `-rc.N` suffix | A release candidate for testing | `1.0.0-rc.1` |

Below `1.0.0` anything may change. Any version with a suffix is published as a **pre-release**.
The tag is the version with a `v` in front: version `0.4.0-m1`, tag `v0.4.0-m1`.

## Checklist

1. All work for the release is merged into `main`, and CI is green on `main`.
2. Testing on the VM per `docs/TESTING.md` is done; failures are fixed or written up as known issues.
3. On a branch `release/<version>`:
    - set the version in **three places**: `internal/version/version.go` (`Version = "…"`),
      `Makefile` (`VERSION ?=`), `scripts/build.ps1` (`$Version`)
    - in `CHANGELOG.md`, the top section heading reads `## <version> · <Month Year> (<name>)`
4. Open a pull request, let CI pass, merge.
5. Tag the merged commit and push the tag:

    ```
    git switch main
    git pull
    git tag -a v0.4.0-m1 -m "Palamedes 0.4.0-m1"
    git push origin v0.4.0-m1
    ```

6. Watch **Actions → Release**. When it finishes, the release is on the Releases page with
   `Palamedes-<version>-windows-amd64.zip`, `…-windows-arm64.zip` and `SHA256SUMS`.
7. Download the amd64 zip in the test VM, check its hash, and run T2 from `docs/TESTING.md` as a smoke test.

## What the workflow refuses

- A tag that does not match `internal/version/version.go`.
- A version with no `## <version> ` section in `CHANGELOG.md`.
- A commit whose checks fail (formatting, vet, race tests, scenario evaluation).

Fix the cause, delete the tag (`git push --delete origin v0.4.0-m1` and `git tag -d v0.4.0-m1`),
and tag again. With **immutable releases** turned on, a tag that was *published* can never be reused;
a refused tag was never published, so it can be.

## Verifying a download

```powershell
Get-FileHash .\Palamedes-0.4.0-m1-windows-amd64.zip -Algorithm SHA256   # must match SHA256SUMS
gh attestation verify .\Palamedes-0.4.0-m1-windows-amd64.zip --repo OWNER/palamedes   # public repositories
gh release verify v0.4.0-m1 --repo OWNER/palamedes                                     # immutable releases
```

## Withdrawing a release

A published release with a serious defect is not edited: publish a fixed PATCH release, then edit the
bad release's notes to say "Withdrawn: use <new version>" and mark it pre-release. Delete a release
only if it must not be downloaded at all (for example it contains a secret), and rotate that secret.

## Building the same downloads locally

```
make dist VERSION=0.4.0-m1        # or: bash scripts/package.sh 0.4.0-m1
```

Output goes to `dist/` (ignored by Git).
