<#
  -----------------------------------------------------------------------------
   Palamedes (codename OSIA) - Intent-Behaviour Divergence for the endpoint

   File:         scripts/build.ps1
   Description:  Builds palamedes.exe: formats check, vet, tests, then a
                 static, stripped, cgo-free Windows binary in .\bin with the
                 version and git commit stamped in.
                 Usage:  .\scripts\build.ps1 [-SkipTests]
   Author:       Rayyan Umair
   Copyright:    (c) 2026 Rayyan Umair. All rights reserved.
  -----------------------------------------------------------------------------
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [string]$Version = "0.4.0-m1"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Step([string]$Text) { Write-Host "`n> $Text" -ForegroundColor DarkYellow }

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go is not installed or not on PATH. Install Go 1.24 or newer from https://go.dev/dl/"
}

Step "Checking formatting"
$unformatted = gofmt -l .
if ($unformatted) { throw "These files need gofmt:`n$unformatted" }

Step "Vetting"
go vet ./...
if ($LASTEXITCODE) { throw "go vet failed" }

if (-not $SkipTests) {
    Step "Testing (including the scenario evaluation)"
    go test ./...
    if ($LASTEXITCODE) { throw "tests failed" }
}

$commit = "dev"
if (Get-Command git -ErrorAction SilentlyContinue) {
    $c = git rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $c) { $commit = $c }
}

Step "Building bin\palamedes.exe ($Version, $commit)"
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$ldflags = "-s -w -X palamedes/internal/version.Version=$Version -X palamedes/internal/version.Commit=$commit"
New-Item -ItemType Directory -Force -Path bin | Out-Null
go build -trimpath -ldflags $ldflags -o bin\palamedes.exe ./cmd/palamedes
if ($LASTEXITCODE) { throw "build failed" }

$size = "{0:N1} MB" -f ((Get-Item bin\palamedes.exe).Length / 1MB)
Write-Host "`n[ok] bin\palamedes.exe ($size)" -ForegroundColor Green
Write-Host "  Try it:  .\bin\palamedes.exe demo"
