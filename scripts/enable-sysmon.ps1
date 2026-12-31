<#
  -----------------------------------------------------------------------------
   Palamedes (codename OSIA) - Intent-Behaviour Divergence for the endpoint

   File:         scripts/enable-sysmon.ps1
   Description:  Prepares a Windows 11 machine for `palamedes run`:
                   1. enables the built-in Sysmon optional feature
                   2. installs the Sysmon service with Palamedes' configuration
                   3. adds the current user to "Event Log Readers", so the
                      Sysmon log can be read without running as administrator,
                      and grants the same read access on the log itself, so
                      it applies at once (no sign-out needed)
                 Run once, from an elevated PowerShell. The setup wizard
                 (palamedes setup) does the same with one UAC prompt.
                 Usage:  .\scripts\enable-sysmon.ps1
   Author:       Rayyan Umair
   Copyright:    (c) 2026 Rayyan Umair. All rights reserved.
  -----------------------------------------------------------------------------
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Config = (Join-Path (Split-Path -Parent $PSScriptRoot) "configs\sysmon-palamedes.xml"),
    # The account Palamedes runs as. Defaults to the account running this
    # script; pass it when an administrator elevates for a standard user.
    [string]$User = "$env:USERDOMAIN\$env:USERNAME"
)

$ErrorActionPreference = "Stop"
function Step([string]$Text) { Write-Host "`n> $Text" -ForegroundColor DarkYellow }

if (-not (Test-Path $Config)) { throw "Sysmon configuration not found: $Config" }

function Get-Sysmon {
    Get-Service -Name Sysmon, Sysmon64 -ErrorAction SilentlyContinue |
        Sort-Object { $_.Status -ne "Running" } | Select-Object -First 1
}

Step "Enabling the built-in Sysmon feature"
$feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
if (-not $feature) {
    throw "This Windows build has no built-in Sysmon feature. Update Windows 11 (24H2 or later with the 2026 updates)."
}
if ($feature.State -ne "Enabled") {
    # A Sysmon service while the feature is off is a standalone Sysinternals
    # Sysmon, which conflicts with the built-in one.
    if (Get-Sysmon) { throw "A standalone Sysmon is installed. Uninstall it first (sysmon64 -u force), then run this script again." }
    $result = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart
    Write-Host "  enabled"
    if ($result.RestartNeeded) { Write-Host "  Windows asks for a restart; if the next step fails, restart and run this again" -ForegroundColor Yellow }
} else {
    Write-Host "  already enabled"
}

Step "Installing the Sysmon service with Palamedes' configuration"
$exe = @("$env:windir\System32\Sysmon.exe", "$env:windir\System32\Sysmon\Sysmon.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { throw "Sysmon is enabled but Windows must restart before it can start. Restart, then run this script again." }
# sysmon writes to stderr as well, which must not stop this script. Microsoft
# documents "sysmon -i <config>"; the standalone version also wants
# -accepteula. The service decides whether it worked: it must be running.
$svc = Get-Sysmon
$ErrorActionPreference = "Continue"
if ($svc) {
    if ($svc.Status -ne "Running") { Start-Service -Name $svc.Name }
    & $exe -c $Config
    if ($LASTEXITCODE) { throw "sysmon returned $LASTEXITCODE" }
} else {
    & $exe -accepteula -i $Config
    if ($LASTEXITCODE -or -not (Get-Sysmon)) { & $exe -i $Config }
}
$ErrorActionPreference = "Stop"
for ($i = 0; $i -lt 40; $i++) {
    $svc = Get-Sysmon
    if ($svc -and $svc.Status -eq "Running") { break }
    Start-Sleep -Milliseconds 500
}
if (-not $svc -or $svc.Status -ne "Running") { throw "The Sysmon service did not start. Restart Windows and run this script again." }
Write-Host "  the $($svc.Name) service is running"

Step "Allowing $User to read the Sysmon log"
$sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
$group = Get-LocalGroup -SID "S-1-5-32-573"   # Event Log Readers, in any language
try {
    Add-LocalGroupMember -Group $group -Member $sid
    Write-Host "  added to Event Log Readers"
} catch {
    if ($_.FullyQualifiedErrorId -notlike "MemberExists*") { throw }
    Write-Host "  already in Event Log Readers"
}
# Group membership applies at the next sign-in; an entry on the log applies now.
# (Read directly: Get-WinEvent -ListLog fails until Windows has started the log.)
$channel = "Microsoft-Windows-Sysmon/Operational"
$ace = "(A;;0x1;;;$sid)"
for ($i = 0; ; $i++) {
    try { $log = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $channel; break }
    catch { if ($i -ge 15) { throw } }
    Start-Sleep -Seconds 1
}
$sd = $log.SecurityDescriptor
if (-not $sd.Contains($ace)) {
    # Into the DACL, right after its header, never into an SACL after it.
    if ($sd -match 'D:[A-Z]*') { $sd = $sd -replace '(D:[A-Z]*)', ('$1' + $ace) } else { $sd = $sd + "D:" + $ace }
    $log.SecurityDescriptor = $sd
    $log.SaveChanges()
    Write-Host "  read access granted on the log"
}

Step "Checking the channel"
$ErrorActionPreference = "Continue"
for ($i = 0; ; $i++) {
    $null = wevtutil.exe gli $channel 2>&1
    if ($LASTEXITCODE -eq 0) { break }
    if ($i -ge 20) { throw "Sysmon is installed, but Windows must restart before its log works. Restart Windows and run this script again." }
    Start-Sleep -Seconds 1
}
$count = @(Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 -ErrorAction SilentlyContinue).Count
Write-Host "  Microsoft-Windows-Sysmon/Operational is live ($count recent events readable)"

Write-Host "`n[ok] Ready. Start Palamedes with:  .\bin\palamedes.exe run" -ForegroundColor Green
