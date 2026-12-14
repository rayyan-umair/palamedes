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
    [string]$Config = (Join-Path (Split-Path -Parent $PSScriptRoot) "configs\sysmon-palamedes.xml")
)

$ErrorActionPreference = "Stop"
function Step([string]$Text) { Write-Host "`n> $Text" -ForegroundColor DarkYellow }

if (-not (Test-Path $Config)) { throw "Sysmon configuration not found: $Config" }

# A standalone Sysinternals Sysmon conflicts with the built-in feature.
$standalone = Get-Service -Name Sysmon, Sysmon64 -ErrorAction SilentlyContinue |
    Where-Object { $_.BinaryPathName -notlike "*\Windows\System32\*" -and $_.Status }
if ($standalone) {
    throw "A standalone Sysmon is installed. Uninstall it first (sysmon64 -u force), then run this script again."
}

Step "Enabling the built-in Sysmon feature"
$feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
if (-not $feature) {
    throw "This Windows build has no built-in Sysmon feature. Update Windows 11 (24H2 or later with the 2026 updates)."
}
if ($feature.State -ne "Enabled") {
    Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
    Write-Host "  enabled"
} else {
    Write-Host "  already enabled"
}

Step "Installing the Sysmon service with Palamedes' configuration"
$svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
if ($svc) {
    sysmon -c $Config
} else {
    sysmon -accepteula -i $Config
}
if ($LASTEXITCODE) { throw "sysmon returned $LASTEXITCODE" }

Step "Allowing $env:USERNAME to read the Sysmon log"
$sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$group = Get-LocalGroup -SID "S-1-5-32-573"   # Event Log Readers, in any language
$already = Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue |
    Where-Object { $_.SID.Value -eq $sid }
if (-not $already) {
    Add-LocalGroupMember -Group $group -Member $sid
    Write-Host "  added to Event Log Readers"
} else {
    Write-Host "  already in Event Log Readers"
}
# Group membership applies at the next sign-in; an entry on the log applies now.
$log = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational"
$ace = "(A;;0x1;;;$sid)"
if ($log.SecurityDescriptor -notlike "*$ace*") {
    $log.SecurityDescriptor = $log.SecurityDescriptor + $ace
    $log.SaveChanges()
    Write-Host "  read access granted on the log"
}

Step "Checking the channel"
$count = (Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 -ErrorAction SilentlyContinue).Count
Write-Host "  Microsoft-Windows-Sysmon/Operational is live ($count recent events readable)"

Write-Host "`n[ok] Ready. Start Palamedes with:  .\bin\palamedes.exe run" -ForegroundColor Green
