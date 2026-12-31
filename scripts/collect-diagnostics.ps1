<#
  -----------------------------------------------------------------------------
   Palamedes (codename OSIA) - Intent-Behaviour Divergence for the endpoint

   File:         scripts/collect-diagnostics.ps1
   Description:  Gathers what is needed to report a test result or a bug
                 into one zip on the Desktop: Windows build, Sysmon state,
                 Palamedes version, chain verification, scheduled task, the
                 Palamedes log (sign-in tokens redacted), settings and allow
                 rules. Raw events, the baseline, the evidence key and the
                 privacy salt are never collected; the evidence log only
                 with -IncludeEvidence. README.txt in the zip lists exactly
                 what is inside. Run from the Palamedes folder; elevation is
                 optional (it adds the Sysmon configuration dump).
                 Usage:  .\scripts\collect-diagnostics.ps1 [-IncludeEvidence]
   Author:       Rayyan Umair
   Copyright:    (c) 2026 Rayyan Umair. All rights reserved.
  -----------------------------------------------------------------------------
#>
[CmdletBinding()]
param(
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) "bin\palamedes.exe"),
    [string]$Data = (Join-Path $env:LOCALAPPDATA "Palamedes"),
    [switch]$IncludeEvidence
)

$ErrorActionPreference = "Continue"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$work  = Join-Path $env:TEMP "palamedes-diagnostics-$stamp"
$zip   = Join-Path ([Environment]::GetFolderPath("Desktop")) "palamedes-diagnostics-$stamp.zip"
New-Item -ItemType Directory -Path $work -Force | Out-Null
$included = New-Object System.Collections.Generic.List[string]

function Section([string]$File, [string]$Title, [scriptblock]$Body) {
    $path = Join-Path $work $File
    Add-Content -Path $path -Value "== $Title ==" -Encoding UTF8
    try { & $Body 2>&1 | Out-String -Width 200 | Add-Content -Path $path -Encoding UTF8 }
    catch { Add-Content -Path $path -Value "  (failed: $($_.Exception.Message))" -Encoding UTF8 }
    Add-Content -Path $path -Value "" -Encoding UTF8
    if (-not $included.Contains($File)) { $included.Add($File) }
}

function Redact([string]$Source, [string]$Name) {
    if (-not (Test-Path $Source)) { return }
    (Get-Content -Path $Source -Raw) -replace 'token=[0-9a-fA-F]+', 'token=REDACTED' |
        Set-Content -Path (Join-Path $work $Name) -Encoding UTF8
    $included.Add($Name)
}

Write-Host "Collecting Palamedes diagnostics..." -ForegroundColor DarkYellow

Section "system.txt" "Windows" {
    $os = Get-CimInstance Win32_OperatingSystem
    $ubr = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR
    $cs = Get-CimInstance Win32_ComputerSystem
    [pscustomobject]@{
        Edition      = $os.Caption
        Version      = $os.Version
        Build        = "$($os.BuildNumber).$ubr"
        Architecture = $os.OSArchitecture
        Manufacturer = $cs.Manufacturer
        Model        = $cs.Model
        Processors   = $cs.NumberOfLogicalProcessors
        MemoryGB     = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        Uptime       = (Get-Date) - $os.LastBootUpTime
    } | Format-List
}
Section "system.txt" "Recent updates" { Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID, InstalledOn }

Section "sysmon.txt" "Built-in Sysmon feature" { Get-WindowsOptionalFeature -Online -FeatureName Sysmon | Select-Object FeatureName, State }
Section "sysmon.txt" "Sysmon service" { Get-Service -Name Sysmon, Sysmon64 -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType }
Section "sysmon.txt" "Newest Sysmon event" {
    Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 | Select-Object TimeCreated, Id
}
Section "sysmon.txt" "Event Log Readers" { Get-LocalGroupMember -Group (Get-LocalGroup -SID "S-1-5-32-573") | Select-Object Name }
Section "sysmon.txt" "Who may read the Sysmon log (channel access)" { (Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational").SecurityDescriptor }
Section "sysmon.txt" "Can this account read it now?" {
    try { $null = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 -ErrorAction Stop; "yes" }
    catch { "no: $($_.Exception.Message)" }
}
Section "sysmon.txt" "This account's groups" { whoami /user /groups /fo list }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin) { Section "sysmon.txt" "Sysmon configuration (sysmon -c)" { sysmon -c } }
else { Section "sysmon.txt" "Sysmon configuration" { "Not collected: run elevated to include it." } }

$installed = Join-Path $env:LOCALAPPDATA "Programs\Palamedes\palamedes.exe"
foreach ($candidate in @($Exe, $installed) | Select-Object -Unique) {
    Section "palamedes.txt" "Executable $candidate" {
        if (Test-Path $candidate) { Get-Item $candidate | Select-Object FullName, Length, LastWriteTime; Get-FileHash $candidate -Algorithm SHA256 | Select-Object Hash; & $candidate version }
        else { "not present" }
    }
}
if (-not (Test-Path $Exe) -and (Test-Path $installed)) { $Exe = $installed }
Section "palamedes.txt" "Listening (console 7470, setup 7471)" { Get-NetTCPConnection -State Listen -LocalPort 7470, 7471 -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess }
Section "palamedes.txt" "Start menu shortcuts" { Get-ChildItem (Join-Path ([Environment]::GetFolderPath("Programs")) "Palamedes") -ErrorAction SilentlyContinue | Select-Object Name }
Section "palamedes.txt" "Running" { Get-Process -Name palamedes -ErrorAction SilentlyContinue | Select-Object Id, StartTime, CPU, WorkingSet64 }
Section "palamedes.txt" "Scheduled task" { Get-ScheduledTask -TaskName Palamedes -ErrorAction SilentlyContinue | Select-Object TaskName, State; Get-ScheduledTaskInfo -TaskName Palamedes -ErrorAction SilentlyContinue | Select-Object LastRunTime, LastTaskResult }
Section "palamedes.txt" "Start at sign-in without a task (Run key)" { Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name Palamedes -ErrorAction SilentlyContinue | Select-Object Palamedes }
Section "palamedes.txt" "Evidence chain (palamedes verify)" { if (Test-Path $Exe) { & $Exe verify --data $Data } }
Section "palamedes.txt" "Data folder (names and sizes only)" { Get-ChildItem -Path $Data -Recurse -File -ErrorAction SilentlyContinue | Select-Object @{n="File"; e={$_.FullName.Substring($Data.Length)}}, Length, LastWriteTime }

Redact (Join-Path $Data "palamedes.log")   "palamedes.log"
Redact (Join-Path $Data "palamedes.log.1") "palamedes.log.1"
Redact (Join-Path $Data "setup.log")       "setup.log"
foreach ($f in "allow.json", "setup-state.json") {
    $src = Join-Path $Data $f
    if (Test-Path $src) { Copy-Item $src $work; $included.Add($f) }
}
# Slack and Teams webhook addresses work as passwords: keep only the host.
$settings = Join-Path $Data "settings.json"
if (Test-Path $settings) {
    (Get-Content -Path $settings -Raw) -replace '("url":\s*"https?://[^/"]+)[^"]*"', '$1/REDACTED"' |
        Set-Content -Path (Join-Path $work "settings.json") -Encoding UTF8
    $included.Add("settings.json")
}
if ($IncludeEvidence -and (Test-Path (Join-Path $Data "evidence.log"))) {
    Copy-Item (Join-Path $Data "evidence.log") $work
    $included.Add("evidence.log")
}

@(
    "Palamedes diagnostics, collected $(Get-Date -Format o) on $env:COMPUTERNAME",
    "",
    "Included:",
    ($included | Sort-Object -Unique | ForEach-Object { "  $_" }),
    "",
    "Never collected: raw events (events\), secrets.json (API keys and signing secrets),",
    "baseline.json, trends.json, evidence.key, privacy.salt, checkpoints.",
    "Sign-in tokens in logs and the paths of webhook addresses are replaced with REDACTED.",
    $(if (-not $IncludeEvidence) { "The evidence log was not included (use -IncludeEvidence)." })
) | Set-Content -Path (Join-Path $work "README.txt") -Encoding UTF8

Compress-Archive -Path (Join-Path $work "*") -DestinationPath $zip -Force
Remove-Item -Path $work -Recurse -Force
Write-Host "[ok] $zip" -ForegroundColor Green
Write-Host "  Open it and read README.txt before you share it."
