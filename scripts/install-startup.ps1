<#
  -----------------------------------------------------------------------------
   Palamedes (codename OSIA) - Intent-Behaviour Divergence for the endpoint

   File:         scripts/install-startup.ps1
   Description:  Starts Palamedes automatically when you sign in, by
                 registering a per-user scheduled task. It runs in your
                 desktop session (where the foreground and input sensors must
                 run; see docs/adr/0002-process-model.md), with no window
                 (conhost --headless, run --background), restarting if it
                 stops. Remove it with -Uninstall. It logs to
                 %LOCALAPPDATA%\Palamedes\palamedes.log, including the
                 dashboard sign-in link for each start. The setup wizard
                 (palamedes setup) registers the same task.
                 Usage:  .\scripts\install-startup.ps1 [-Mode assist] [-Uninstall]
                 Without -Mode, the mode saved in settings is used.
   Author:       Rayyan Umair
   Copyright:    (c) 2026 Rayyan Umair. All rights reserved.
  -----------------------------------------------------------------------------
#>
[CmdletBinding()]
param(
    [ValidateSet("", "observe", "assist", "execute")]
    [string]$Mode = "",
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) "bin\palamedes.exe"),
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "Palamedes"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name $TaskName -ErrorAction SilentlyContinue
    Write-Host "[ok] Palamedes will no longer start at sign-in." -ForegroundColor Green
    return
}

if (-not (Test-Path $Exe)) { throw "palamedes.exe not found at $Exe. Build it first: .\scripts\build.ps1" }
$Exe = (Resolve-Path $Exe).Path

$Log       = Join-Path $env:LOCALAPPDATA "Palamedes\palamedes.log"
$modeArg   = if ($Mode) { " --mode $Mode" } else { "" }
$conhost   = Join-Path $env:SystemRoot "System32\conhost.exe"
$action    = New-ScheduledTaskAction -Execute $conhost -Argument "--headless `"$Exe`" run --background$modeArg --log `"$Log`""
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -Hidden
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Principal $principal -Description "Palamedes intent-aware endpoint layer (by Rayyan Umair)" -Force | Out-Null

$shown = if ($Mode) { "$Mode mode" } else { "the saved mode" }
Write-Host "[ok] Palamedes will start at sign-in in $shown." -ForegroundColor Green
Write-Host "  Start it now:  Start-ScheduledTask -TaskName $TaskName"
Write-Host "  Open the console:  & `"$Exe`" open   (reads the newest sign-in link from $Log)"
