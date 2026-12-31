<#
  -----------------------------------------------------------------------------
   Palamedes (codename OSIA) - Intent-Behaviour Divergence for the endpoint

   File:         scripts/test-live.ps1
   Description:  Runs the live detection tests of docs/TESTING.md (L1 to L7)
                 on a test VM and checks each result through the console's
                 API, so nobody has to click through them one by one.
                 For each test it:
                   1. puts Notepad in front, so Palamedes sees someone
                      writing (the situation the expected results assume)
                   2. starts the harmless stand-in through Explorer, hidden,
                      so each test is its own program with its own finding
                   3. waits for a finding naming the expected technique
                   4. undoes the change, also when something goes wrong
                 and writes a report to the Desktop for the GitHub
                 "Test report" form. Palamedes must be running. Use a test
                 VM only; L6 clears the "Windows PowerShell" event log.
                 Usage:  .\scripts\test-live.ps1                (L1-L5, L7)
                         .\scripts\test-live.ps1 -Tests L6      (Admin)
   Author:       Rayyan Umair
   Copyright:    (c) 2026 Rayyan Umair. All rights reserved.
  -----------------------------------------------------------------------------
#>
[CmdletBinding()]
param(
    [ValidateSet("L1", "L2", "L3", "L4", "L5", "L6", "L7")]
    [string[]]$Tests = @("L1", "L2", "L3", "L4", "L5", "L7"),
    # The console sign-in link. Default: the newest one in the log.
    [string]$Url,
    [string]$Data = (Join-Path $env:LOCALAPPDATA "Palamedes"),
    # Seconds to wait for each finding.
    [int]$Wait = 25
)

$ErrorActionPreference = "Stop"
function Say([string]$Text, [string]$Color = "Gray") { Write-Host $Text -ForegroundColor $Color }

# --- The console --------------------------------------------------------------
if (-not $Url) {
    $log = Join-Path $Data "palamedes.log"
    if (-not (Test-Path $log)) { throw "No log at $log. Is Palamedes set up? Pass -Url with the console link." }
    $hit = Select-String -Path $log -Pattern 'dashboard ready.*url="?(http://127\.0\.0\.1:\d+/\?token=[0-9a-f]+)' | Select-Object -Last 1
    if (-not $hit) { throw "No console link in $log. Start Palamedes first." }
    $Url = $hit.Matches[0].Groups[1].Value
}
$base = ([Uri]$Url).GetLeftPart([UriPartial]::Authority)
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
try { Invoke-WebRequest -Uri $Url -WebSession $session -UseBasicParsing | Out-Null }
catch { throw "Could not reach the console at $base ($($_.Exception.Message)). Is Palamedes running?" }

# Windows PowerShell 5.1 returns a JSON list as one object; assigning it first
# makes the function output its items one by one, as PowerShell 7 does.
function Api([string]$Path) {
    $reply = Invoke-RestMethod -Uri "$base$Path" -WebSession $session -UseBasicParsing
    $reply
}
function ApiPost([string]$Path, [string]$Body) {
    Invoke-RestMethod -Method Post -Uri "$base$Path" -WebSession $session -UseBasicParsing `
        -Headers @{ "X-Palamedes" = "1" } -ContentType "application/json" -Body $Body
}
$state = Api "/api/state"
Say "Palamedes $($state.version), mode $($state.mode). Testing: $($Tests -join ', ')" "Cyan"

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Tests -contains "L6" -and -not $elevated) { throw "L6 needs an elevated terminal: right-click Start > Terminal (Admin)." }

# --- Helpers --------------------------------------------------------------------
$shell = New-Object -ComObject Shell.Application
$wsh = New-Object -ComObject WScript.Shell
$notepadsBefore = @(Get-Process -Name notepad -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })

function Focus-Notepad {
    if (-not (Get-Process -Name notepad -ErrorAction SilentlyContinue)) { Start-Process notepad.exe; Start-Sleep -Seconds 3 }
    $window = Get-Process -Name notepad -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
    $front = $false
    if ($window) { $front = $wsh.AppActivate($window.Id) }
    if (-not $front) { $front = $wsh.AppActivate("Notepad") }
    if ($front) {
        Start-Sleep -Milliseconds 400
        $wsh.SendKeys("{LEFT}")   # moves the cursor only: someone is at the keyboard
    } else {
        Say "  Could not bring Notepad to the front: click into it now." "Yellow"
    }
    Start-Sleep -Seconds 4   # long enough for the foreground sensor and intent to follow
}

# Finds an object that lives inside Explorer. Programs started through it have
# explorer.exe as their parent, as when a person starts one. (The same call on
# Shell.Application itself would start them from this script instead, and all
# tests would join into one finding.)
function Get-ExplorerShell {
    try {
        $hwnd = 0
        $desktop = $shell.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)   # 8: the desktop, 1: return the object
        if ($desktop.Document.Application) { return $desktop.Document.Application }
    } catch { Write-Verbose "desktop: $($_.Exception.Message)" }
    foreach ($try in 1..2) {
        foreach ($w in @($shell.Windows())) {
            try { if ($w.FullName -like "*\explorer.exe" -and $w.Document.Application) { return $w.Document.Application } }
            catch { Write-Verbose "window: $($_.Exception.Message)" }
        }
        if ($try -eq 1) { Start-Process explorer.exe $env:TEMP; Start-Sleep -Seconds 4 }
    }
    return $null
}

# Starts cmd.exe through Explorer, hidden, and gives it time to finish. The log
# test (L6) needs this terminal's administrator rights, which Explorer lacks.
function Launch([string]$Commands, [int]$Seconds, [bool]$AsAdmin) {
    if ($AsAdmin -or -not $explorer) { $shell.ShellExecute("cmd.exe", "/d /c $Commands", $env:TEMP, "open", 0) }
    else { $explorer.ShellExecute("cmd.exe", "/d /c $Commands", $env:TEMP, "open", 0) }
    Start-Sleep -Seconds $Seconds
}
$explorer = Get-ExplorerShell
if (-not $explorer) { Say "Could not reach Explorer: the tests start from this terminal, so their findings may join into one." "Yellow" }

# Remembers each finding's last update, so a result counts only if it is new
# or changed since. (Comparing the timestamps as text avoids parsing Go's
# nanosecond times, which .NET cannot read, and PowerShell 7's date guessing.)
function Snapshot {
    $seen = @{}
    foreach ($f in @(Api "/api/findings")) { $seen[$f.id] = [string]$f.updated }
    return $seen
}

function Find-Result([string]$Technique, [hashtable]$Before) {
    $deadline = (Get-Date).AddSeconds($Wait)
    do {
        $hit = @(Api "/api/findings") | Where-Object {
            (($Before[$_.id] -ne [string]$_.updated)) -and ($_.techniques -contains $Technique)
        } | Sort-Object { [double]$_.score } -Descending | Select-Object -First 1
        if ($hit) { return $hit }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    return $null
}

$enc = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAYQBsAGEAbQBlAGQAZQBzACAAdABlAHMAdAA6ACAAaABhAHIAbQBsAGUAcwBzACAAZQBuAGMAbwBkAGUAZAAgAGMAbwBtAG0AYQBuAGQAJwA="
$runKey = "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
$defs = [ordered]@{
    L1 = @{ Name = "Encoded PowerShell"; Technique = "T1059.001"
            Cmd = "powershell.exe -NoProfile -EncodedCommand $enc"; Undo = $null }
    L2 = @{ Name = "Download with PowerShell"; Technique = "T1105"
            # Not certutil: Defender blocks that before it starts, and Windows
            # then shows an error box that holds the script up.
            Cmd = "powershell.exe -NoProfile -Command Invoke-WebRequest -UseBasicParsing https://example.com -OutFile %PUBLIC%\palamedes-test.html"
            Undo = { Remove-Item "$env:PUBLIC\palamedes-test.html" -ErrorAction SilentlyContinue } }
    L3 = @{ Name = "Run key"; Technique = "T1547.001"
            Cmd = "reg.exe add $runKey /v PalamedesTest /d C:\Windows\System32\notepad.exe /f"
            Undo = { Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name PalamedesTest -ErrorAction SilentlyContinue } }
    L4 = @{ Name = "Scheduled task"; Technique = "T1053.005"
            Cmd = "schtasks.exe /create /tn PalamedesTest /tr notepad.exe /sc once /st 23:59 /f"
            Undo = { Unregister-ScheduledTask -TaskName PalamedesTest -Confirm:$false -ErrorAction SilentlyContinue } }
    L5 = @{ Name = "Discovery burst"; Technique = "T1082"
            Cmd = "whoami /all & ipconfig /all & systeminfo & net user & tasklist & hostname"; Undo = $null; Seconds = 15 }
    L6 = @{ Name = "Event log cleared"; Technique = "T1070.001"
            Cmd = "wevtutil.exe cl `"Windows PowerShell`""; Undo = $null }
}

# --- Run ------------------------------------------------------------------------
$results = New-Object System.Collections.Generic.List[object]
$l4score = $null
foreach ($id in $Tests) {
    $declare = $id -eq "L7"
    if ($declare) {
        $t = $defs["L4"].Clone(); $t.Name = "Intent: scheduled task while declaring system administration"
    } else { $t = $defs[$id] }
    Say "`n[$id] $($t.Name)" "Yellow"
    $f = $null
    try {
        if ($declare) { ApiPost "/api/task" '{"task":"system administration"}' | Out-Null }
        Focus-Notepad
        $before = Snapshot
        $secs = 6; if ($t.Seconds) { $secs = $t.Seconds }
        Launch $t.Cmd $secs ($id -eq "L6")
        $f = Find-Result $t.Technique $before
    } catch {
        Say "  Stopped: $($_.Exception.Message)" "Red"
    } finally {
        if ($t.Undo) { try { & $t.Undo } catch { Say "  Clean-up: $($_.Exception.Message)" "Yellow" } }
        if ($declare) { try { ApiPost "/api/task" '{"task":""}' | Out-Null } catch { Say "  Clear the declared task in the console." "Yellow" } }
    }

    $score = $null; $sev = "none"; $fid = ""
    if ($f) { $score = [math]::Round([double]$f.score, 2); $sev = $f.severity; $fid = $f.id }
    switch ($id) {
        "L4" { $l4score = $score; $pass = [bool]$f }
        "L7" {
            if ($null -eq $l4score) { $pass = $null }   # nothing to compare with: run L4 first
            else { $pass = ($null -eq $score) -or ($score -lt $l4score) }
        }
        default { $pass = [bool]$f }
    }
    $verdict = if ($null -eq $pass) { "n/a" } elseif ($pass) { "PASS" } else { "FAIL" }
    $detail = if ($f) { "$fid $sev, score $score" } else { "no finding naming $($t.Technique)" }
    if ($id -eq "L7") { if ($null -ne $l4score) { $detail += " (L4 scored $l4score)" } else { $detail += " (run L4 first to compare)" } }
    $color = if ($verdict -eq "PASS") { "Green" } elseif ($verdict -eq "FAIL") { "Red" } else { "Gray" }
    Say "  $verdict  $detail" $color
    $results.Add([pscustomobject]@{ Test = $id; Result = $verdict; Technique = $t.Technique; Finding = $detail })
}

# Close only the Notepad windows this script opened.
Get-Process -Name notepad -ErrorAction SilentlyContinue | Where-Object { $notepadsBefore -notcontains $_.Id } | Stop-Process -ErrorAction SilentlyContinue

# --- Report ---------------------------------------------------------------------
$build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
$ubr = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR
$report = Join-Path ([Environment]::GetFolderPath("Desktop")) ("palamedes-live-tests-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".md")
$lines = @("# Palamedes live tests", "", "Palamedes $($state.version) - Windows build $build.$ubr - $(Get-Date -Format 'yyyy-MM-dd HH:mm')", "",
    "| Test | Result | Technique | Finding |", "| --- | --- | --- | --- |")
foreach ($r in $results) { $lines += "| $($r.Test) | $($r.Result) | $($r.Technique) | $($r.Finding) |" }
$lines | Set-Content -Path $report -Encoding UTF8
Say "`n$(@($results | Where-Object { $_.Result -eq 'PASS' }).Count) of $($results.Count) passed. Report: $report" "Cyan"
$results | Format-Table -AutoSize
