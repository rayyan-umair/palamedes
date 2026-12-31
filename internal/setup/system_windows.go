// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/setup/system_windows.go
//  Description:  The real System on Windows 11.
//                  Checks     Windows build (RtlGetVersion), the Sysmon
//                             service, whether this user can read the Sysmon
//                             log, the console port, free disk space
//                  Elevate    ShellExecuteExW with the "runas" verb: one UAC
//                             prompt for a copy of palamedes.exe that runs
//                             `setup-admin` and exits
//                  AdminSteps the steps of scripts\enable-sysmon.ps1, with the
//                             configuration embedded in the binary and the
//                             user name passed by environment, never spliced
//                             into a command line; plus a grant on the log
//                             itself, so no sign-out is needed
//                  Install    copy to %LOCALAPPDATA%\Programs\Palamedes
//                  Task       a per-user scheduled task (schtasks /XML) that
//                             starts Palamedes hidden at sign-in, in the
//                             user's desktop session, without elevation
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package setup

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"palamedes/configs"
	"palamedes/internal/platform"
)

const (
	taskName       = "Palamedes"
	runKey         = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	consoleAddr    = "127.0.0.1:7470"
	sysmonChannel  = "Microsoft-Windows-Sysmon/Operational"
	logReadersSID  = "S-1-5-32-573"
	createNoWindow = 0x08000000
	newProcGroup   = 0x00000200
	errCancelled   = 1223 // ERROR_CANCELLED: the UAC prompt was declined
)

var (
	ntdll       = syscall.NewLazyDLL("ntdll.dll")
	shell32     = syscall.NewLazyDLL("shell32.dll")
	kernel32    = syscall.NewLazyDLL("kernel32.dll")
	procVersion = ntdll.NewProc("RtlGetVersion")
	procShellEx = shell32.NewProc("ShellExecuteExW")
	procWait    = kernel32.NewProc("WaitForSingleObject")
	procExit    = kernel32.NewProc("GetExitCodeProcess")
	procFree    = kernel32.NewProc("GetDiskFreeSpaceExW")
)

// Windows is the real System.
type Windows struct{}

// NewSystem returns the Windows implementation.
func NewSystem() System { return Windows{} }

func (Windows) Simulated() bool { return false }

func (Windows) User() string {
	if d := os.Getenv("USERDOMAIN"); d != "" {
		return d + `\` + os.Getenv("USERNAME")
	}
	return os.Getenv("USERNAME")
}

func (Windows) Computer() string { return os.Getenv("COMPUTERNAME") }

// hidden runs a console tool without a window and returns its output.
func hidden(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, platform.System32(name+".exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ── Checks ───────────────────────────────────────────────────────────────────

type osVersionInfo struct {
	Size, Major, Minor, Build, Platform uint32
	CSD                                 [128]uint16
}

func build() uint32 {
	v := osVersionInfo{}
	v.Size = uint32(unsafe.Sizeof(v))
	procVersion.Call(uintptr(unsafe.Pointer(&v)))
	return v.Build
}

func (w Windows) Checks(ctx context.Context, st State) []Check {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var cs []Check

	out, _ := hidden(ctx, "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "/v", "UBR")
	cs = append(cs, windowsCheck(build(), revision(out)))

	if svc, _ := platform.SysmonService(); svc != "" {
		cs = append(cs, Check{ID: "sysmon", Title: "Sysmon sensor", State: OK, Detail: "The " + svc + " service is running"})
	} else {
		cs = append(cs, Check{ID: "sysmon", Title: "Sysmon sensor", State: Fail, Detail: "Sysmon is not running. Setup turns on the version built into Windows", Fix: FixAdmin})
	}

	user := w.User()
	_, readErr := hidden(ctx, "wevtutil", "qe", sysmonChannel, "/c:1", "/rd:true", "/f:text")
	groups, _ := hidden(ctx, "whoami", "/groups")
	switch {
	case readErr == nil:
		cs = append(cs, Check{ID: "logaccess", Title: "Permission to read the Sysmon log", State: OK, Detail: user + " can read it"})
	case strings.Contains(groups, logReadersSID):
		cs = append(cs, Check{ID: "logaccess", Title: "Permission to read the Sysmon log", State: Warn, Detail: "Allowed, but the log is not readable yet; it appears once Sysmon is running", Fix: FixAdmin})
	case strings.EqualFold(st.GroupAdded, user):
		cs = append(cs, Check{ID: "logaccess", Title: "Permission to read the Sysmon log", State: Warn, Detail: user + " was added to Event Log Readers. Sign out and back in once for it to apply", Fix: FixSignOut})
	default:
		cs = append(cs, Check{ID: "logaccess", Title: "Permission to read the Sysmon log", State: Fail, Detail: user + " is not in Event Log Readers", Fix: FixAdmin})
	}

	if w.Running() {
		cs = append(cs, Check{ID: "port", Title: "Console address " + consoleAddr, State: Info, Detail: "Palamedes is already running there; setup restarts it with the new settings"})
	} else if ln, err := net.Listen("tcp", consoleAddr); err == nil {
		ln.Close()
		cs = append(cs, Check{ID: "port", Title: "Console address " + consoleAddr, State: OK, Detail: "Free"})
	} else {
		cs = append(cs, Check{ID: "port", Title: "Console address " + consoleAddr, State: Fail, Detail: "Another program is using it"})
	}

	dir := os.Getenv("LOCALAPPDATA")
	if free, err := diskFree(dir); err == nil {
		gb := float64(free) / (1 << 30)
		state, detail := OK, fmt.Sprintf("%.1f GB free", gb)
		if free < 1<<30 {
			state, detail = Warn, fmt.Sprintf("Only %.1f GB free; Palamedes keeps up to about 200 MB of evidence", gb)
		}
		cs = append(cs, Check{ID: "disk", Title: "Disk space", State: state, Detail: detail})
	}
	return cs
}

func diskFree(dir string) (uint64, error) {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	if r, _, e := procFree.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)), 0, 0); r == 0 {
		return 0, e
	}
	return free, nil
}

// ── Elevation ────────────────────────────────────────────────────────────────

type shellExecuteInfo struct {
	size         uint32
	mask         uint32
	hwnd         uintptr
	verb         *uint16
	file         *uint16
	parameters   *uint16
	directory    *uint16
	show         int32
	instApp      uintptr
	idList       uintptr
	class        *uint16
	keyClass     uintptr
	hotKey       uint32
	iconOrMonitr uintptr
	process      syscall.Handle
}

// ErrDeclined is returned when the person declines the Windows prompt.
var ErrDeclined = errors.New("the administrator prompt was declined; nothing was changed")

func (Windows) Elevate(ctx context.Context, args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(quoted, " "))
	// SEE_MASK_NOCLOSEPROCESS (keep a handle to wait on) | SEE_MASK_NOASYNC
	// (finish before returning: this thread has no message loop); SW_HIDE.
	info := shellExecuteInfo{mask: 0x00000040 | 0x00000100, verb: verb, file: file, parameters: params, show: 0}
	info.size = uint32(unsafe.Sizeof(info))
	// The shell may use COM on the calling thread: keep the call on one thread.
	runtime.LockOSThread()
	r, _, e := procShellEx.Call(uintptr(unsafe.Pointer(&info)))
	runtime.UnlockOSThread()
	if r == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == errCancelled {
			return ErrDeclined
		}
		return fmt.Errorf("could not start the administrator step: %w", e)
	}
	defer syscall.CloseHandle(info.process)
	done := make(chan struct{})
	go func() { procWait.Call(uintptr(info.process), syscall.INFINITE); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	var code uint32
	procExit.Call(uintptr(info.process), uintptr(unsafe.Pointer(&code)))
	if code != 0 {
		return fmt.Errorf("the administrator step stopped with code %d", code)
	}
	return nil
}

// ── Administrator steps (run elevated) ───────────────────────────────────────

// userPattern accepts DOMAIN\name or name in any script (Windows allows
// accented and non-Latin account names). The name reaches PowerShell only
// through an environment variable; this check is a second guard.
var userPattern = regexp.MustCompile(`^[\p{L}\p{N} ._\-]{1,64}(\\[\p{L}\p{N} ._\-]{1,64})?$`)

// ps runs a PowerShell script with values passed as environment variables
// ($env:PAL_*), so nothing a person typed can change the script.
//
// The whole script is one -Command argument. It is never written to a file:
// this also runs as administrator, and a file in the user's Temp folder
// could be replaced between being written and being run. For the same reason
// PowerShell is started by its full path and loads modules from Windows
// only, not from the user's Documents folder. Given this way the script is
// parsed whole: a throw stops it with exit code 1, and return ends it.
func ps(ctx context.Context, script string, env map[string]string) (string, error) {
	// The catch prints only the error's message, so the wizard shows one
	// readable line rather than PowerShell's multi-line error record.
	body := "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\ntry {\n" + strings.Trim(script, "\n") +
		"\n} catch {\n  Write-Output $_.Exception.Message\n  exit 1\n}\n"
	cmd := exec.CommandContext(ctx, platform.System32(`WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", body)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	cmd.Env = append(os.Environ(),
		"PSModulePath="+platform.System32(`WindowsPowerShell\v1.0\Modules`),
		"PAL_SYSTEM32="+platform.System32(""))
	for k, v := range env {
		cmd.Env = append(cmd.Env, "PAL_"+k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (Windows) AdminSteps(ctx context.Context, user string) []Step {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	steps := []Step{
		{ID: "feature", Title: "Turn on built-in Sysmon", State: Pending},
		{ID: "config", Title: "Install Palamedes' Sysmon configuration", State: Pending},
		{ID: "group", Title: "Let " + user + " read the Sysmon log", State: Pending},
	}
	fail := func(i int, detail string) []Step {
		steps[i].State, steps[i].Detail = Failed, detail
		for j := i + 1; j < len(steps); j++ {
			steps[j].State = Skipped
		}
		return steps
	}
	if !userPattern.MatchString(user) {
		return fail(0, "unexpected user name")
	}

	// 1. The optional feature. A standalone Sysinternals Sysmon conflicts
	// with it, and is what a Sysmon service is when the feature is off.
	out, err := ps(ctx, `
$f = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
if (-not $f) { throw 'This Windows build has no built-in Sysmon. Install every update in Windows Update (24H2 or 25H2 from March 2026 or later), restart, and try again.' }
if ($f.State -eq 'Enabled') { 'Already on'; return }
if (Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue) { throw 'A standalone Sysmon is installed. Uninstall it first (sysmon64 -u force), then run setup again.' }
$r = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart
if ($r.RestartNeeded) { 'Turned on (Windows asks for a restart)' } else { 'Turned on' }`, nil)
	if err != nil {
		return fail(0, lastLine(out, err))
	}
	steps[0].State, steps[0].Detail = Done, lastLine(out, nil)

	// 2. The configuration, from the binary, by way of a new folder that
	// only administrators can write to.
	tmp, err := os.MkdirTemp(filepath.VolumeName(platform.System32(""))+`\Program Files`, "palamedes-setup-")
	if err != nil {
		return fail(1, err.Error())
	}
	defer os.RemoveAll(tmp)
	cfg := filepath.Join(tmp, "sysmon-palamedes.xml")
	if err := os.WriteFile(cfg, configs.Sysmon, 0o600); err != nil {
		return fail(1, err.Error())
	}
	// sysmon writes to stderr as well; with ErrorActionPreference Stop that
	// would throw on its first line, so the call itself runs with Continue.
	// Microsoft documents "sysmon -i <config>" for the built-in version; the
	// standalone one also wants -accepteula. Whether it worked is decided by
	// the service: it must be running.
	out, err = ps(ctx, `
$exe = @("$env:PAL_SYSTEM32\Sysmon.exe", "$env:PAL_SYSTEM32\Sysmon\Sysmon.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { throw 'Sysmon is turned on but Windows must restart before it can start. Restart Windows, then run setup again.' }
function Run { $ErrorActionPreference = 'Continue'; $script:said = (& $exe @args 2>&1 | Out-String).Trim(); $script:code = $LASTEXITCODE }
function Service { Get-Service -Name Sysmon, Sysmon64 -ErrorAction SilentlyContinue | Sort-Object { $_.Status -ne 'Running' } | Select-Object -First 1 }
$had = Service
if ($had) {
  if ($had.Status -ne 'Running') { Start-Service -Name $had.Name }
  Run -c $env:PAL_CONFIG
} else {
  Run -accepteula -i $env:PAL_CONFIG
  if ($code -or -not (Service)) { Run -i $env:PAL_CONFIG }
}
$last = ($said -split "\r?\n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
if ($had -and $code) { throw "sysmon stopped with code $code. $last" }
for ($i = 0; $i -lt 40 -and (-not ($now = Service) -or $now.Status -ne 'Running'); $i++) { Start-Sleep -Milliseconds 500 }
if (-not $now -or $now.Status -ne 'Running') { throw "The Sysmon service did not start (code $code). $last" }
if ($had) { 'Configuration updated' } else { 'Service installed and running' }`, map[string]string{"CONFIG": cfg})
	if err != nil {
		return fail(1, lastLine(out, err))
	}
	steps[1].State, steps[1].Detail = Done, lastLine(out, nil)

	// 3. Read access. Event Log Readers (found by its well-known SID, so it
	// works in any language) is the standard, lasting grant, but a group
	// joins the user's token only at the next sign-in. So the user's own SID
	// is also added to the channel's access list, which applies at once:
	// no sign-out needed.
	out, err = ps(ctx, `
$sid = (New-Object System.Security.Principal.NTAccount($env:PAL_USER)).Translate([System.Security.Principal.SecurityIdentifier]).Value
$g = Get-LocalGroup -SID '`+logReadersSID+`'
# Add and accept "already a member": listing the members first fails on
# computers where a deleted account is still in the group.
$m = $false
try { Add-LocalGroupMember -Group $g -Member $sid } catch { if ($_.FullyQualifiedErrorId -like 'MemberExists*') { $m = $true } else { throw } }
# The log's settings are read directly. Get-WinEvent -ListLog also asks for
# its size and age, which fails (error 4201) until Windows has started the
# log, and that can be a while after Sysmon was installed.
$ace = "(A;;0x1;;;$sid)"
for ($i = 0; ; $i++) {
  try {
    $log = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $env:PAL_CHANNEL
    $sd = $log.SecurityDescriptor
    if (-not $sd.Contains($ace)) {
      # Insert into the DACL, right after its header ("D:" and any flags), so
      # an SACL ("S:...") after it is never extended by mistake.
      if ($sd -match 'D:[A-Z]*') { $sd = $sd -replace '(D:[A-Z]*)', ('$1' + $ace) } else { $sd = $sd + 'D:' + $ace }
      $log.SecurityDescriptor = $sd
      $log.SaveChanges()
    }
    break
  } catch {
    if ($i -ge 15) { throw "Sysmon is installed, but Windows must restart before its log works. Restart Windows (Restart, not Shut down), then open setup again. ($($_.Exception.Message))" }
  }
  Start-Sleep -Seconds 1
}
# Done only when the log really answers.
for ($i = 0; ; $i++) {
  $null = & "$env:PAL_SYSTEM32\wevtutil.exe" gli $env:PAL_CHANNEL
  if ($LASTEXITCODE -eq 0) { break }
  if ($i -ge 20) { throw 'Sysmon is installed, but Windows must restart before its log works. Restart Windows, then open setup again.' }
  Start-Sleep -Seconds 1
}
if ($m) { 'Already allowed' } else { 'Allowed, from now on' }`, map[string]string{"USER": user, "CHANNEL": sysmonChannel})
	if err != nil {
		return fail(2, lastLine(out, err))
	}
	steps[2].State, steps[2].Detail = Done, lastLine(out, nil)
	return steps
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" && err != nil {
		return err.Error()
	}
	return last
}

// ── Install, task, start and stop ────────────────────────────────────────────

func (Windows) InstallDir() string {
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "Palamedes")
}

func (Windows) Install(dir string) (string, error) {
	src, err := os.Executable()
	if err != nil {
		return "", err
	}
	dst := filepath.Join(dir, "palamedes.exe")
	if same, _ := filepath.Abs(src); strings.EqualFold(same, dst) {
		return dst, nil // already running the installed copy
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	// Rename over the old copy; if it is locked (still exiting), retry briefly.
	for i := 0; ; i++ {
		if err = os.Rename(tmp, dst); err == nil || i == 20 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("could not replace %s (is it still running?): %w", dst, err)
	}
	shortcuts(dst) // best effort: the install works without them
	return dst, nil
}

// shortcuts puts Palamedes in the Start menu: "Palamedes" opens the console
// (starting it first if needed) and "Palamedes Setup" opens the wizard.
func shortcuts(exe string) {
	_, _ = ps(context.Background(), `
$dir = Join-Path ([Environment]::GetFolderPath('Programs')) 'Palamedes'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$sh = New-Object -ComObject WScript.Shell
foreach ($s in @(@('Palamedes', 'open', 'Open the Palamedes console'), @('Palamedes Setup', 'setup', 'Change how Palamedes is set up'))) {
  $l = $sh.CreateShortcut((Join-Path $dir ($s[0] + '.lnk')))
  $l.TargetPath = $env:PAL_EXE
  $l.Arguments = $s[1]
  $l.Description = $s[2]
  $l.WorkingDirectory = Split-Path $env:PAL_EXE
  $l.WindowStyle = 7
  $l.Save()
}`, map[string]string{"EXE": exe})
}

// command is how Palamedes is started hidden at sign-in.
func (Windows) command(exe, logPath string) (host, args string) {
	return platform.System32("conhost.exe"),
		"--headless " + syscall.EscapeArg(exe) + " run --background --no-open --log " + syscall.EscapeArg(logPath)
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// taskXML starts Palamedes at sign-in with no window: conhost --headless
// hosts it, so the task stays alive (and restarts on failure) while
// nothing appears on screen.
func (w Windows) taskXML(exe, logPath string) string {
	host, args := w.command(exe, logPath)
	user := xmlEscape(w.User())
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Rayyan Umair</Author>
    <Description>Palamedes intent-aware endpoint layer: starts hidden at sign-in. Remove from Palamedes setup.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>` + user + `</UserId><Delay>PT30S</Delay></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>` + user + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>` + xmlEscape(host) + `</Command><Arguments>` + xmlEscape(args) + `</Arguments></Exec>
  </Actions>
</Task>
`
}

// RegisterTask makes Palamedes start at sign-in. A scheduled task is the
// better way (Windows restarts it if it stops); where a standard user may
// not create one, the user's own Run key starts the same command.
func (w Windows) RegisterTask(exe, logPath string) error {
	// schtasks reads the XML as UTF-16 with a byte-order mark.
	u := utf16.Encode([]rune(strings.ReplaceAll(w.taskXML(exe, logPath), "\n", "\r\n")))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xFF, 0xFE
	for i, c := range u {
		b[2+2*i], b[3+2*i] = byte(c), byte(c>>8)
	}
	f, err := os.CreateTemp("", "palamedes-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	ctx := context.Background()
	out, err := hidden(ctx, "schtasks", "/Create", "/TN", taskName, "/XML", f.Name(), "/F")
	if err == nil {
		_, _ = hidden(ctx, "reg", "delete", runKey, "/v", taskName, "/f") // never both
		return nil
	}
	host, args := w.command(exe, logPath)
	line := syscall.EscapeArg(host) + " " + args
	if _, rerr := hidden(ctx, "reg", "add", runKey, "/v", taskName, "/t", "REG_SZ", "/d", line, "/f"); rerr != nil {
		return fmt.Errorf("could not register the start at sign-in: %s", strings.TrimSpace(out))
	}
	return nil
}

func (w Windows) RemoveTask() error {
	ctx := context.Background()
	_, _ = hidden(ctx, "schtasks", "/Delete", "/TN", taskName, "/F")
	_, _ = hidden(ctx, "reg", "delete", runKey, "/v", taskName, "/f")
	if w.HasTask() {
		return errors.New("could not remove the start at sign-in: delete the task named Palamedes in Task Scheduler")
	}
	return nil
}

// HasTask reports whether Palamedes starts at sign-in, either way.
func (Windows) HasTask() bool {
	if hasScheduledTask() {
		return true
	}
	_, err := hidden(context.Background(), "reg", "query", runKey, "/v", taskName)
	return err == nil
}

func hasScheduledTask() bool {
	_, err := hidden(context.Background(), "schtasks", "/Query", "/TN", taskName)
	return err == nil
}

// Running reports whether a Palamedes console answers on its address.
func (Windows) Running() bool {
	c, err := net.DialTimeout("tcp", consoleAddr, 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Stop asks the running copy to stop (it writes its checkpoint), waits
// until its process is gone, and ends it if that takes too long. Waiting
// for the process, not only for its address, matters: until it has exited,
// its file cannot be replaced and its task cannot be started again.
func (w Windows) Stop(ctx context.Context, dataDir string) error {
	stop := filepath.Join(dataDir, StopFile)
	if err := os.WriteFile(stop, []byte("setup\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(stop)
	var silent time.Time // since when its address has been free
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if w.Running() {
			silent = time.Time{}
		} else {
			if len(otherCopies(ctx)) == 0 {
				time.Sleep(300 * time.Millisecond) // its console host and task end just after it
				return nil
			}
			if silent.IsZero() {
				silent = time.Now()
			} else if time.Since(silent) > 8*time.Second {
				return nil // stopped; what is left is another command, such as a report
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	_, _ = hidden(ctx, "schtasks", "/End", "/TN", taskName)
	for _, pid := range otherCopies(ctx) {
		_, _ = hidden(ctx, "taskkill", "/F", "/PID", strconv.Itoa(pid))
	}
	time.Sleep(time.Second)
	if w.Running() {
		return errors.New("the running copy of Palamedes did not stop. If it was started as administrator, close it there (Ctrl+C) and try again")
	}
	return nil
}

// otherCopies lists palamedes.exe processes other than this one.
func otherCopies(ctx context.Context) []int {
	out, err := hidden(ctx, "tasklist", "/FI", "IMAGENAME eq palamedes.exe", "/FO", "CSV", "/NH")
	if err != nil {
		return nil
	}
	rows, _ := csv.NewReader(strings.NewReader(out)).ReadAll()
	var pids []int
	for _, r := range rows {
		if len(r) > 1 {
			if pid, err := strconv.Atoi(r[1]); err == nil && pid != os.Getpid() {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

// Start runs Palamedes now: through the task when there is one, so
// Windows manages it; otherwise directly, with no window.
func (w Windows) Start(exe, logPath string) error {
	if hasScheduledTask() {
		// Task Scheduler ignores a start while it still counts the previous
		// run as active, and says nothing: ask again if nothing happens.
		for try := 0; try < 3; try++ {
			if out, err := hidden(context.Background(), "schtasks", "/Run", "/TN", taskName); err != nil {
				return fmt.Errorf("could not start the task: %s", strings.TrimSpace(out))
			}
			for i := 0; i < 20; i++ {
				if w.Running() {
					return nil
				}
				time.Sleep(400 * time.Millisecond)
			}
		}
		return nil // the caller waits for the console link and reports
	}
	cmd := exec.Command(exe, "run", "--no-open", "--log", logPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | newProcGroup}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// Uninstall removes the shortcuts and the installed copy. When that copy is
// the one running this, Windows does not let its file be deleted, only
// moved: it goes to the Temp folder, which left names.
func (w Windows) Uninstall() (left string, err error) {
	if dir := os.Getenv("APPDATA"); dir != "" {
		_ = os.RemoveAll(filepath.Join(dir, `Microsoft\Windows\Start Menu\Programs\Palamedes`))
	}
	dir := w.InstallDir()
	if self, err := os.Executable(); err == nil && strings.EqualFold(filepath.Dir(self), dir) {
		left = filepath.Join(os.TempDir(), fmt.Sprintf("palamedes-removed-%d.exe", os.Getpid()))
		if err := os.Rename(self, left); err != nil {
			return "", err
		}
	}
	return left, os.RemoveAll(dir)
}

func (Windows) SignOut() error {
	_, err := hidden(context.Background(), "shutdown", "/l")
	return err
}
