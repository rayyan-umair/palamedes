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
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"palamedes/configs"
)

const (
	taskName       = "Palamedes"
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
	cmd := exec.CommandContext(ctx, name, args...)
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

	b := build()
	switch {
	case b >= 26100:
		cs = append(cs, Check{ID: "windows", Title: "Windows 11", State: OK, Detail: fmt.Sprintf("Build %d", b)})
	case b >= 22000:
		cs = append(cs, Check{ID: "windows", Title: "Windows 11", State: Warn, Detail: fmt.Sprintf("Build %d. Built-in Sysmon needs 24H2 (26100) or later; run Windows Update", b)})
	default:
		cs = append(cs, Check{ID: "windows", Title: "Windows 11", State: Fail, Detail: fmt.Sprintf("Build %d is not Windows 11", b)})
	}

	if svc := sysmonService(ctx); svc != "" {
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

func sysmonService(ctx context.Context) string {
	for _, name := range []string{"Sysmon64", "Sysmon"} {
		if out, err := hidden(ctx, "sc", "query", name); err == nil && strings.Contains(out, "RUNNING") {
			return name
		}
	}
	return ""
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
	info := shellExecuteInfo{mask: 0x00000040 | 0x00000400, verb: verb, file: file, parameters: params, show: 0} // NOCLOSEPROCESS | NOASYNC, SW_HIDE
	info.size = uint32(unsafe.Sizeof(info))
	if r, _, e := procShellEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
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

var userPattern = regexp.MustCompile(`^[A-Za-z0-9 ._\-]{1,64}(\\[A-Za-z0-9 ._\-]{1,64})?$`)

// ps runs a PowerShell script with values passed as environment variables
// ($env:PAL_*), so nothing a person typed can change the script.
func ps(ctx context.Context, script string, env map[string]string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, "PAL_"+k+"="+v)
	}
	cmd.Stdin = strings.NewReader("$ErrorActionPreference='Stop'\n" + script)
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

	// 1. The optional feature. A standalone Sysinternals Sysmon conflicts.
	out, err := ps(ctx, `
$s = Get-CimInstance Win32_Service | Where-Object { $_.Name -in 'Sysmon','Sysmon64' -and $_.PathName -notlike '*\Windows\System32\*' }
if ($s) { throw 'A standalone Sysmon is installed. Uninstall it first (sysmon64 -u force), then run setup again.' }
$f = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
if (-not $f) { throw 'This Windows build has no built-in Sysmon. Run Windows Update (24H2 or later) and try again.' }
if ($f.State -ne 'Enabled') { Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null; 'Turned on' } else { 'Already on' }`, nil)
	if err != nil {
		return fail(0, lastLine(out, err))
	}
	steps[0].State, steps[0].Detail = Done, lastLine(out, nil)

	// 2. The configuration, from the binary.
	cfg := filepath.Join(os.TempDir(), "palamedes-sysmon.xml")
	if err := os.WriteFile(cfg, configs.Sysmon, 0o600); err != nil {
		return fail(1, err.Error())
	}
	defer os.Remove(cfg)
	out, err = ps(ctx, `
$svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
if ($svc) { $o = & sysmon -c $env:PAL_CONFIG 2>&1 } else { $o = & sysmon -accepteula -i $env:PAL_CONFIG 2>&1 }
if ($LASTEXITCODE) { throw "sysmon returned $LASTEXITCODE" }
if ($svc) { 'Configuration updated' } else { 'Service installed' }`, map[string]string{"CONFIG": cfg})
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
$m = Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid }
if (-not $m) { Add-LocalGroupMember -Group $g -Member $sid }
$log = Get-WinEvent -ListLog $env:PAL_CHANNEL
$ace = "(A;;0x1;;;$sid)"
if ($log.SecurityDescriptor -notlike "*$ace*") { $log.SecurityDescriptor = $log.SecurityDescriptor + $ace; $log.SaveChanges() }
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
	return dst, nil
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// taskXML starts Palamedes at sign-in with no window: conhost --headless
// hosts it, so the task stays alive (and restarts on failure) while
// nothing appears on screen.
func (w Windows) taskXML(exe, logPath string) string {
	host := filepath.Join(os.Getenv("SystemRoot"), "System32", "conhost.exe")
	args := "--headless " + syscall.EscapeArg(exe) + " run --background --no-open --log " + syscall.EscapeArg(logPath)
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

func (w Windows) RegisterTask(exe, logPath string) error {
	// schtasks reads the XML as UTF-16 with a byte-order mark.
	u := utf16.Encode([]rune(strings.ReplaceAll(w.taskXML(exe, logPath), "\n", "\r\n")))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xFF, 0xFE
	for i, c := range u {
		b[2+2*i], b[3+2*i] = byte(c), byte(c>>8)
	}
	f := filepath.Join(os.TempDir(), "palamedes-task.xml")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		return err
	}
	defer os.Remove(f)
	if out, err := hidden(context.Background(), "schtasks", "/Create", "/TN", taskName, "/XML", f, "/F"); err != nil {
		return fmt.Errorf("could not register the sign-in task: %s", strings.TrimSpace(out))
	}
	return nil
}

func (Windows) RemoveTask() error {
	_, err := hidden(context.Background(), "schtasks", "/Delete", "/TN", taskName, "/F")
	return err
}

func (Windows) HasTask() bool {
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

// Stop asks the running copy to stop (it writes its checkpoint), then
// ends it if it has not stopped after 15 seconds.
func (w Windows) Stop(ctx context.Context, dataDir string) error {
	stop := filepath.Join(dataDir, StopFile)
	if err := os.WriteFile(stop, []byte("setup\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(stop)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if !w.Running() {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	_, _ = hidden(ctx, "schtasks", "/End", "/TN", taskName)
	for _, pid := range otherCopies(ctx) {
		_, _ = hidden(ctx, "taskkill", "/F", "/PID", strconv.Itoa(pid))
	}
	time.Sleep(time.Second)
	if w.Running() {
		return errors.New("the running copy of Palamedes did not stop; close it and run setup again")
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
	if w.HasTask() {
		if out, err := hidden(context.Background(), "schtasks", "/Run", "/TN", taskName); err != nil {
			return fmt.Errorf("could not start the task: %s", strings.TrimSpace(out))
		}
		return nil
	}
	cmd := exec.Command(exe, "run", "--no-open", "--log", logPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | newProcGroup}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func (Windows) SignOut() error {
	_, err := hidden(context.Background(), "shutdown", "/l")
	return err
}
