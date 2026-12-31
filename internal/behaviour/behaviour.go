// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/behaviour/behaviour.go
//  Description:  The behaviour side of Intent-Behaviour Divergence. Raw events
//                are classified into a small set of behaviour classes (script
//                execution, outbound connection, credential access,
//                persistence, ...) with a one-line summary a person can read.
//                The program lists used here are shared with the conventional
//                detections so both engines agree on what a script host is.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package behaviour classifies raw events into behaviour classes.
package behaviour

import (
	"fmt"
	"strconv"
	"strings"

	"palamedes/internal/baseline"
	"palamedes/internal/event"
)

// Class is a kind of machine behaviour.
type Class string

// Behaviour classes, from most to least specific.
const (
	CredentialAccess Class = "credential_access"
	DefenseEvasion   Class = "defense_evasion"
	Persistence      Class = "persistence"
	ScriptExec       Class = "script_exec"
	Discovery        Class = "discovery"
	Install          Class = "install"
	FileDrop         Class = "file_drop"
	NetworkOut       Class = "network_out"
	ProcessExec      Class = "process_exec"
	None             Class = "" // not a behaviour worth scoring
)

// Behaviour is a classified event.
type Behaviour struct {
	Class   Class  `json:"class"`
	Summary string `json:"summary"`
}

// ScriptHosts are interpreters and signed binaries commonly abused to run code.
var ScriptHosts = set("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
	"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
	"msbuild.exe", "installutil.exe", "forfiles.exe", "hh.exe")

// RunsAnything are Windows programs that act on somebody else's behalf: what
// they do says nothing about Windows and everything about who started them.
var RunsAnything = set("powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe",
	"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "ftp.exe",
	"msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "wmic.exe", "reg.exe", "msxsl.exe",
	"cmstp.exe", "odbcconf.exe", "forfiles.exe", "hh.exe", "python.exe", "node.exe")

// UserLaunchers are applications that open untrusted content: documents,
// web pages, mail. A script host started by one of these is the classic
// "opened a file and something ran" pattern (MITRE ATT&CK T1204).
var UserLaunchers = set("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "olk.exe",
	"acrord32.exe", "acrobat.exe", "sumatrapdf.exe", "onenote.exe",
	"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "teams.exe", "ms-teams.exe")

// DiscoveryTools are programs used to learn about the host and network.
var DiscoveryTools = set("whoami.exe", "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe",
	"ipconfig.exe", "tasklist.exe", "quser.exe", "netstat.exe", "arp.exe", "route.exe",
	"hostname.exe", "nslookup.exe", "query.exe")

// Installers are programs that legitimately add services and autoruns.
var Installers = set("msiexec.exe", "setup.exe", "install.exe", "winget.exe",
	"appinstaller.exe", "trustedinstaller.exe", "tiworker.exe", "msiexec")

// SystemRoots are processes at the top of most Windows process trees.
var SystemRoots = set("system", "smss.exe", "wininit.exe", "services.exe", "svchost.exe",
	"explorer.exe", "userinit.exe", "winlogon.exe", "sihost.exe", "taskhostw.exe", "")

// executableExt are file types that can run code.
// (Shortcuts are not in it: Explorer writes one for every document opened.
// One placed in a Startup folder counts as persistence below.)
var executableExt = []string{".exe", ".dll", ".scr", ".hta", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".msi"}

// credentialFiles are file names of credential stores.
var credentialFiles = []string{`\login data`, `\cookies`, `key4.db`, `logins.json`, `\local state`, `\credentials\`, `\vault\`}

// Classify returns the behaviour an event represents.
func Classify(e event.Event) Behaviour {
	n := e.Name()
	cmd := strings.ToLower(e.CommandLine)
	switch e.Kind {
	case event.ProcessStart:
		switch {
		case isEvasion(n, cmd):
			return Behaviour{DefenseEvasion, fmt.Sprintf("%s tampered with security logging or protection", n)}
		case n == "schtasks.exe" && strings.Contains(cmd, "/create"):
			return Behaviour{Persistence, "a scheduled task was created"}
		case n == "sc.exe" && strings.Contains(cmd, "create"):
			return Behaviour{Persistence, "a Windows service was created"}
		case n == "rundll32.exe" && strings.Contains(cmd, "minidump"):
			return Behaviour{CredentialAccess, "rundll32 asked for a memory dump of a process"}
		case OpensLink(n, cmd):
			return Behaviour{ProcessExec, fmt.Sprintf("%s opened a link", nameOr(e.ParentName()))}
		case DiscoveryTools[n]:
			return Behaviour{Discovery, fmt.Sprintf("%s ran (system or network discovery)", n)}
		case Installers[n] || strings.Contains(n, "setup") || strings.Contains(n, "install"):
			return Behaviour{Install, fmt.Sprintf("an installer ran (%s)", n)}
		case ScriptHosts[n]:
			return Behaviour{ScriptExec, fmt.Sprintf("%s started %s", nameOr(e.ParentName()), n)}
		}
		return Behaviour{ProcessExec, fmt.Sprintf("%s started %s", nameOr(e.ParentName()), n)}

	case event.ProcessOpen:
		if ReadsLsass(e) {
			return Behaviour{CredentialAccess, fmt.Sprintf("%s opened lsass.exe, the process that holds sign-in credentials", n)}
		}
	case event.FileRead:
		p := strings.ToLower(e.Path)
		for _, c := range credentialFiles {
			if strings.Contains(p, c) {
				return Behaviour{CredentialAccess, fmt.Sprintf("%s read a saved-credential store", n)}
			}
		}
	case event.FileCreate:
		p := strings.ToLower(e.Path)
		if strings.Contains(p, `\startup\`) {
			return Behaviour{Persistence, fmt.Sprintf("%s placed a file in a Startup folder", n)}
		}
		if strings.Contains(p, `\__psscriptpolicytest_`) && (n == "powershell.exe" || n == "pwsh.exe") {
			return Behaviour{} // PowerShell's own check of the execution policy, at every start
		}
		cls := baseline.PathClass(e.Path)
		if (cls == "temp" || cls == "downloads" || cls == "appdata") && hasExt(p, executableExt) {
			return Behaviour{FileDrop, fmt.Sprintf("%s wrote an executable file to %s", n, cls)}
		}
	case event.Registry:
		p := strings.ToLower(e.Path)
		switch {
		case IsAutorun(e.Path):
			return Behaviour{Persistence, fmt.Sprintf("%s added a program that starts at sign-in", n)}
		case strings.Contains(p, `\services\`) && disablesSecurityService(p, e.Value):
			return Behaviour{DefenseEvasion, fmt.Sprintf("%s disabled a security service", n)}
		case strings.Contains(p, `\services\`) && (strings.HasSuffix(p, `\imagepath`) || strings.HasSuffix(p, `\servicedll`) || strings.HasSuffix(p, `\failurecommand`)):
			// Only the values that decide what a service runs. The rest of
			// the key is Windows' scratch space (time sync, network leases,
			// per-program activity) and changes many times a minute.
			return Behaviour{Persistence, fmt.Sprintf("%s changed what a Windows service runs", n)}
		case strings.Contains(p, `\windows defender\`) && weakensDefender(p, e.Value):
			return Behaviour{DefenseEvasion, fmt.Sprintf("%s weakened Microsoft Defender's settings", n)}
		}
	case event.Network:
		return Behaviour{NetworkOut, fmt.Sprintf("%s connected to %s:%d", n, e.Destination(), e.DestPort)}
	}
	return Behaviour{}
}

// IsAutorun reports whether a registry path is a value under a Run key: a
// program that starts at sign-in. The key itself, and neighbours such as
// RunNotification, are not.
func IsAutorun(path string) bool {
	p := strings.ToLower(path)
	for _, k := range []string{`\currentversion\run\`, `\currentversion\runonce\`, `\currentversion\runonceex\`,
		`\currentversion\runservices\`, `\policies\explorer\run\`} {
		if i := strings.Index(p, k); i >= 0 && len(p) > i+len(k) {
			return true
		}
	}
	return false
}

// securityServices are services whose being disabled is an attack step.
var securityServices = []string{`\services\windefend\`, `\services\sysmon\`, `\services\sysmon64\`, `\services\sysmondrv\`,
	`\services\sense\`, `\services\wscsvc\`, `\services\eventlog\`, `\services\mpssvc\`, `\services\securityhealthservice\`}

// disablesSecurityService: Start set to 4 (disabled) on one of them.
func disablesSecurityService(p, value string) bool {
	if !strings.HasSuffix(p, `\start`) || !dwordIs(value, 4) {
		return false
	}
	for _, s := range securityServices {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

// weakensDefender: a Disable… switch turned on, or an exclusion added.
// Defender keeps its own bookkeeping under the same key; that is not it.
func weakensDefender(p, value string) bool {
	if strings.Contains(p, `\exclusions\`) {
		return true
	}
	return strings.HasPrefix(p[strings.LastIndexByte(p, '\\')+1:], "disable") && !dwordIs(value, 0)
}

// dwordIs reads Sysmon's rendering of a DWORD: "DWORD (0x00000004)".
func dwordIs(value string, want uint64) bool {
	v := strings.ToLower(value)
	i := strings.Index(v, "(0x")
	if i < 0 {
		return false
	}
	v = v[i+3:]
	if j := strings.IndexByte(v, ')'); j >= 0 {
		v = v[:j]
	}
	n, err := strconv.ParseUint(v, 16, 64)
	return err == nil && n == want
}

// ReadsLsass reports whether e is a handle on LSASS that could be used to
// steal credentials: one with rights to read or change its memory (asking
// for its name or exit code is not), by a program not known to need them.
func ReadsLsass(e event.Event) bool {
	if e.Kind != event.ProcessOpen || event.ExeName(e.TargetImage) != "lsass.exe" {
		return false
	}
	// CREATE_THREAD, VM_OPERATION, VM_READ, VM_WRITE, DUP_HANDLE. An access
	// mask that cannot be read counts as dangerous.
	const dangerous = 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040
	acc, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(e.Access), "0x"), 16, 32)
	return (err != nil || acc&dangerous != 0) && !trustedLsassReader(e)
}

// trustedLsassReader lists programs that read LSASS as part of their work
// (Windows itself, Defender, error reporting, VMware Tools). The name counts
// only from a folder an ordinary user cannot write to.
func trustedLsassReader(e event.Event) bool {
	if strings.Contains(e.Image, `\`) && !event.Protected(e.Image) {
		return false
	}
	switch e.Name() {
	case "msmpeng.exe", "mssense.exe", "wininit.exe", "csrss.exe", "services.exe", "svchost.exe",
		"wmiprvse.exe", "taskmgr.exe", "werfault.exe", "lsm.exe", "vmtoolsd.exe", "system":
		return true
	}
	return false
}

// OpensLink reports whether a command is Windows' way of opening a web link
// in the default browser (many programs use it), and nothing more.
func OpensLink(name, cmd string) bool {
	if name != "rundll32.exe" {
		return false
	}
	_, arg, ok := strings.Cut(strings.ToLower(cmd), "url.dll,fileprotocolhandler")
	arg = strings.Trim(arg, `" `)
	return ok && (strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "http://")) && !strings.ContainsAny(arg, " \t")
}

func isEvasion(n, cmd string) bool {
	switch {
	case n == "wevtutil.exe" && (strings.Contains(cmd, " cl ") || strings.HasSuffix(cmd, " cl") || strings.Contains(cmd, "clear-log")):
		return true
	case (n == "powershell.exe" || n == "pwsh.exe") && (strings.Contains(cmd, "set-mppreference") && strings.Contains(cmd, "disable") || strings.Contains(cmd, "clear-eventlog")):
		return true
	case strings.HasPrefix(n, "sysmon") && strings.Contains(cmd, " -u"):
		return true
	case n == "vssadmin.exe" && strings.Contains(cmd, "delete"):
		return true
	case n == "netsh.exe" && strings.Contains(cmd, "state off"):
		return true
	case n == "sc.exe" && strings.Contains(cmd, "stop") && (strings.Contains(cmd, "sysmon") || strings.Contains(cmd, "windefend")):
		return true
	}
	return false
}

// UserFacingOrigin returns the first process in an ancestry chain (root
// first) that is not a system root: the program the activity "came from".
func UserFacingOrigin(chain []string) string {
	for _, n := range chain {
		if !SystemRoots[n] {
			return n
		}
	}
	if len(chain) > 0 {
		return chain[len(chain)-1]
	}
	return ""
}

func hasExt(p string, exts []string) bool {
	for _, x := range exts {
		if strings.HasSuffix(p, x) {
			return true
		}
	}
	return false
}

func nameOr(s string) string {
	if s == "" {
		return "a process"
	}
	return s
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}
