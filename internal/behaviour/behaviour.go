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
var executableExt = []string{".exe", ".dll", ".scr", ".hta", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".lnk", ".msi"}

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
		case DiscoveryTools[n]:
			return Behaviour{Discovery, fmt.Sprintf("%s ran (system or network discovery)", n)}
		case Installers[n] || strings.Contains(n, "setup") || strings.Contains(n, "install"):
			return Behaviour{Install, fmt.Sprintf("an installer ran (%s)", n)}
		case ScriptHosts[n]:
			return Behaviour{ScriptExec, fmt.Sprintf("%s started %s", nameOr(e.ParentName()), n)}
		}
		return Behaviour{ProcessExec, fmt.Sprintf("%s started %s", nameOr(e.ParentName()), n)}

	case event.ProcessOpen:
		if event.ExeName(e.TargetImage) == "lsass.exe" {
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
		cls := baseline.PathClass(e.Path)
		if (cls == "temp" || cls == "downloads" || cls == "appdata") && hasExt(p, executableExt) {
			return Behaviour{FileDrop, fmt.Sprintf("%s wrote an executable file to %s", n, cls)}
		}
	case event.Registry:
		p := strings.ToLower(e.Path)
		switch {
		case strings.Contains(p, `\currentversion\run`):
			return Behaviour{Persistence, fmt.Sprintf("%s added a program that starts at sign-in", n)}
		case strings.Contains(p, `\system\currentcontrolset\services\`):
			return Behaviour{Persistence, fmt.Sprintf("%s changed a Windows service", n)}
		case strings.Contains(p, `\windows defender\`):
			return Behaviour{DefenseEvasion, fmt.Sprintf("%s changed Microsoft Defender settings", n)}
		}
	case event.Network:
		return Behaviour{NetworkOut, fmt.Sprintf("%s connected to %s:%d", n, e.Destination(), e.DestPort)}
	}
	return Behaviour{}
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
