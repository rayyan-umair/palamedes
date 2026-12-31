// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/detect/detect.go
//  Description:  Conventional, deterministic detections, each mapped to a
//                MITRE ATT&CK technique. These are the "known-bad pattern"
//                half of the Security Engine. Every rule is marked intrinsic
//                or contextual:
//
//                  intrinsic   bad whatever the user is doing (dumping lsass,
//                              clearing event logs); never damped by intent.
//                  contextual  normal for some work and alarming for other
//                              work (discovery commands, scheduled tasks); the
//                              Security Engine damps these when intent
//                              explains them. That is Palamedes' thesis.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package detect implements deterministic, ATT&CK-mapped detection rules.
package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	b "palamedes/internal/behaviour"
	"palamedes/internal/event"
)

// Detection is one rule match.
type Detection struct {
	Rule      string  `json:"rule"`      // e.g. "PAL-D001"
	Name      string  `json:"name"`      // short title
	Technique string  `json:"technique"` // ATT&CK id, e.g. "T1059.001"
	Tactic    string  `json:"tactic"`    // ATT&CK tactic
	Severity  float64 `json:"severity"`  // 0 … 1
	Intrinsic bool    `json:"intrinsic"` // see the file header
	Reason    string  `json:"reason"`    // what matched, in plain words
}

// Rule describes a detection for documentation and the dashboard.
type Rule struct {
	ID, Name, Technique, Tactic string
	Severity                    float64
	Intrinsic                   bool
}

// Rules is the catalogue, in ID order.
var Rules = []Rule{
	{"PAL-D001", "Encoded PowerShell command", "T1059.001", "Execution", .65, false},
	{"PAL-D002", "Document, browser or mail app started a script host", "T1204.002", "Execution", .75, false},
	{"PAL-D003", "Signed binary used to run remote or inline script", "T1218", "Defense Evasion", .70, true},
	{"PAL-D004", "Tool downloaded with a built-in utility", "T1105", "Command and Control", .60, false},
	{"PAL-D005", "Credential memory access (LSASS)", "T1003.001", "Credential Access", .95, true},
	{"PAL-D006", "Browser credential store read by another program", "T1555.003", "Credential Access", .85, true},
	{"PAL-D007", "Run key persistence", "T1547.001", "Persistence", .65, false},
	{"PAL-D008", "Scheduled task created", "T1053.005", "Persistence", .55, false},
	{"PAL-D009", "Security tooling disabled or uninstalled", "T1562.001", "Defense Evasion", .85, true},
	{"PAL-D010", "Event log cleared", "T1070.001", "Defense Evasion", .90, true},
	{"PAL-D011", "Burst of discovery commands", "T1082", "Discovery", .45, false},
	{"PAL-D012", "Executable dropped in a user-writable folder", "T1105", "Command and Control", .45, false},
	{"PAL-D013", "Script host made an outbound connection", "T1071.001", "Command and Control", .50, false},
	{"PAL-D014", "Shadow copies deleted", "T1490", "Impact", .90, true},
}

// Techniques names every ATT&CK technique a rule maps to, and Tactics gives
// the matrix's column order (the order of the ATT&CK Enterprise matrix).
var Techniques = map[string]string{
	"T1059.001": "PowerShell",
	"T1204.002": "Malicious File",
	"T1218":     "System Binary Proxy Execution",
	"T1105":     "Ingress Tool Transfer",
	"T1003.001": "LSASS Memory",
	"T1555.003": "Credentials from Web Browsers",
	"T1547.001": "Registry Run Keys / Startup Folder",
	"T1053.005": "Scheduled Task",
	"T1562.001": "Disable or Modify Tools",
	"T1070.001": "Clear Windows Event Logs",
	"T1082":     "System Information Discovery",
	"T1071.001": "Web Protocols",
	"T1490":     "Inhibit System Recovery",
}

// Tactics in ATT&CK matrix order, limited to those the rules cover.
var Tactics = []string{"Execution", "Persistence", "Defense Evasion", "Credential Access", "Discovery", "Command and Control", "Impact"}

var ruleByID = func() map[string]Rule {
	m := map[string]Rule{}
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// hit builds a Detection for rule id with a formatted reason.
func hit(id string, format string, args ...any) Detection {
	r := ruleByID[id]
	return Detection{Rule: r.ID, Name: r.Name, Technique: r.Technique, Tactic: r.Tactic,
		Severity: r.Severity, Intrinsic: r.Intrinsic, Reason: fmt.Sprintf(format, args...)}
}

var (
	reEncoded  = regexp.MustCompile(`(?i)\s[-/](e|ec|enc|enco|encod|encode|encoded|encodedcommand)\s+[a-z0-9+/=]{16,}`)
	reDownload = regexp.MustCompile(`(?i)(invoke-webrequest|iwr\s|downloadstring|downloadfile|net\.webclient|start-bitstransfer|curl(\.exe)?\s+.*-o\s)`)
	reRemote   = regexp.MustCompile(`(?i)(https?://|javascript:|vbscript:|\\\\[a-z0-9.-]+\\)`)
)

// DiscoveryWindow and DiscoveryBurst define the discovery-burst rule.
const (
	DiscoveryWindow = 2 * time.Minute
	DiscoveryBurst  = 3
)

// Detector evaluates rules. It keeps a little state for burst rules and is
// safe for concurrent use.
type Detector struct {
	mu        sync.Mutex
	discovery map[string][]stamp // parent key → recent discovery tools
}

type stamp struct {
	tool string
	at   time.Time
}

// New returns a detector with empty state.
func New() *Detector { return &Detector{discovery: map[string][]stamp{}} }

// Evaluate returns every rule that e matches.
func (d *Detector) Evaluate(e event.Event) []Detection {
	var out []Detection
	n, parent := e.Name(), e.ParentName()
	cmd := strings.ToLower(e.CommandLine)

	switch e.Kind {
	case event.ProcessStart:
		if (n == "powershell.exe" || n == "pwsh.exe") && reEncoded.MatchString(e.CommandLine) {
			out = append(out, hit("PAL-D001", "%s was given a base64-encoded command, which hides what it runs", n))
		}
		if b.ScriptHosts[n] && b.UserLaunchers[parent] {
			out = append(out, hit("PAL-D002", "%s started %s", parent, n))
		}
		switch {
		case n == "mshta.exe" && reRemote.MatchString(cmd):
			out = append(out, hit("PAL-D003", "mshta.exe was pointed at remote or inline script"))
		case n == "regsvr32.exe" && (strings.Contains(cmd, "/i:http") || strings.Contains(cmd, "scrobj")):
			out = append(out, hit("PAL-D003", "regsvr32.exe was used to load a remote scriptlet"))
		case n == "rundll32.exe" && reRemote.MatchString(cmd) && !b.OpensLink(n, cmd):
			out = append(out, hit("PAL-D003", "rundll32.exe was used to run script"))
		}
		switch {
		case n == "certutil.exe" && (strings.Contains(cmd, "-urlcache") || strings.Contains(cmd, "-split")) && strings.Contains(cmd, "http"):
			out = append(out, hit("PAL-D004", "certutil.exe downloaded a file"))
		case n == "bitsadmin.exe" && strings.Contains(cmd, "/transfer"):
			out = append(out, hit("PAL-D004", "bitsadmin.exe downloaded a file"))
		case b.ScriptHosts[n] && reDownload.MatchString(cmd):
			out = append(out, hit("PAL-D004", "%s downloaded content from the internet", n))
		}
		if n == "rundll32.exe" && strings.Contains(cmd, "comsvcs") && strings.Contains(cmd, "minidump") {
			out = append(out, hit("PAL-D005", "rundll32.exe called comsvcs.dll MiniDump, a known way to dump LSASS memory"))
		}
		if n == "schtasks.exe" && strings.Contains(cmd, "/create") {
			out = append(out, hit("PAL-D008", "schtasks.exe created a scheduled task"))
		}
		switch {
		case (n == "powershell.exe" || n == "pwsh.exe") && strings.Contains(cmd, "set-mppreference") && strings.Contains(cmd, "disable"):
			out = append(out, hit("PAL-D009", "Microsoft Defender protection was switched off from PowerShell"))
		case strings.HasPrefix(n, "sysmon") && strings.Contains(cmd, " -u"):
			out = append(out, hit("PAL-D009", "Sysmon was uninstalled"))
		case n == "sc.exe" && strings.Contains(cmd, "stop") && (strings.Contains(cmd, "sysmon") || strings.Contains(cmd, "windefend")):
			out = append(out, hit("PAL-D009", "a security service was stopped"))
		case n == "netsh.exe" && strings.Contains(cmd, "state off"):
			out = append(out, hit("PAL-D009", "Windows Firewall was turned off"))
		}
		if (n == "wevtutil.exe" && (strings.Contains(cmd, " cl ") || strings.HasSuffix(cmd, " cl") || strings.Contains(cmd, "clear-log"))) || strings.Contains(cmd, "clear-eventlog") {
			out = append(out, hit("PAL-D010", "a Windows event log was cleared"))
		}
		if (n == "vssadmin.exe" && strings.Contains(cmd, "delete") && strings.Contains(cmd, "shadows")) ||
			(n == "wmic.exe" && strings.Contains(cmd, "shadowcopy") && strings.Contains(cmd, "delete")) {
			out = append(out, hit("PAL-D014", "Volume Shadow Copies were deleted, removing restore points"))
		}
		if b.DiscoveryTools[n] {
			if tools := d.noteDiscovery(e); len(tools) >= DiscoveryBurst {
				out = append(out, hit("PAL-D011", "%d different discovery tools ran within %s: %s",
					len(tools), DiscoveryWindow, strings.Join(tools, ", ")))
			}
		}

	case event.ProcessOpen:
		if b.ReadsLsass(e) {
			out = append(out, hit("PAL-D005", "%s opened lsass.exe with access %s", n, orDash(e.Access)))
		}

	case event.FileRead:
		if bh := b.Classify(e); bh.Class == b.CredentialAccess && !b.UserLaunchers[n] {
			out = append(out, hit("PAL-D006", "%s read %s", n, shortPath(e.Path)))
		}

	case event.FileCreate:
		if bh := b.Classify(e); bh.Class == b.FileDrop && (b.ScriptHosts[n] || b.UserLaunchers[n] && !isBrowser(n)) {
			out = append(out, hit("PAL-D012", "%s wrote %s", n, shortPath(e.Path)))
		}

	case event.Registry:
		if b.IsAutorun(e.Path) && !b.Installers[n] && !RegistersItself(e) {
			out = append(out, hit("PAL-D007", "%s set an autorun value: %s", n, orDash(e.Value)))
		}

	case event.Network:
		if b.ScriptHosts[n] && n != "cmd.exe" {
			out = append(out, hit("PAL-D013", "%s connected to %s:%d", n, e.Destination(), e.DestPort))
		}
	}
	return out
}

// RegistersItself reports whether an installed program adds itself to the
// programs that start at sign-in, as Edge, chat clients and OneDrive do: it
// lives in Program Files and the value points into its own folder. OneDrive
// is the one exception to the place: Windows installs it per user.
func RegistersItself(e event.Event) bool {
	dir := event.Dir(e.Image)
	if dir == "" || !strings.HasPrefix(strings.ToLower(strings.TrimLeft(e.Value, `" `)), dir+`\`) {
		return false
	}
	if event.Protected(e.Image) && strings.Contains(dir, `\program files`) {
		return true
	}
	return event.OneDrive(e.Image)
}

// noteDiscovery records a discovery tool under its parent and returns the
// distinct tools seen in the window.
func (d *Detector) noteDiscovery(e event.Event) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := e.ParentKey
	list := append(d.discovery[key], stamp{e.Name(), e.Time})
	kept := list[:0]
	distinct := map[string]bool{}
	for _, s := range list {
		if e.Time.Sub(s.at) <= DiscoveryWindow {
			kept = append(kept, s)
			distinct[s.tool] = true
		}
	}
	if len(kept) == 0 {
		delete(d.discovery, key)
	} else {
		d.discovery[key] = kept
	}
	// Forget parents whose window closed long ago, so the map stays small
	// on machines that run for weeks.
	if len(d.discovery) > 256 {
		for k, l := range d.discovery {
			if len(l) == 0 || e.Time.Sub(l[len(l)-1].at) > DiscoveryWindow {
				delete(d.discovery, k)
			}
		}
	}
	tools := make([]string, 0, len(distinct))
	for t := range distinct {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	return tools
}

func isBrowser(n string) bool {
	switch n {
	case "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe":
		return true
	}
	return false
}

func shortPath(p string) string {
	if len(p) <= 72 {
		return p
	}
	return "…" + p[len(p)-71:]
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
