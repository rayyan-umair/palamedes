// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/live_plan_test.go
//  Description:  Replays the live tests of docs/TESTING.md (L1 to L7), as
//                Sysmon reports them when scripts\test-live.ps1 runs them,
//                through a real engine with an empty baseline (a fresh VM).
//                If an expected result here changes, the test plan and the
//                script promise testers something Palamedes no longer does.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/event"
	"palamedes/internal/security"
)

const sys32 = `C:\Windows\System32\`

// liveVM drives an engine the way the test script drives a VM.
type liveVM struct {
	t   *testing.T
	e   *Engine
	now time.Time
	n   int
}

func newLiveVM(t *testing.T) *liveVM {
	v := &liveVM{t: t, e: newEngine(t, action.Assist), now: time.Now().Add(-2 * time.Hour)}
	v.in(event.Event{Kind: event.ProcessStart, Key: "explorer", PID: 4100, Image: `C:\Windows\explorer.exe`})
	return v
}

func (v *liveVM) in(e event.Event) {
	v.t.Helper()
	v.now = v.now.Add(200 * time.Millisecond)
	e.Time, e.Source, e.Host, e.User = v.now, "sysmon", "PALTEST", `PALTEST\tester`
	if err := v.e.Ingest(e); err != nil {
		v.t.Fatal(err)
	}
}

// notepad puts Notepad in front with recent typing.
func (v *liveVM) notepad() {
	v.now = v.now.Add(20 * time.Second)
	v.in(event.Event{Kind: event.Foreground, PID: 700, App: "notepad.exe", Category: "documents", Image: `C:\Program Files\WindowsApps\Notepad\Notepad.exe`})
	v.in(event.Event{Kind: event.Input, ActiveSecs: 5})
}

// run starts cmd.exe from Explorer, which starts each command in turn, and
// returns the strongest finding naming technique that is new or changed.
func (v *liveVM) run(technique string, cmds [][2]string, after ...event.Event) *security.Finding {
	v.t.Helper()
	before := map[string]time.Time{}
	for _, f := range v.e.Security.Findings(true) {
		before[f.ID] = f.Updated
	}
	v.n++
	parent := fmt.Sprintf("cmd%d", v.n)
	v.in(event.Event{Kind: event.ProcessStart, Key: parent, ParentKey: "explorer", PID: 5000 + v.n, PPID: 4100,
		Image: sys32 + "cmd.exe", ParentImage: `C:\Windows\explorer.exe`, CommandLine: `"C:\Windows\System32\cmd.exe" /d /c ` + cmds[0][1]})
	last := ""
	for i, c := range cmds {
		last = fmt.Sprintf("%s-%d", parent, i)
		v.in(event.Event{Kind: event.ProcessStart, Key: last, ParentKey: parent, PID: 6000 + 10*v.n + i, PPID: 5000 + v.n,
			Image: sys32 + c[0], ParentImage: sys32 + "cmd.exe", CommandLine: c[1]})
	}
	for _, e := range after {
		e.Key, e.Image = last, sys32+cmds[len(cmds)-1][0]
		v.in(e)
	}
	var best *security.Finding
	for _, f := range v.e.Security.Findings(true) {
		if slices.Contains(f.Techniques, technique) && !f.Updated.Equal(before[f.ID]) && (best == nil || f.Score > best.Score) {
			best = &f
		}
	}
	return best
}

func TestLivePlan(t *testing.T) {
	const enc = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAYQBsAGEAbQBlAGQAZQBzACcA"
	schtasks := [][2]string{{"schtasks.exe", "schtasks.exe  /create /tn PalamedesTest /tr notepad.exe /sc once /st 23:59 /f"}}
	for _, typing := range []bool{true, false} {
		t.Run(fmt.Sprintf("typing=%v", typing), func(t *testing.T) {
			v := newLiveVM(t)
			front := func() {
				if typing {
					v.notepad()
				} else {
					v.now = v.now.Add(10 * time.Minute)
				}
			}
			v.notepad()
			want := func(id string, f *security.Finding, atLeast string) float64 {
				t.Helper()
				if f == nil {
					t.Fatalf("%s: no finding names its technique", id)
				}
				t.Logf("%s: %s %.2f %s", id, f.Severity, f.Score, f.Title)
				if security.Rank(f.Severity) < security.Rank(atLeast) {
					t.Errorf("%s: %s (%.2f), want %s or higher", id, f.Severity, f.Score, atLeast)
				}
				return f.Score
			}
			front()
			l1 := v.run("T1059.001", [][2]string{{`WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe  -NoProfile -EncodedCommand " + enc}})
			want("L1", l1, security.High)
			front()
			l2 := v.run("T1105", [][2]string{{`WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe  -NoProfile -Command Invoke-WebRequest -UseBasicParsing https://example.com -OutFile C:\Users\Public\palamedes-test.html`}},
				event.Event{Kind: event.Network, DestIP: "203.0.113.7", DestHost: "example.com", DestPort: 443})
			want("L2", l2, security.High)
			front()
			l3 := v.run("T1547.001", [][2]string{{"reg.exe", `reg.exe  add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v PalamedesTest /d C:\Windows\System32\notepad.exe /f`}},
				event.Event{Kind: event.Registry, Path: `HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\PalamedesTest`, Value: `C:\Windows\System32\notepad.exe`})
			want("L3", l3, security.High)
			front()
			l4 := v.run("T1053.005", schtasks)
			undeclared := want("L4", l4, security.High)
			front()
			l5 := v.run("T1082", [][2]string{{"whoami.exe", "whoami  /all"}, {"ipconfig.exe", "ipconfig  /all"}, {"systeminfo.exe", "systeminfo"}, {"net.exe", "net  user"}, {"tasklist.exe", "tasklist"}, {"hostname.exe", "hostname"}})
			want("L5", l5, security.Medium)
			front()
			l6 := v.run("T1070.001", [][2]string{{"wevtutil.exe", `wevtutil.exe  cl "Windows PowerShell"`}})
			want("L6", l6, security.Critical)
			if err := v.e.Declare("system administration"); err != nil {
				t.Fatal(err)
			}
			front()
			l7 := v.run("T1053.005", schtasks)
			if l7 != nil {
				t.Logf("L7: %s %.2f", l7.Severity, l7.Score)
				if l7.Score >= undeclared {
					t.Errorf("L7 scored %.2f, not below L4's %.2f: declaring the task changed nothing", l7.Score, undeclared)
				}
			}
		})
	}
}

// TestTerminalJustUsed is the same burst of discovery commands in the three
// situations a tester meets. Using a terminal explains such commands, for
// as long as it stays a recent activity.
func TestTerminalJustUsed(t *testing.T) {
	burst := func(situation string) float64 {
		v := newLiveVM(t)
		v.notepad()
		if situation != "documents only" {
			v.in(event.Event{Kind: event.Foreground, PID: 701, App: "windowsterminal.exe", Category: "terminal", Image: `C:\Program Files\WindowsApps\Terminal\WindowsTerminal.exe`})
			v.in(event.Event{Kind: event.Input, ActiveSecs: 5})
			v.now = v.now.Add(5 * time.Second)
		}
		if situation == "terminal a moment ago" {
			v.notepad()
		}
		f := v.run("T1082", [][2]string{{"whoami.exe", "whoami  /all"}, {"ipconfig.exe", "ipconfig  /all"}, {"systeminfo.exe", "systeminfo"}, {"net.exe", "net  user"}, {"tasklist.exe", "tasklist"}, {"hostname.exe", "hostname"}})
		if f == nil {
			return 0
		}
		return f.Score
	}
	none, recent, front := burst("documents only"), burst("terminal a moment ago"), burst("terminal in front")
	if none < 0.8 || recent < security.ReportAt || recent >= 0.6 || front >= recent {
		t.Errorf("documents only %.2f, terminal a moment ago %.2f, terminal in front %.2f", none, recent, front)
	}
}

// TestOwnWindowIsNoExcuse replays what the VM showed: a script started with
// Win+R opens a terminal window at once, and Sysmon reports the script only
// after that window is in front. The score must be what it would have been
// without the window, also for what the script starts next, and also when
// nobody is at the computer.
func TestOwnWindowIsNoExcuse(t *testing.T) {
	for _, away := range []bool{false, true} {
		score := func(window bool) float64 {
			v := newLiveVM(t)
			v.notepad()
			v.now = v.now.Add(time.Minute)
			if away {
				v.now = v.now.Add(20 * time.Minute)
			}
			// The Run dialog belongs to Explorer.
			v.in(event.Event{Kind: event.Foreground, PID: 4100, App: "explorer.exe", Category: "files", Image: `C:\Windows\explorer.exe`})
			v.now = v.now.Add(4 * time.Second)
			started := v.now
			if window {
				v.now = v.now.Add(500 * time.Millisecond)
				v.in(event.Event{Kind: event.Foreground, PID: 701, App: "windowsterminal.exe", Category: "terminal", Image: `C:\Program Files\WindowsApps\Terminal\WindowsTerminal.exe`})
			}
			v.now = started
			v.in(event.Event{Kind: event.ProcessStart, Key: "ps", ParentKey: "explorer", PID: 9000, PPID: 4100, Image: sys32 + `WindowsPowerShell\v1.0\powershell.exe`,
				ParentImage: `C:\Windows\explorer.exe`, CommandLine: "powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA"})
			fs := v.e.Security.Findings(true)
			if len(fs) != 1 {
				t.Fatalf("away %v, window %v: %d findings", away, window, len(fs))
			}
			return fs[0].Score
		}
		without, with := score(false), score(true)
		t.Logf("away %v: %.2f without the window, %.2f with it", away, without, with)
		if with < 0.6 || with < without {
			t.Errorf("away %v: %.2f without the window, %.2f with it", away, without, with)
		}
	}
}
