// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/sim.go
//  Description:  A deterministic simulator of one person's Windows session:
//                browsing, studying, coding, writing, chatting, stepping away,
//                with the background noise of updates, sync and antivirus.
//                It drives the live demo on any OS and generates the "normal
//                week" the evaluation harness trains the baseline on. Scripted
//                scenarios (benign or malicious) can be injected at any time;
//                the simulated user pauses while one plays, so the story is
//                not blurred by unrelated activity.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package collect

import (
	"context"
	"fmt"
	"hash/fnv"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"palamedes/internal/event"
	"palamedes/internal/privacy"
	"palamedes/internal/scenario"
)

const simSource = "simulator"

// Simulator is a Collector that produces a simulated user session.
type Simulator struct {
	rng       *rand.Rand
	rngMu     sync.Mutex
	sess      *scenario.Session
	hasher    *privacy.Hasher
	scenarios map[string]scenario.Scenario
	order     []string

	// AutoInject, when positive, injects a random scenario this often.
	AutoInject time.Duration
	// OnDeclare is called when an injected scenario declares a task.
	OnDeclare func(task string)

	mu        sync.Mutex
	queue     []event.Event // pending events, sorted by time
	resumeAt  time.Time     // the simulated user waits until a scenario ends
	apps      map[string]scenario.Proc
	lastInjID string
	didBoot   bool
}

// booted reports whether Boot has already produced the session's processes
// (the demo feeds them straight into the context graph: a machine that is
// already running does not "start" its system processes in front of you).
func (s *Simulator) booted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.didBoot
}

// NewSimulator returns a simulator with a fixed seed (same seed, same day).
func NewSimulator(seed int64, scenarios []scenario.Scenario, hasher *privacy.Hasher) *Simulator {
	s := &Simulator{
		rng:       rand.New(rand.NewSource(seed)),
		hasher:    hasher,
		scenarios: map[string]scenario.Scenario{},
		apps:      map[string]scenario.Proc{},
	}
	for _, sc := range scenarios {
		s.scenarios[sc.ID] = sc
		s.order = append(s.order, sc.ID)
	}
	s.sess = scenario.NewSession("RAYYAN-LAB", `RAYYAN-LAB\rayyan`, map[string]scenario.Proc{})
	return s
}

// Name implements Collector.
func (s *Simulator) Name() string { return simSource }

// Heartbeat implements Collector.
func (s *Simulator) Heartbeat() time.Duration { return 5 * time.Second }

// Session exposes the simulated machine so scenarios can be compiled on it.
func (s *Simulator) Session() *scenario.Session { return s.sess }

// Scenarios lists injectable scenarios.
func (s *Simulator) Scenarios() []scenario.Info {
	out := make([]scenario.Info, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.scenarios[id].Info())
	}
	return out
}

// Inject schedules a scenario to start half a second from now.
func (s *Simulator) Inject(id string) error {
	sc, ok := s.scenarios[id]
	if !ok {
		return fmt.Errorf("simulator: no scenario %q", id)
	}
	start := time.Now().Add(500 * time.Millisecond)
	evs := s.sess.Compile(sc, start, s.hasher)
	end := evs[len(evs)-1].Time

	s.mu.Lock()
	// Pause the simulated user: drop its pending activity and resume after.
	kept := s.queue[:0]
	for _, e := range s.queue {
		if e.Source != simSource || e.Kind == event.Health {
			kept = append(kept, e)
		}
	}
	s.queue = append(kept, evs...)
	sort.SliceStable(s.queue, func(i, j int) bool { return s.queue[i].Time.Before(s.queue[j].Time) })
	s.resumeAt = end.Add(8 * time.Second)
	s.lastInjID = id
	s.mu.Unlock()

	if sc.Declared != "" && s.OnDeclare != nil {
		s.OnDeclare(sc.Declared)
	}
	return nil
}

// Run implements Collector: it plays the simulated session in real time.
func (s *Simulator) Run(ctx context.Context, out chan<- event.Event) error {
	if !s.booted() {
		for _, e := range s.Boot(time.Now()) {
			if !send(ctx, out, e) {
				return ctx.Err()
			}
		}
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	nextBeat := time.Now()
	nextAuto := time.Now().Add(45 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-tick.C:
			if !now.Before(nextBeat) {
				if !send(ctx, out, Beat(simSource, now, "")) {
					return ctx.Err()
				}
				nextBeat = now.Add(s.Heartbeat())
			}
			if s.AutoInject > 0 && now.After(nextAuto) && !s.busy(now) {
				_ = s.Inject(s.pickScenario())
				nextAuto = now.Add(s.AutoInject)
			}
			s.refill(now)
			for _, e := range s.due(now) {
				if !send(ctx, out, e) {
					return ctx.Err()
				}
			}
		}
	}
}

// busy reports whether an injected scenario is still playing.
func (s *Simulator) busy(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Before(s.resumeAt)
}

// pickScenario alternates mostly-malicious picks with an occasional benign
// one, never the same twice in a row.
func (s *Simulator) pickScenario() string {
	s.rngMu.Lock()
	defer s.rngMu.Unlock()
	var mal, ben []string
	for _, id := range s.order {
		if id == s.lastInjID {
			continue
		}
		if s.scenarios[id].Label == scenario.Malicious {
			mal = append(mal, id)
		} else {
			ben = append(ben, id)
		}
	}
	if len(ben) > 0 && (len(mal) == 0 || s.rng.Float64() < 0.3) {
		return ben[s.rng.Intn(len(ben))]
	}
	if len(mal) == 0 {
		return ""
	}
	return mal[s.rng.Intn(len(mal))]
}

// refill generates the next activity block when the queue runs dry.
func (s *Simulator) refill(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Before(s.resumeAt) {
		return
	}
	for _, e := range s.queue {
		if e.Source == simSource {
			return // the current block is still playing
		}
	}
	act := s.pick(false)
	dur := time.Duration(40+s.intn(80)) * time.Second
	s.queue = append(s.queue, s.block(act, now, dur, 1.0)...)
	sort.SliceStable(s.queue, func(i, j int) bool { return s.queue[i].Time.Before(s.queue[j].Time) })
}

// due pops every queued event whose time has come.
func (s *Simulator) due(now time.Time) []event.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := 0
	for i < len(s.queue) && !s.queue[i].Time.After(now) {
		i++
	}
	out := append([]event.Event(nil), s.queue[:i]...)
	s.queue = s.queue[i:]
	return out
}

// ── The simulated machine ────────────────────────────────────────────────────

// Boot returns the process tree of a freshly started Windows session and
// registers its long-running processes as scenario roots.
func (s *Simulator) Boot(at time.Time) []event.Event {
	s.mu.Lock()
	s.didBoot = true
	s.mu.Unlock()

	type p struct{ key, parent, image string }
	tree := []p{
		{"system", "", `System`},
		{"smss", "system", `C:\Windows\System32\smss.exe`},
		{"wininit", "smss", `C:\Windows\System32\wininit.exe`},
		{"services", "wininit", `C:\Windows\System32\services.exe`},
		{"lsass", "wininit", `C:\Windows\System32\lsass.exe`},
		{"svchost", "services", `C:\Windows\System32\svchost.exe`},
		{"msmpeng", "services", `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MsMpEng.exe`},
		{"winlogon", "smss", `C:\Windows\System32\winlogon.exe`},
		{"userinit", "winlogon", `C:\Windows\System32\userinit.exe`},
		{"explorer", "userinit", `C:\Windows\explorer.exe`},
		{"onedrive", "explorer", `C:\Users\rayyan\AppData\Local\Microsoft\OneDrive\OneDrive.exe`},
	}
	var out []event.Event
	for i, n := range tree {
		pr := scenario.Proc{Key: "boot:" + n.key, Image: n.image, PID: 4 + 4*i*37%4000}
		if n.key == "system" {
			pr.PID = 4
		}
		s.sess.Roots[n.key] = pr
		e := event.Event{Time: at.Add(time.Duration(i) * 20 * time.Millisecond), Kind: event.ProcessStart, Source: simSource,
			Host: s.sess.Host, User: `NT AUTHORITY\SYSTEM`, Key: pr.Key, PID: pr.PID, Image: n.image, Integrity: "System"}
		if par, ok := s.sess.Roots[n.parent]; ok {
			e.ParentKey, e.ParentImage, e.PPID = par.Key, par.Image, par.PID
		}
		if n.key == "explorer" || n.key == "onedrive" {
			e.User, e.Integrity = s.sess.User, "Medium"
		}
		out = append(out, e)
	}
	return out
}

// activity is one kind of thing the simulated person does.
type activity struct {
	name, image, title string
	weight             int
}

var activities = []activity{
	{"browse", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "New Tab - Google Chrome", 22},
	{"study", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "Cisco NetAcad course - Google Chrome", 18},
	{"mail", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "Inbox - Outlook - Microsoft Edge", 8},
	{"develop", `C:\Users\rayyan\AppData\Local\Programs\Microsoft VS Code\Code.exe`, "engine.go - palamedes - Visual Studio Code", 20},
	{"documents", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, "Report.docx - Word", 10},
	{"chat", `C:\Program Files\WindowsApps\MSTeams\ms-teams.exe`, "Chat | Microsoft Teams", 7},
	{"terminal", `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe`, "Windows PowerShell", 6},
	{"media", `C:\Users\rayyan\AppData\Roaming\Spotify\Spotify.exe`, "Spotify Premium", 5},
	{"idle", "", "", 12},
}

var hostsFor = map[string][]string{
	"browse":    {"www.google.com", "www.wikipedia.org", "www.reddit.com", "news.ycombinator.com", "www.youtube.com"},
	"study":     {"www.netacad.com", "learn.microsoft.com", "www.cisco.com", "www.google.com"},
	"mail":      {"outlook.office.com", "outlook.office365.com"},
	"develop":   {"github.com", "proxy.golang.org", "marketplace.visualstudio.com", "pkg.go.dev"},
	"documents": {"officecdn.microsoft.com", "roaming.officeapps.live.com"},
	"chat":      {"teams.microsoft.com", "presence.teams.microsoft.com"},
	"media":     {"api.spotify.com", "audio-ak.spotifycdn.com"},
}

func (s *Simulator) intn(n int) int {
	s.rngMu.Lock()
	defer s.rngMu.Unlock()
	return s.rng.Intn(n)
}

func (s *Simulator) chance(p float64) bool {
	s.rngMu.Lock()
	defer s.rngMu.Unlock()
	return s.rng.Float64() < p
}

// pick chooses the next activity by weight; noIdle excludes stepping away.
func (s *Simulator) pick(noIdle bool) activity {
	total := 0
	for _, a := range activities {
		if !(noIdle && a.name == "idle") {
			total += a.weight
		}
	}
	r := s.intn(total)
	for _, a := range activities {
		if noIdle && a.name == "idle" {
			continue
		}
		if r < a.weight {
			return a
		}
		r -= a.weight
	}
	return activities[0]
}

// IPFor maps a host to a stable address in TEST-NET-2 (198.51.100.0/24),
// a range reserved for documentation, so simulated traffic never names a
// real server's address.
func IPFor(host string) string {
	h := fnv.New32a()
	h.Write([]byte(host))
	return fmt.Sprintf("198.51.100.%d", 1+h.Sum32()%253)
}

// app returns the running process for an application, starting it if needed.
func (s *Simulator) app(image string, at time.Time, out *[]event.Event) scenario.Proc {
	if p, ok := s.apps[image]; ok {
		return p
	}
	exp := s.sess.Roots["explorer"]
	p := scenario.Proc{Key: fmt.Sprintf("app:%s#%d", event.ExeName(image), s.sess.NextPID()), Image: image, PID: s.sess.NextPID()}
	s.apps[image] = p
	*out = append(*out, s.proc(at, p, exp, ""))
	return p
}

func (s *Simulator) proc(at time.Time, p, parent scenario.Proc, cmd string) event.Event {
	if cmd == "" {
		cmd = `"` + p.Image + `"`
	}
	return event.Event{Time: at, Kind: event.ProcessStart, Source: simSource, Host: s.sess.Host, User: s.sess.User,
		Key: p.Key, PID: p.PID, Image: p.Image, CommandLine: cmd, Integrity: "Medium",
		ParentKey: parent.Key, ParentImage: parent.Image, PPID: parent.PID}
}

func (s *Simulator) child(at time.Time, parent scenario.Proc, image, cmd string, out *[]event.Event) scenario.Proc {
	p := scenario.Proc{Key: fmt.Sprintf("sim:%s#%d", event.ExeName(image), s.sess.NextPID()), Image: image, PID: s.sess.NextPID()}
	*out = append(*out, s.proc(at, p, parent, cmd))
	return p
}

func (s *Simulator) net(at time.Time, p scenario.Proc, host string, port int, out *[]event.Event) {
	base := event.Event{Source: simSource, Host: s.sess.Host, User: s.sess.User, Key: p.Key, PID: p.PID, Image: p.Image}
	dns := base
	dns.Time, dns.Kind, dns.DestHost = at, event.DNS, host
	conn := base
	conn.Time, conn.Kind, conn.DestHost, conn.DestIP, conn.DestPort, conn.Protocol = at.Add(40*time.Millisecond), event.Network, host, IPFor(host), port, "tcp"
	*out = append(*out, dns, conn)
}

func (s *Simulator) file(at time.Time, p scenario.Proc, path string, out *[]event.Event) {
	*out = append(*out, event.Event{Time: at, Kind: event.FileCreate, Source: simSource, Host: s.sess.Host,
		User: s.sess.User, Key: p.Key, PID: p.PID, Image: p.Image, Path: path})
}

// block generates one activity from t0 for dur. density scales how busy it
// is (1.0 for the live demo, lower for long training runs).
func (s *Simulator) block(a activity, t0 time.Time, dur time.Duration, density float64) []event.Event {
	var out []event.Event
	at := func(frac float64) time.Time { return t0.Add(time.Duration(frac * float64(dur))) }
	every := func(avg time.Duration) int {
		n := int(float64(dur) / float64(avg) * density)
		return max(1, n)
	}

	if a.name != "idle" {
		p := s.app(a.image, t0, &out)
		out = append(out, event.Event{Time: t0.Add(100 * time.Millisecond), Kind: event.Foreground, Source: simSource,
			Host: s.sess.Host, User: s.sess.User, Key: p.Key, PID: p.PID, Image: p.Image, App: event.ExeName(a.image),
			Category: privacy.Categorize(a.image, a.title), TitleHash: s.hasher.Sum(a.title)})
		for t := t0.Add(5 * time.Second); t.Before(t0.Add(dur)); t = t.Add(10 * time.Second) {
			if s.chance(0.92) {
				out = append(out, event.Event{Time: t, Kind: event.Input, Source: simSource, Host: s.sess.Host,
					User: s.sess.User, ActiveSecs: 4 + s.intn(7)})
			}
		}
		hosts := hostsFor[a.name]
		for i := 0; i < every(9*time.Second) && len(hosts) > 0; i++ {
			s.net(at(s.frac()), p, hosts[s.intn(len(hosts))], 443, &out)
		}
		switch a.name {
		case "browse", "study", "mail":
			if s.chance(0.5) {
				s.child(at(s.frac()), p, a.image, `"`+a.image+`" --type=renderer`, &out)
			}
			if s.chance(0.15) {
				s.file(at(s.frac()), p, `C:\Users\rayyan\Downloads\notes-`+fmt.Sprint(s.intn(99))+`.pdf`, &out)
			}
		case "develop":
			ps := s.child(at(0.1), p, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe -NoLogo", &out)
			for i := 0; i < every(25*time.Second); i++ {
				t := at(0.15 + 0.8*s.frac())
				if s.chance(0.6) {
					g := s.child(t, ps, `C:\Program Files\Go\bin\go.exe`, "go build ./...", &out)
					s.net(t.Add(time.Second), g, "proxy.golang.org", 443, &out)
				} else {
					g := s.child(t, ps, `C:\Program Files\Git\cmd\git.exe`, "git pull", &out)
					s.net(t.Add(time.Second), g, "github.com", 443, &out)
				}
				s.file(t.Add(2*time.Second), p, `C:\Users\rayyan\source\palamedes\internal\engine\engine.go`, &out)
			}
		case "documents":
			s.file(at(0.6), p, `C:\Users\rayyan\Documents\Report.docx`, &out)
		case "terminal":
			ps := s.child(at(0.05), p, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe -NoLogo", &out)
			for _, tool := range []string{"ipconfig.exe", "ping.exe", "tracert.exe"} {
				if s.chance(0.5) {
					s.child(at(0.1+0.8*s.frac()), ps, `C:\Windows\System32\`+tool, strings.TrimSuffix(tool, ".exe"), &out)
				}
			}
		}
	}
	s.background(t0, dur, density, &out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

func (s *Simulator) frac() float64 {
	s.rngMu.Lock()
	defer s.rngMu.Unlock()
	return s.rng.Float64()
}

// background adds the machine's own routine: updates, sync, antivirus.
func (s *Simulator) background(t0 time.Time, dur time.Duration, density float64, out *[]event.Event) {
	svc, od, mp := s.sess.Roots["svchost"], s.sess.Roots["onedrive"], s.sess.Roots["msmpeng"]
	at := func() time.Time { return t0.Add(time.Duration(s.frac() * float64(dur))) }
	if s.chance(0.35 * density * dur.Minutes() / 2) {
		t := at()
		w := s.child(t, svc, `C:\Windows\System32\MoUsoCoreWorker.exe`, "MoUsoCoreWorker.exe -Embedding", out)
		s.net(t.Add(2*time.Second), w, "update.microsoft.com", 443, out)
	}
	if s.chance(0.5*density*dur.Minutes()/2) && od.Key != "" {
		s.net(at(), od, "onedrive.live.com", 443, out)
	}
	if s.chance(0.1*density*dur.Minutes()/2) && mp.Key != "" {
		lsass := s.sess.Roots["lsass"]
		*out = append(*out, event.Event{Time: at(), Kind: event.ProcessOpen, Source: simSource, Host: s.sess.Host,
			User: `NT AUTHORITY\SYSTEM`, Key: mp.Key, PID: mp.PID, Image: mp.Image,
			TargetKey: lsass.Key, TargetImage: lsass.Image, Access: "0x1000"})
	}
}

// TrainingWeek generates seven days of simulated normal use starting at
// start, for the baseline: the person is active roughly 10:00 to 02:00 and
// the machine keeps its background routine through the night.
func (s *Simulator) TrainingWeek(start time.Time) []event.Event {
	out := s.Boot(start)
	for day := 0; day < 7; day++ {
		for hour := 0; hour < 24; hour++ {
			t := start.Add(time.Duration(day*24+hour) * time.Hour)
			active := hour >= 10 || hour < 2
			if active && s.chance(0.85) {
				a := s.pick(true)
				out = append(out, s.block(a, t, 40*time.Minute, 0.08)...)
				out = append(out, s.block(activity{name: "idle"}, t.Add(40*time.Minute), 20*time.Minute, 0.5)...)
			} else {
				out = append(out, s.block(activity{name: "idle"}, t, time.Hour, 0.5)...)
			}
		}
	}
	// One more quiet hour so the span covers a full seven days.
	out = append(out, s.block(activity{name: "idle"}, start.Add(7*24*time.Hour), time.Hour, 0.5)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}
