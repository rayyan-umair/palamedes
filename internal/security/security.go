// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/security/security.go
//  Description:  The Security Engine (milestone M5). For every behaviour it
//                combines three independent signals into one scored, explained
//                finding:
//
//                  divergence  does this fit what the user is doing?
//                  novelty     has this machine done this before?
//                  detections  does it match a known-bad pattern?
//
//                  s = 1 − (1 − div·(0.55 + 0.3·nov)) · (1 − det) · (1 − 0.15·nov)
//
//                where det combines the detections, each contextual one damped
//                by how well intent explains it. Related activity from the same
//                origin within ten minutes is folded into one finding, so the
//                user sees one story instead of twenty alerts.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package security scores behaviours and maintains findings.
package security

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"palamedes/internal/baseline"
	b "palamedes/internal/behaviour"
	"palamedes/internal/detect"
	"palamedes/internal/divergence"
	"palamedes/internal/event"
	"palamedes/internal/graph"
	"palamedes/internal/grc"
	"palamedes/internal/intent"
)

// Severity bands.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
)

// Thresholds. A score below ReportAt produces no finding.
const (
	ReportAt         = 0.25
	CorrelateWindow  = 10 * time.Minute
	maxEvidenceItems = 40
	maxSignals       = 200  // per finding; the strongest are already summarized
	maxFindings      = 2000 // kept in memory; every finding stays in the evidence log
)

// SeverityOf returns the band for a score.
func SeverityOf(s float64) string {
	switch {
	case s >= 0.80:
		return Critical
	case s >= 0.60:
		return High
	case s >= 0.40:
		return Medium
	}
	return Low
}

// Rank orders severities for comparison (critical = 4).
func Rank(sev string) int {
	switch sev {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Finding statuses.
const (
	StatusOpen      = "open"
	StatusConfirmed = "confirmed" // the user said this was not them
	StatusExpected  = "expected"  // the user said this was them
	StatusDismissed = "dismissed"
	StatusResolved  = "resolved" // contained by a verified action
)

// Signal is one scored behaviour inside a finding.
type Signal struct {
	Time       time.Time          `json:"time"`
	Behaviour  b.Behaviour        `json:"behaviour"`
	Score      float64            `json:"score"`
	Divergence float64            `json:"divergence"`
	Novelty    float64            `json:"novelty"`
	Detections []detect.Detection `json:"detections,omitempty"`
	Terms      *Terms             `json:"terms,omitempty"` // how Score was built
}

// Terms records the three factors of a signal's score, so the dashboard can
// show where a number came from instead of asking the reader to trust it:
//
//	score = (1 − (1 − Intent)(1 − Detection)(1 − Novelty)) × Familiar
//
// Intent is div·(0.55 + 0.3·nov), Detection the combined (damped) rule
// severity, Novelty 0.15·nov, and Familiar the damping applied when no rule
// fired (1 when one did).
type Terms struct {
	Intent    float64 `json:"intent"`
	Detection float64 `json:"detection"`
	Novelty   float64 `json:"novelty"`
	Familiar  float64 `json:"familiar"`
}

// Finding is a scored, explained, evidence-backed story about one origin.
type Finding struct {
	ID          string             `json:"id"`
	Created     time.Time          `json:"created"`
	Updated     time.Time          `json:"updated"`
	Status      string             `json:"status"`
	Score       float64            `json:"score"`
	Severity    string             `json:"severity"`
	Title       string             `json:"title"`
	Summary     string             `json:"summary"`
	Explanation []string           `json:"explanation"`
	Intent      intent.Intent      `json:"intent"`
	Divergence  float64            `json:"divergence"`
	Novelty     float64            `json:"novelty"`
	Detections  []detect.Detection `json:"detections"`
	Techniques  []string           `json:"techniques"`
	Behaviours  []b.Class          `json:"behaviours"`
	Signals     []Signal           `json:"signals"`
	OriginKey   string             `json:"origin_key"`
	Origin      string             `json:"origin"`
	ProcessKey  string             `json:"process_key"` // newest acting process
	Notes       []Note             `json:"notes,omitempty"`
	Lineage     []string           `json:"lineage"` // executable names, root first
	Events      []event.Event      `json:"events"`  // evidence events (capped)
	Risk        grc.Risk           `json:"risk"`
	Controls    []grc.Control      `json:"controls"`
	EvidenceSeq []uint64           `json:"evidence_seq"`
	QuestionID  string             `json:"question_id,omitempty"`
	ActionIDs   []string           `json:"action_ids,omitempty"`
	Verdict     string             `json:"verdict,omitempty"` // the user's answer, if any
}

// Active reports whether a finding still needs attention: open, or
// confirmed by the user as not theirs.
func (f *Finding) Active() bool { return f.Status == StatusOpen || f.Status == StatusConfirmed }

// Note is a line the user added to a finding's case.
type Note struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Update reports what changed when a finding is created or grows.
type Update struct {
	Finding   Finding // a snapshot, safe to read without the engine's lock
	New       bool    // first time this finding was produced
	Escalated bool    // severity band went up
}

// Engine is safe for concurrent use.
type Engine struct {
	mu       sync.Mutex
	g        *graph.Graph
	base     atomic.Pointer[baseline.Baseline]
	det      *detect.Detector
	findings []*Finding          // oldest first
	byOrigin map[string]*Finding // open correlation windows
	byID     map[string]*Finding
	nextID   int

	allows    []AllowRule // the user's "always allow this" rules
	nextAllow int
}

// New wires the engine to the shared graph and baseline.
func New(g *graph.Graph, base *baseline.Baseline) *Engine {
	s := &Engine{g: g, det: detect.New(), byOrigin: map[string]*Finding{}, byID: map[string]*Finding{}}
	s.base.Store(base)
	return s
}

// SetBaseline swaps the baseline used for novelty scoring.
func (s *Engine) SetBaseline(b *baseline.Baseline) { s.base.Store(b) }

// Assessment is the per-event output, produced whether or not it reports.
type Assessment struct {
	Behaviour  b.Behaviour        `json:"behaviour"`
	Divergence divergence.Result  `json:"divergence"`
	Novelty    baseline.Novelty   `json:"novelty"`
	Detections []detect.Detection `json:"detections"`
	Score      float64            `json:"score"`
	Terms      Terms              `json:"terms"`
	AllowedBy  string             `json:"allowed_by,omitempty"` // an allow rule suppressed it
}

// Analyze scores one event against the current intent. The baseline must not
// yet have learned e (novelty is "before this event"). It returns the update
// when the score crosses ReportAt.
func (s *Engine) Analyze(e event.Event, in intent.Intent) (Assessment, *Update) {
	bh := b.Classify(e)
	dets := s.det.Evaluate(e)
	if bh.Class == b.None && len(dets) == 0 {
		return Assessment{}, nil
	}

	chain := s.g.Ancestry(e.Key, 32)
	names := make([]string, len(chain))
	for i, n := range chain {
		names[i] = event.ExeName(n.Image)
		if names[i] == "" {
			names[i] = n.Label
		}
	}
	ln := divergence.Lineage{Self: e.Name(), Parent: e.ParentName(), Background: background(names)}
	if ln.Parent == "" && len(names) >= 2 {
		ln.Parent = names[len(names)-2]
	}
	originKey, origin := originOf(chain, names, e)
	ln.Origin = origin
	if len(dets) == 0 {
		ln.Installed, ln.UserOpened, ln.Itself = ordinary(e, bh, chain)
	}

	if bh.Class == b.None { // a detection on an event the classifier skips
		bh = b.Behaviour{Class: b.ProcessExec, Summary: dets[0].Reason}
	}
	if rule, ok := s.allowed(e.Time, bh.Class, dets, e.Name(), ln.Parent, origin); ok {
		return Assessment{Behaviour: bh, Detections: dets, AllowedBy: rule}, nil
	}
	div := divergence.Score(in, bh, ln)
	base := s.base.Load()
	nov := base.Score(e)
	// "Never seen before" says little on a machine Palamedes has just met,
	// where nothing has been seen before: novelty counts in full only once
	// the baseline has something to compare with.
	weight := nov.Score * base.Maturity()

	// Combine detections, damping contextual ones that intent explains.
	keep := 1.0
	for i := range dets {
		eff := dets[i].Severity
		if !dets[i].Intrinsic {
			eff *= 0.3 + 0.7*(1-div.Compatibility)
		}
		keep *= 1 - 0.9*eff
	}
	det := 1 - keep

	terms := Terms{Intent: div.Score * (0.55 + 0.3*weight), Detection: det, Novelty: 0.15 * weight, Familiar: 1}
	if len(dets) == 0 {
		// Familiar behaviour without any known-bad pattern is damped:
		// something this machine does all the time is rarely news.
		terms.Familiar = 0.5 + 0.5*math.Min(1, nov.Score*2)
	}
	score := (1 - (1-terms.Intent)*(1-terms.Detection)*(1-terms.Novelty)) * terms.Familiar
	score = math.Round(score*100) / 100

	a := Assessment{Behaviour: bh, Divergence: div, Novelty: nov, Detections: dets, Score: score, Terms: terms}
	if score < ReportAt {
		return a, nil
	}
	return a, s.fold(e, in, a, originKey, origin, names)
}

// reCarriesScript matches command lines that give an interpreter something to
// run, as opposed to just opening it.
var reCarriesScript = regexp.MustCompile(`(?i)(\s[-/](c|k|command|e|ec|enc\w*|f|file|w|windowstyle)\b|https?:|javascript:|\.(ps1|js|jse|vbs|vbe|wsf|hta|bat|cmd|dll|sct)\b)`)

// ordinary recognises everyday work of a Windows computer that intent alone
// cannot explain: installed software minding its own business, a person
// opening a program, and a program looking after its own start-up entry.
func ordinary(e event.Event, bh b.Behaviour, chain []graph.Node) (installed, opened, itself bool) {
	image, parent := e.Image, e.ParentImage
	if n := len(chain); n > 0 && image == "" {
		image = chain[n-1].Image
	}
	trusted := func(p string) bool { return p == "" || event.Protected(p) || event.OneDrive(p) }
	installed = image != "" && trusted(image) && trusted(parent)
	for _, n := range chain {
		installed = installed && trusted(n.Image)
	}
	if e.Kind != event.ProcessStart && b.RunsAnything[event.ExeName(image)] {
		installed = false // an interpreter does what it is told, wherever it is installed
	}
	switch e.Kind {
	case event.ProcessStart:
		// Interpreters started from the desktop are for UserOpened to judge:
		// a shortcut or a downloaded script starts them exactly the same way.
		if bh.Class == b.ScriptExec && (e.ParentName() == "explorer.exe" || b.ScriptHosts[e.ParentName()]) {
			installed = false
		}
		switch e.ParentName() {
		case "explorer.exe", "windowsterminal.exe", "openconsole.exe":
			opened = event.Protected(image) && bh.Class == b.ScriptExec && !reCarriesScript.MatchString(e.CommandLine)
		}
	case event.Registry:
		itself = detect.RegistersItself(e) ||
			// Services are written by services.exe on somebody's behalf: fine
			// when what they run is itself installed.
			(e.Name() == "services.exe" && event.Protected(image) && protectedCommand(e.Value))
	}
	return installed, opened, itself
}

// protectedCommand reports whether a service command line runs a program
// from a protected folder, in any of the ways Windows writes such paths.
func protectedCommand(v string) bool {
	v = strings.ToLower(strings.Trim(v, `" `))
	v = strings.TrimPrefix(v, `\??\`)
	for _, p := range []string{`%systemroot%`, `\systemroot`, `%windir%`} {
		v = strings.Replace(v, p, `c:\windows`, 1)
	}
	v = strings.Replace(v, `%programfiles%`, `c:\program files`, 1)
	if strings.HasPrefix(v, `system32\`) {
		v = `c:\windows\` + v
	}
	exe := strings.TrimPrefix(v, `c:\windows\system32\`)
	for _, host := range []string{"cmd", "powershell", "rundll32", "mshta", "regsvr32", "wscript", "cscript", `windowspowershell\`} {
		if strings.HasPrefix(exe, host) {
			return false // the interpreter is installed; what it runs may not be
		}
	}
	return event.Protected(v)
}

// fold creates or extends the finding for an origin.
func (s *Engine) fold(e event.Event, in intent.Intent, a Assessment, originKey, origin string, names []string) *Update {
	s.mu.Lock()
	defer s.mu.Unlock()

	terms := a.Terms
	sig := Signal{Time: e.Time, Behaviour: a.Behaviour, Score: a.Score,
		Divergence: a.Divergence.Score, Novelty: a.Novelty.Score, Detections: a.Detections, Terms: &terms}

	// Fold into the origin's finding while its window is open, whatever its
	// status: once the user has said "that was me", follow-up activity from
	// the same program joins that answered finding instead of asking again.
	f, ok := s.byOrigin[originKey]
	if ok && e.Time.Sub(f.Updated) > CorrelateWindow {
		ok = false
	}
	up := &Update{}
	if !ok {
		s.compactLocked(e.Time)
		s.nextID++
		f = &Finding{ID: fmt.Sprintf("F-%05d", s.nextID), Created: e.Time, Status: StatusOpen,
			OriginKey: originKey, Origin: origin}
		s.findings = append(s.findings, f)
		s.byOrigin[originKey] = f
		s.byID[f.ID] = f
		up.New = true
	}
	before := f.Severity

	f.Updated, f.ProcessKey, f.Lineage = e.Time, e.Key, names
	f.Signals = append(f.Signals, sig)
	if len(f.Signals) > maxSignals {
		f.Signals = f.Signals[len(f.Signals)-maxSignals:]
	}
	if len(f.Events) < maxEvidenceItems {
		f.Events = append(f.Events, e)
	}
	if a.Score >= f.Score {
		// The strongest signal speaks for the finding.
		f.Score, f.Intent = a.Score, in
		f.Divergence, f.Novelty = a.Divergence.Score, a.Novelty.Score
		f.Summary = a.Divergence.Explanation
	}
	for _, d := range a.Detections {
		if !hasRule(f.Detections, d) {
			f.Detections = append(f.Detections, d)
		}
		if !hasStr(f.Techniques, d.Technique) {
			f.Techniques = append(f.Techniques, d.Technique)
		}
	}
	if !hasClass(f.Behaviours, a.Behaviour.Class) {
		f.Behaviours = append(f.Behaviours, a.Behaviour.Class)
	}
	// Several distinct suspicious behaviours from one origin are stronger
	// together than apart: each extra one adds a little, up to +0.15.
	// Ordinary process starts and connections do not count towards this.
	combined := math.Min(1, f.Score+0.05*float64(min(3, max(0, suspicious(f.Behaviours)-1))))
	f.Score = math.Round(math.Max(f.Score, combined)*100) / 100
	f.Severity = SeverityOf(f.Score)
	f.Title = titleOf(f)
	f.Explanation = explain(f, a)
	f.Risk = grc.Rate(f.Score, grc.Worst(f.Behaviours))
	f.Controls = grc.Controls(f.Behaviours...)

	up.Finding = *f
	up.Escalated = !up.New && Rank(f.Severity) > Rank(before)
	return up
}

// compactLocked bounds memory on long runs: correlation windows that have
// closed are forgotten, and beyond maxFindings the oldest closed findings
// leave memory (they remain in the evidence log). Caller holds mu.
func (s *Engine) compactLocked(now time.Time) {
	for k, f := range s.byOrigin {
		if now.Sub(f.Updated) > CorrelateWindow {
			delete(s.byOrigin, k)
		}
	}
	if len(s.findings) <= maxFindings {
		return
	}
	kept := s.findings[:0]
	drop := len(s.findings) - maxFindings
	for _, f := range s.findings {
		if drop > 0 && f.Status != StatusOpen && f.Status != StatusConfirmed {
			delete(s.byID, f.ID)
			drop--
			continue
		}
		kept = append(kept, f)
	}
	clear(s.findings[len(kept):])
	s.findings = kept
}

// RaiseIntegrity records a self-integrity finding: one of Palamedes' own
// sensors went silent or failed. Fail closed: this is high severity, because
// an attacker's first move is often to blind the defender.
func (s *Engine) RaiseIntegrity(sensor, state, detail string, at time.Time, in intent.Intent) Update {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A sensor that fails again shortly after is the same story.
	if f, ok := s.byOrigin["sensor:"+sensor]; ok && f.Active() && at.Sub(f.Updated) <= CorrelateWindow {
		f.Updated = at
		f.Signals = append(f.Signals, Signal{Time: at, Behaviour: b.Behaviour{Class: b.DefenseEvasion, Summary: "sensor " + state}, Score: 0.7})
		if len(f.Signals) > maxSignals {
			f.Signals = f.Signals[len(f.Signals)-maxSignals:]
		}
		return Update{Finding: *f}
	}
	s.nextID++
	f := &Finding{
		ID: fmt.Sprintf("F-%05d", s.nextID), Created: at, Updated: at, Status: StatusOpen,
		Score: 0.7, Severity: High, OriginKey: "sensor:" + sensor, Origin: "Palamedes sensor " + sensor,
		Title:   fmt.Sprintf("Sensor %s is %s", sensor, statePhrase(state)),
		Summary: fmt.Sprintf("Palamedes' %s sensor is %s: %s. Its data is untrusted until it recovers.", sensor, statePhrase(state), detail),
		Intent:  in, Behaviours: []b.Class{b.DefenseEvasion},
		Signals: []Signal{{Time: at, Behaviour: b.Behaviour{Class: b.DefenseEvasion, Summary: "sensor " + state}, Score: 0.7}},
	}
	f.Explanation = []string{
		f.Summary,
		"Fail closed: silence from a sensor is never treated as safety.",
		"Possible causes: the sensor service was stopped or uninstalled, its event channel was disabled, or the machine is under heavy load.",
	}
	f.Risk = grc.Rate(f.Score, b.DefenseEvasion)
	f.Controls = grc.Controls(b.DefenseEvasion)
	s.findings = append(s.findings, f)
	s.byID[f.ID], s.byOrigin[f.OriginKey] = f, f
	return Update{Finding: *f, New: true}
}

// Finding returns a snapshot of the finding with id. Snapshots are copies
// taken under the lock, so callers (the API, the UI) never race the engine.
func (s *Engine) Finding(id string) (Finding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byID[id]
	if !ok {
		return Finding{}, false
	}
	return *f, true
}

// Findings returns snapshots newest first, optionally only active ones.
func (s *Engine) Findings(openOnly bool) []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, 0, len(s.findings))
	for i := len(s.findings) - 1; i >= 0; i-- {
		if !openOnly || s.findings[i].Active() {
			out = append(out, *s.findings[i])
		}
	}
	return out
}

// Mutate runs fn on a finding under the engine's lock and returns the
// resulting snapshot.
func (s *Engine) Mutate(id string, fn func(*Finding)) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byID[id]
	if !ok {
		return Finding{}, fmt.Errorf("security: no finding %s", id)
	}
	fn(f)
	return *f, nil
}

// Restore re-adds findings loaded from the evidence log at start-up.
func (s *Engine) Restore(fs []*Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sort.Slice(fs, func(i, j int) bool { return fs[i].Created.Before(fs[j].Created) })
	for _, f := range fs {
		if _, dup := s.byID[f.ID]; dup {
			continue
		}
		s.findings = append(s.findings, f)
		s.byID[f.ID] = f
		var n int
		if _, err := fmt.Sscanf(f.ID, "F-%d", &n); err == nil && n > s.nextID {
			s.nextID = n
		}
	}
}

// Reset forgets every finding ("delete my data").
func (s *Engine) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings, s.byOrigin, s.byID, s.nextID = nil, map[string]*Finding{}, map[string]*Finding{}, 0
}

// Posture returns a 0…100 health score from open findings: 100 is a quiet
// machine, each open finding subtracts by severity.
func (s *Engine) Posture() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := 100.0
	for _, f := range s.findings {
		if f.Status != StatusOpen && f.Status != StatusConfirmed {
			continue
		}
		switch f.Severity {
		case Critical:
			p -= 30
		case High:
			p -= 18
		case Medium:
			p -= 8
		case Low:
			p -= 2
		}
	}
	return int(math.Max(0, p))
}

// background reports whether a chain runs under services rather than the
// interactive session.
func background(names []string) bool {
	svc, user := false, false
	for _, n := range names {
		switch n {
		case "services.exe", "svchost.exe", "wininit.exe", "taskhostw.exe", "tiworker.exe", "trustedinstaller.exe":
			svc = true
		case "explorer.exe", "userinit.exe", "sihost.exe":
			user = true
		}
	}
	return svc && !user
}

// originOf returns the correlation key and name of the user-facing origin.
func originOf(chain []graph.Node, names []string, e event.Event) (string, string) {
	for i, n := range names {
		if !b.SystemRoots[n] {
			return chain[i].Key, n
		}
	}
	if e.Key != "" {
		return e.Key, e.Name()
	}
	return "host", "this computer"
}

func titleOf(f *Finding) string {
	if len(f.Detections) > 0 {
		best := f.Detections[0]
		for _, d := range f.Detections {
			if d.Severity > best.Severity {
				best = d
			}
		}
		return best.Name
	}
	var top Signal
	for _, sg := range f.Signals {
		if sg.Score >= top.Score {
			top = sg
		}
	}
	return "Unexpected: " + top.Behaviour.Summary
}

func explain(f *Finding, a Assessment) []string {
	var out []string
	out = append(out, f.Summary)
	if f.Intent.Label != "" {
		out = append(out, fmt.Sprintf("Intent estimate: %s, %d%% confidence (%s).",
			f.Intent.Label, int(f.Intent.Confidence*100+0.5), strings.Join(f.Intent.Reasons, "; ")))
	}
	for _, r := range a.Divergence.Reasons {
		out = append(out, capitalize(r)+".")
	}
	if a.Novelty.Score >= 0.5 && a.Novelty.Reason != "" {
		out = append(out, "New for this machine: "+a.Novelty.Reason+".")
	}
	for _, d := range f.Detections {
		damp := ""
		if !d.Intrinsic {
			damp = " (contextual: weighed against intent)"
		}
		out = append(out, fmt.Sprintf("Matches %s, MITRE ATT&CK %s%s: %s.", d.Name, d.Technique, damp, d.Reason))
	}
	if len(f.Lineage) > 0 {
		out = append(out, "Process lineage: "+strings.Join(f.Lineage, " → ")+".")
	}
	if len(f.Behaviours) > 1 {
		cls := make([]string, len(f.Behaviours))
		for i, c := range f.Behaviours {
			cls[i] = strings.ReplaceAll(string(c), "_", " ")
		}
		out = append(out, fmt.Sprintf("%d related behaviours from %s: %s.", len(f.Behaviours), f.Origin, strings.Join(cls, ", ")))
	}
	return out
}

// statePhrase turns a health state into words ("error" → "failing").
func statePhrase(state string) string {
	if state == "error" {
		return "failing"
	}
	return state
}

// suspicious counts the behaviour classes that are notable on their own.
func suspicious(cs []b.Class) int {
	n := 0
	for _, c := range cs {
		if c != b.ProcessExec && c != b.NetworkOut {
			n++
		}
	}
	return n
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func hasRule(ds []detect.Detection, d detect.Detection) bool {
	for _, x := range ds {
		if x.Rule == d.Rule {
			return true
		}
	}
	return false
}

func hasStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func hasClass(cs []b.Class, c b.Class) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}
