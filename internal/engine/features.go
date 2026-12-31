// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/features.go
//  Description:  The analyst's tools around the core loop: case notes, allow
//                rules, search, ATT&CK coverage, runtime health against the
//                plan's budgets, a Markdown case file per finding, and an
//                optional local-AI narration that rephrases an explanation
//                (never detects, never decides; ADR 0005).
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"palamedes/internal/ai"
	b "palamedes/internal/behaviour"
	"palamedes/internal/config"
	"palamedes/internal/detect"
	"palamedes/internal/event"
	"palamedes/internal/evidence"
	"palamedes/internal/forward"
	"palamedes/internal/platform"
	"palamedes/internal/secrets"
	"palamedes/internal/security"
	"palamedes/internal/version"
)

// record appends an evidence record and publishes it.
func (e *Engine) record(kind, ref string, data any) {
	e.chainMu.RLock()
	r, err := e.chain.Append(kind, ref, data)
	e.chainMu.RUnlock()
	if err != nil {
		e.log.Error("evidence append failed", "kind", kind, "err", err)
		return
	}
	e.Bus.Publish("evidence", r)
}

// ── Case notes ───────────────────────────────────────────────────────────────

// AddNote adds a note to a finding's case. Notes are evidence too.
func (e *Engine) AddNote(id, text string) (security.Finding, error) {
	text = strings.TrimSpace(text)
	if text == "" || len([]rune(text)) > 2000 {
		return security.Finding{}, errors.New("a note needs 1 to 2,000 characters")
	}
	n := security.Note{Time: time.Now().UTC(), Text: text}
	f, err := e.Security.Mutate(id, func(x *security.Finding) { x.Notes = append(x.Notes, n) })
	if err != nil {
		return f, err
	}
	e.record(evidence.KindNote, id, n)
	e.Bus.Publish("finding", f)
	return f, nil
}

// ── Allow rules ──────────────────────────────────────────────────────────────

func (e *Engine) allowPath() string { return filepath.Join(e.cfg.DataDir, "allow.json") }

func (e *Engine) loadAllows() {
	data, err := os.ReadFile(e.allowPath())
	if err != nil {
		return
	}
	var rs []security.AllowRule
	if err := json.Unmarshal(data, &rs); err != nil {
		aside, _ := platform.SetAside(e.allowPath())
		e.log.Error("the allow rules were damaged and are not applied", "err", err, "kept", aside)
		return
	}
	e.Security.SetAllows(rs)
}

func (e *Engine) saveAllows() error {
	data, err := json.MarshalIndent(e.Security.Allows(), "", "  ")
	if err != nil {
		return err
	}
	return platform.WriteFile(e.allowPath(), data)
}

// AllowRequest is what the dashboard sends to create a rule.
type AllowRequest struct {
	FindingID string    `json:"finding_id"`
	Program   string    `json:"program"`
	Classes   []b.Class `json:"classes"`
	Days      int       `json:"days"` // 0: never expires
	Reason    string    `json:"reason"`
}

// Allow creates an allow rule. Created from a finding, the finding is
// closed as "allowed" and its pending actions are rejected.
func (e *Engine) Allow(req AllowRequest) (security.AllowRule, error) {
	if req.Days < 0 || req.Days > 365 {
		return security.AllowRule{}, errors.New("allow: duration must be 0 (no expiry) to 365 days")
	}
	// A finding that holds an intrinsic detection, credential access or
	// anti-forensics is never closed by an allow rule (ADR 0008): it is
	// answered, closed or contained instead.
	if req.FindingID != "" {
		f, ok := e.Security.Finding(req.FindingID)
		if !ok {
			return security.AllowRule{}, errors.New("allow: no such finding")
		}
		if why := unallowable(f); why != "" {
			return security.AllowRule{}, fmt.Errorf("allow: %s cannot be allowed (%s); close it or answer its question instead", f.ID, why)
		}
	}
	now := time.Now().UTC()
	r := security.AllowRule{Program: req.Program, Classes: req.Classes, Reason: req.Reason, FindingID: req.FindingID}
	if req.Days > 0 {
		r.Expires = now.Add(time.Duration(req.Days) * 24 * time.Hour)
	}
	r, err := e.Security.AddAllow(r, now)
	if err != nil {
		return r, err
	}
	if err := e.saveAllows(); err != nil {
		return r, err
	}
	e.record(evidence.KindConfig, r.ID, map[string]any{"allow_rule": r})
	if req.FindingID != "" {
		if f, err := e.Security.Mutate(req.FindingID, func(x *security.Finding) {
			x.Status, x.Verdict = security.StatusDismissed, "allowed by "+r.ID
		}); err == nil {
			e.Actions.RejectForFinding(f.ID)
			e.record(evidence.KindFeedback, f.ID, map[string]any{"finding": f.ID, "answer": f.Verdict, "status": f.Status})
			e.Bus.Publish("finding", f)
		}
	}
	e.Bus.Publish("allow", e.Security.Allows())
	return r, nil
}

// unallowable says why a finding may not be closed by an allow rule, or "".
func unallowable(f security.Finding) string {
	for _, d := range f.Detections {
		if d.Intrinsic {
			return "it matched " + d.Technique + " " + d.Name + ", an intrinsic detection"
		}
	}
	for _, c := range f.Behaviours {
		if c == b.CredentialAccess || c == b.DefenseEvasion {
			return "it involves " + strings.ReplaceAll(string(c), "_", " ")
		}
	}
	return ""
}

// RemoveAllow deletes a rule.
func (e *Engine) RemoveAllow(id string) error {
	if err := e.Security.RemoveAllow(id); err != nil {
		return err
	}
	if err := e.saveAllows(); err != nil {
		return err
	}
	e.record(evidence.KindConfig, id, map[string]string{"allow_rule_removed": id})
	e.Bus.Publish("allow", e.Security.Allows())
	return nil
}

// ── Search ───────────────────────────────────────────────────────────────────

// SearchResult groups matches by kind.
type SearchResult struct {
	Findings []security.Finding `json:"findings"`
	Events   []event.Event      `json:"events"`
}

// Search finds a case-insensitive phrase in findings (title, origin, id,
// techniques, lineage) and recent events (programs, command lines, paths,
// destinations).
func (e *Engine) Search(q string, limit int) SearchResult {
	q = strings.ToLower(strings.TrimSpace(q))
	res := SearchResult{Findings: []security.Finding{}, Events: []event.Event{}}
	if len(q) < 2 {
		return res
	}
	for _, f := range e.Security.Findings(false) {
		hay := strings.ToLower(strings.Join(append(append([]string{f.ID, f.Title, f.Origin, f.Summary}, f.Techniques...), f.Lineage...), " "))
		if strings.Contains(hay, q) {
			res.Findings = append(res.Findings, f)
			if len(res.Findings) >= limit {
				break
			}
		}
	}
	for _, ev := range e.Journal.Recent(5000) {
		hay := strings.ToLower(strings.Join([]string{ev.Image, ev.CommandLine, ev.Path, ev.DestHost, ev.DestIP, ev.App, ev.Category, ev.ParentImage, ev.TargetImage, ev.Value}, " "))
		if strings.Contains(hay, q) {
			res.Events = append(res.Events, ev)
			if len(res.Events) >= limit {
				break
			}
		}
	}
	return res
}

// ── ATT&CK coverage ──────────────────────────────────────────────────────────

// Technique is one cell of the coverage matrix.
type Technique struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Tactic    string    `json:"tactic"`
	Rules     []string  `json:"rules"`
	Intrinsic bool      `json:"intrinsic"`
	Hits      int       `json:"hits"`               // findings that matched it
	Severity  string    `json:"severity,omitempty"` // highest severity seen
	Last      time.Time `json:"last,omitempty"`
}

// Coverage is the ATT&CK matrix: tactics as columns, techniques as cells.
type Coverage struct {
	Tactics    []string    `json:"tactics"`
	Techniques []Technique `json:"techniques"`
	Rules      int         `json:"rules"`
}

// Coverage maps the detection rules onto ATT&CK and lights the techniques
// that findings have actually matched.
func (e *Engine) Coverage() Coverage {
	byID := map[string]*Technique{}
	var order []string
	for _, r := range detect.Rules {
		t, ok := byID[r.Technique]
		if !ok {
			t = &Technique{ID: r.Technique, Name: detect.Techniques[r.Technique], Tactic: r.Tactic}
			byID[r.Technique] = t
			order = append(order, r.Technique)
		}
		t.Rules = append(t.Rules, r.ID)
		t.Intrinsic = t.Intrinsic || r.Intrinsic
	}
	for _, f := range e.Security.Findings(false) {
		for _, d := range f.Detections {
			t, ok := byID[d.Technique]
			if !ok {
				continue
			}
			t.Hits++
			if security.Rank(f.Severity) > security.Rank(t.Severity) {
				t.Severity = f.Severity
			}
			if f.Updated.After(t.Last) {
				t.Last = f.Updated
			}
		}
	}
	c := Coverage{Tactics: detect.Tactics, Rules: len(detect.Rules)}
	for _, id := range order {
		c.Techniques = append(c.Techniques, *byID[id])
	}
	return c
}

// ── Runtime health against the plan's budgets ───────────────────────────────

// Budget is one measured target from the plan (section 13).
type Budget struct {
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	Limit  float64 `json:"limit"`
	Unit   string  `json:"unit"`
	Within bool    `json:"within"`
}

// HealthReport is the Health view.
type HealthReport struct {
	Budgets    []Budget `json:"budgets"`
	Goroutines int      `json:"goroutines"`
	HeapBytes  uint64   `json:"heap_bytes"`
	GCRuns     uint32   `json:"gc_runs"`
	LatencyP50 float64  `json:"latency_p50_ms"`
	LatencyP95 float64  `json:"latency_p95_ms"`
	LatencyMax float64  `json:"latency_max_ms"`
	Processed  int      `json:"processed"` // events in the latency sample
	DiskPerDay float64  `json:"disk_per_day_bytes"`
	Uptime     float64  `json:"uptime_secs"`
}

func (e *Engine) noteLatency(d time.Duration) {
	e.statsMu.Lock()
	e.latency[e.latN%len(e.latency)] = d
	e.latN++
	e.statsMu.Unlock()
}

func (e *Engine) sampleCPU(now time.Time) {
	used := platform.CPUTime()
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	if !e.cpuAt.IsZero() {
		if wall := now.Sub(e.cpuAt); wall > 0 {
			e.cpuPct = float64(used-e.cpuLast) / float64(wall) * 100
		}
	}
	e.cpuAt, e.cpuLast = now, used
}

// SelfHealth measures Palamedes itself against its budgets.
func (e *Engine) SelfHealth() HealthReport {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	h := HealthReport{Goroutines: runtime.NumGoroutine(), HeapBytes: ms.HeapAlloc, GCRuns: ms.NumGC,
		Uptime: time.Since(e.started).Seconds()}

	e.statsMu.Lock()
	n := min(e.latN, len(e.latency))
	lat := append([]time.Duration(nil), e.latency[:n]...)
	cpu := e.cpuPct
	e.statsMu.Unlock()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	ms2 := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	if n > 0 {
		h.LatencyP50, h.LatencyP95, h.LatencyMax = ms2(lat[n/2]), ms2(lat[n*95/100]), ms2(lat[n-1])
	}
	h.Processed = n

	st := e.Journal.Stats()
	days := 1.0
	if !st.Oldest.IsZero() {
		days = max(1, st.Newest.Sub(st.Oldest).Hours()/24+1)
	}
	h.DiskPerDay = float64(st.Bytes) / days
	b := e.Assist.Budget(e.now())

	add := func(name string, v, limit float64, unit string) {
		h.Budgets = append(h.Budgets, Budget{Name: name, Value: v, Limit: limit, Unit: unit, Within: v <= limit})
	}
	add("CPU", cpu, 2, "% of one core")
	add("Memory", float64(ms.Sys)/(1<<20), 250, "MB")
	add("Disk growth", h.DiskPerDay*30/(1<<20), 1024, "MB per 30 days")
	// High and critical findings always ask, so they cannot break the
	// budget; what the budget limits is every other interruption.
	add("Interruptions today", float64(b.Used-b.Urgent), float64(b.Limit), "questions, not counting urgent ones")
	add("Processing latency (p95)", h.LatencyP95, 10000, "ms")
	return h
}

// ── Case file ────────────────────────────────────────────────────────────────

// CaseFile renders one finding as a self-contained Markdown case.
func (e *Engine) CaseFile(id string) (string, error) {
	f, ok := e.Security.Finding(id)
	if !ok {
		return "", fmt.Errorf("no finding %s", id)
	}
	var w strings.Builder
	fmt.Fprintf(&w, "# Case %s · %s\n\n", f.ID, f.Title)
	fmt.Fprintf(&w, "**Severity** %s (score %.2f) · **Status** %s · **Risk** %d (%s) · **First seen** %s\n\n",
		f.Severity, f.Score, f.Status, f.Risk.Score, f.Risk.Level, f.Created.Local().Format("2006-01-02 15:04:05"))
	w.WriteString("## Summary\n\n" + f.Summary + "\n\n## Why\n\n")
	for _, x := range f.Explanation {
		w.WriteString("- " + x + "\n")
	}
	w.WriteString("\n## Timeline\n\n| Time | Behaviour | Score | Divergence | Detections |\n| --- | --- | --- | --- | --- |\n")
	for _, s := range f.Signals {
		var ds []string
		for _, d := range s.Detections {
			ds = append(ds, d.Technique+" "+d.Name)
		}
		fmt.Fprintf(&w, "| %s | %s | %.2f | %.2f | %s |\n", s.Time.Local().Format("15:04:05"), strings.ReplaceAll(s.Behaviour.Summary, "|", "\\|"), s.Score, s.Divergence, strings.Join(ds, "; "))
	}
	if q := e.questionFor(f.QuestionID); q != "" {
		w.WriteString("\n## Question\n\n" + q + "\n")
	}
	var acts []string
	for _, a := range e.Actions.List() {
		if a.FindingID == f.ID {
			line := fmt.Sprintf("- **%s %s** %s: %s", a.ID, a.TierName, a.Title, a.Status)
			for _, st := range a.Log {
				line += fmt.Sprintf("\n  - %s %s", st.Time.Local().Format("15:04:05"), st.Text)
			}
			acts = append(acts, line)
		}
	}
	if len(acts) > 0 {
		w.WriteString("\n## Responses\n\n" + strings.Join(acts, "\n") + "\n")
	}
	if len(f.Notes) > 0 {
		w.WriteString("\n## Notes\n\n")
		for _, n := range f.Notes {
			fmt.Fprintf(&w, "- %s · %s\n", n.Time.Local().Format("2006-01-02 15:04"), n.Text)
		}
	}
	w.WriteString("\n## Lineage\n\n" + strings.Join(f.Lineage, " → ") + "\n\n## Controls\n\n")
	for _, c := range f.Controls {
		fmt.Fprintf(&w, "- %s %s: %s\n", c.Framework, c.ID, c.Name)
	}
	w.WriteString("\n## Evidence\n\n")
	for _, seq := range f.EvidenceSeq {
		if r, ok := e.Chain().Find(seq); ok {
			fmt.Fprintf(&w, "- record %d · `%s`\n", r.Seq, r.Hash)
		}
	}
	rep := e.Verify()
	fmt.Fprintf(&w, "\nChain verified at export: %t (%d records, head `%s`).\n", rep.OK, rep.Records, rep.Head)
	return w.String(), nil
}

func (e *Engine) questionFor(id string) string {
	for _, q := range e.Assist.List(false) {
		if q.ID == id {
			ans := "not answered"
			if q.Answered != nil {
				ans = q.Answer
			}
			return fmt.Sprintf("%s (asked %s; answer: %s)", q.Text, q.Created.Local().Format("15:04:05"), ans)
		}
	}
	return ""
}

// ── AI summaries and alert forwarding ───────────────────────────────────────

// ErrNarrationOff is returned when no AI provider is configured.
var ErrNarrationOff = ai.ErrOff

// Narrate asks the configured AI provider to retell a finding in plain
// words. Only the finding's own explanation is sent. A provider off this
// computer is recorded in the evidence chain each time (kind egress).
func (e *Engine) Narrate(ctx context.Context, id string) (text, note string, err error) {
	s := e.Settings()
	if s.AI.Provider == config.AIOff {
		return "", "", ErrNarrationOff
	}
	f, ok := e.Security.Finding(id)
	if !ok {
		return "", "", fmt.Errorf("no finding %s", id)
	}
	prompt := "Finding: " + f.Title + "\nSeverity: " + f.Severity + "\n" + strings.Join(f.Explanation, "\n")
	key, _ := e.Secrets.Get(secrets.AIKey)
	if s.AI.Remote() {
		u, _, _ := config.Endpoint(s.AI.URL)
		e.record(evidence.KindEgress, f.ID, map[string]any{"to": "ai", "provider": s.AI.Provider, "host": u.Hostname(),
			"model": s.AI.Model, "sent": "finding title, severity and explanation", "bytes": len(prompt)})
	}
	text, err = e.AI.Ask(ctx, s.AI, key, prompt)
	if err != nil {
		return "", "", err
	}
	return text, ai.Describe(s.AI), nil
}

// TestAI checks a provider answers. A blank key uses the stored one, if it
// was stored for the same address. The
// test prompt carries no data about this computer.
func (e *Engine) TestAI(ctx context.Context, cfg config.AI, key string) (string, error) {
	probe := Settings(config.Defaults())
	probe.AI = cfg
	if err := probe.Validate(); err != nil {
		return "", err
	}
	if key == "" && config.SameEndpoint(cfg, e.Settings().AI) {
		key, _ = e.Secrets.Get(secrets.AIKey) // never sent to an address it was not stored for
	}
	return e.AI.Test(ctx, cfg, key)
}

// alert builds what leaves the computer about f.
func (e *Engine) alert(f security.Finding, event string) forward.Alert {
	s := e.Settings()
	dev := s.Organization.Device
	if dev == "" {
		dev, _ = os.Hostname()
	}
	return forward.Alert{Event: event, ID: f.ID, Title: f.Title, Severity: f.Severity, Score: f.Score, Status: f.Status,
		Origin: f.Origin, Techniques: f.Techniques, Summary: f.Summary, Created: f.Created, Updated: f.Updated,
		Organization: s.Organization.Name, Device: dev, Contact: s.Organization.Contact,
		Product: version.Product, Version: version.Version}
}

// forward queues alerts about f for every destination that wants them.
func (e *Engine) forward(f security.Finding, event string) {
	s := e.Settings()
	for _, d := range s.Destinations {
		if !forward.Wants(d, f.Severity) {
			continue
		}
		secret, _ := e.Secrets.Get(secrets.DestinationSecret(d.ID))
		e.Forward.Enqueue(d, secret, e.alert(f, event))
	}
}

// onForwarded records each alert that left the computer.
func (e *Engine) onForwarded(d config.Destination, a forward.Alert) {
	host := d.URL
	if u, _, err := config.Endpoint(d.URL); err == nil {
		host = u.Hostname()
	}
	e.record(evidence.KindEgress, a.ID, map[string]any{"to": d.Kind, "destination": d.Name, "host": host, "event": a.Event,
		"sent": "finding summary fields"})
}

// TestDestination sends a test alert to d now and reports the result. A
// blank secret uses the stored one.
func (e *Engine) TestDestination(ctx context.Context, d config.Destination, secret string) error {
	d.Enabled = true
	probe := Settings(config.Defaults())
	probe.Destinations = []config.Destination{d}
	if err := probe.Validate(); err != nil {
		return err
	}
	if secret == "" {
		secret, _ = e.Secrets.Get(secrets.DestinationSecret(d.ID))
	}
	a := e.alert(security.Finding{ID: "TEST", Title: "Test alert from Palamedes", Severity: "low", Status: "test",
		Origin: "palamedes", Summary: "This is a test. No finding was raised.", Created: time.Now().UTC(), Updated: time.Now().UTC()}, "test")
	return forward.Send(ctx, e.Forward.Client(), d, secret, a)
}

// Egress lists everything configured to send data off this computer, with
// delivery counts, for the Privacy page.
type Egress struct {
	Kind    string       `json:"kind"` // ai | webhook | slack | teams | syslog
	Name    string       `json:"name"`
	Host    string       `json:"host"`
	What    string       `json:"what"`
	Enabled bool         `json:"enabled"`
	Stat    forward.Stat `json:"stat"`
}

// Egresses returns the configured egress.
func (e *Engine) Egresses() []Egress {
	s := e.Settings()
	stats := e.Forward.Stats()
	out := []Egress{}
	if s.AI.Remote() {
		u, _, _ := config.Endpoint(s.AI.URL)
		out = append(out, Egress{Kind: "ai", Name: "AI summaries (" + s.AI.Model + ")", Host: u.Hostname(), Enabled: true,
			What: "A finding's title, severity and explanation, only when someone asks for a summary"})
	}
	for _, d := range s.Destinations {
		host := d.URL
		if u, _, err := config.Endpoint(d.URL); err == nil {
			host = u.Hostname()
		}
		out = append(out, Egress{Kind: d.Kind, Name: d.Name, Host: host, Enabled: d.Enabled, Stat: stats[d.ID],
			What: "Summary fields of new and escalated findings, " + d.MinSeverity + " and above"})
	}
	return out
}
