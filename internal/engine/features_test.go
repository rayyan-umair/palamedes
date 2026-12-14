// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/features_test.go
//  Description:  Tests for the analyst's tools: allow rules (and the line
//                they never cross), settings and quiet hours, notes and
//                answers surviving a restart, search, coverage, case files.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/assist"
	b "palamedes/internal/behaviour"
	"palamedes/internal/event"
	"palamedes/internal/security"
)

func medium(e *Engine) int {
	n := 0
	for _, f := range e.Security.Findings(false) {
		if security.Rank(f.Severity) >= security.Rank(security.Medium) {
			n++
		}
	}
	return n
}

func TestAllowRuleQuietsContextualActivity(t *testing.T) {
	e := newEngine(t, action.Assist)
	if _, err := e.Allow(AllowRequest{Program: "AcroRd32.exe", Classes: []b.Class{b.ScriptExec, b.NetworkOut, b.ProcessExec}, Days: 30, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range pdfDropper(time.Now()) {
		_ = e.Ingest(ev)
	}
	if n := medium(e); n != 0 {
		t.Fatalf("allowed activity still produced %d medium+ finding(s)", n)
	}
	if r := e.Security.Allows()[0]; r.Hits == 0 {
		t.Fatal("the rule recorded no hits")
	}
}

func TestAllowRuleNeverHidesIntrinsicDetections(t *testing.T) {
	e := newEngine(t, action.Assist)
	if _, err := e.Allow(AllowRequest{Program: "rundll32.exe"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Allow(AllowRequest{Program: "x.exe", Classes: []b.Class{b.CredentialAccess}}); err == nil {
		t.Fatal("credential access was accepted as an allowable class")
	}
	now := time.Now()
	_ = e.Ingest(event.Event{Time: now, Kind: event.ProcessStart, Source: "t", Key: "r", Image: `C:\Windows\System32\rundll32.exe`,
		CommandLine: `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 652 l.dmp full`})
	if medium(e) == 0 {
		t.Fatal("an LSASS dump was hidden by an allow rule")
	}
}

// An allow rule cannot be used to close a credential-theft finding.
func TestAllowRefusesIntrinsicFinding(t *testing.T) {
	e := newEngine(t, action.Assist)
	_ = e.Ingest(event.Event{Time: time.Now(), Kind: event.ProcessStart, Source: "t", Key: "r", Image: `C:\Windows\System32\rundll32.exe`,
		CommandLine: `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 652 l.dmp full`})
	fs := e.Security.Findings(false)
	if len(fs) == 0 {
		t.Fatal("no finding for an LSASS dump")
	}
	if _, err := e.Allow(AllowRequest{FindingID: fs[0].ID, Program: "rundll32.exe"}); err == nil {
		t.Fatal("an LSASS finding was allowed")
	}
	if f, _ := e.Security.Finding(fs[0].ID); !f.Active() {
		t.Fatalf("the finding was closed: %s", f.Status)
	}
	if n := len(e.Security.Allows()); n != 0 {
		t.Fatalf("%d rule(s) written for a refused request", n)
	}
}

func TestExpiredAllowRuleStopsApplying(t *testing.T) {
	e := newEngine(t, action.Assist)
	if _, err := e.Allow(AllowRequest{Program: "acrord32.exe", Days: 1}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range pdfDropper(time.Now().Add(48 * time.Hour)) {
		_ = e.Ingest(ev)
	}
	if medium(e) == 0 {
		t.Fatal("a rule kept applying after it expired")
	}
}

func TestSettingsValidationAndQuietHours(t *testing.T) {
	s := DefaultSettings()
	s.QuietStart, s.QuietEnd = "22:00", "07:30"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	at := func(h, m int) time.Time { return time.Date(2027, 5, 3, h, m, 0, 0, time.Local) }
	for _, c := range []struct {
		t    time.Time
		want bool
	}{{at(23, 0), true}, {at(3, 0), true}, {at(7, 29), true}, {at(7, 30), false}, {at(12, 0), false}} {
		if s.Quiet(c.t) != c.want {
			t.Errorf("Quiet(%s) = %v", c.t.Format("15:04"), !c.want)
		}
	}
	bad := DefaultSettings()
	bad.AI.Provider, bad.AI.URL = "ollama", "http://203.0.113.5:11434"
	if bad.Validate() == nil {
		t.Fatal("a local model on another computer was accepted")
	}
	half := DefaultSettings()
	half.QuietStart = "22:00"
	if half.Validate() == nil {
		t.Fatal("quiet hours with no end were accepted")
	}
}

func TestSettingsPersist(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e, _ := New(Config{DataDir: dir, Logger: log})
	s := e.Settings()
	s.Budget, s.QuietStart, s.QuietEnd = 5, "23:00", "06:00"
	if err := e.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	_ = e.Close()
	again, _ := New(Config{DataDir: dir, Logger: log})
	defer again.Close()
	if got := again.Settings(); got.Budget != 5 || got.QuietStart != "23:00" {
		t.Fatalf("settings did not survive a restart: %+v", got)
	}
}

func TestAnswersAndNotesSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e, _ := New(Config{DataDir: dir, Mode: action.Assist, Logger: log})
	for _, ev := range pdfDropper(time.Now()) {
		_ = e.Ingest(ev)
	}
	q := e.Assist.List(true)[0]
	if _, err := e.Answer(q.ID, assist.AnswerUnexpected); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddNote(q.FindingID, "Reimaged the laptop."); err != nil {
		t.Fatal(err)
	}
	_ = e.Close()

	again, err := New(Config{DataDir: dir, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	f, ok := again.Security.Finding(q.FindingID)
	if !ok || f.Status != security.StatusConfirmed || len(f.Notes) != 1 {
		t.Fatalf("after restart: found=%v status=%s notes=%d", ok, f.Status, len(f.Notes))
	}
}

func TestSearchCoverageAndCaseFile(t *testing.T) {
	e := newEngine(t, action.Assist)
	for _, ev := range pdfDropper(time.Now()) {
		_ = e.Ingest(ev)
	}
	res := e.Search("powershell", 10)
	if len(res.Events) == 0 || len(res.Findings) == 0 {
		t.Fatalf("search missed: %d events, %d findings", len(res.Events), len(res.Findings))
	}
	lit := 0
	for _, tq := range e.Coverage().Techniques {
		if tq.Name == "" {
			t.Fatalf("technique %s has no name", tq.ID)
		}
		if tq.Hits > 0 {
			lit++
		}
	}
	if lit == 0 {
		t.Fatal("no technique lit by the finding")
	}
	id := e.Security.Findings(true)[0].ID
	md, err := e.CaseFile(id)
	if err != nil || !strings.Contains(md, "## Timeline") || !strings.Contains(md, "Chain verified at export: true") {
		t.Fatalf("case file incomplete: %v\n%s", err, md)
	}
}

func TestTimelineRecordsDivergence(t *testing.T) {
	e := newEngine(t, action.Assist)
	t0 := time.Now()
	for _, ev := range pdfDropper(t0) {
		_ = e.Ingest(ev)
	}
	mins, intents := e.Series.Window(t0.Add(-time.Minute))
	peak := 0.0
	for _, m := range mins {
		peak = max(peak, m.Divergence)
	}
	if peak < 0.8 || len(intents) == 0 {
		t.Fatalf("timeline peak divergence %.2f, %d intent changes", peak, len(intents))
	}
}
