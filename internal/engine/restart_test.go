// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/restart_test.go
//  Description:  What must survive a restart (decisions, evidence links,
//                waiting questions, recent events), what must not (deleted
//                data), and waking from sleep without false alarms.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/config"
	"palamedes/internal/event"
	"palamedes/internal/security"
)

func open(t *testing.T, dir string) *Engine {
	t.Helper()
	e, err := New(Config{DataDir: dir, Mode: action.Assist, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// raise makes a high finding from a program of its own and returns its ID.
func raise(t *testing.T, e *Engine, key string) string {
	t.Helper()
	before := len(e.Security.Findings(false))
	err := e.Ingest(event.Event{Time: time.Now(), Source: "sysmon", Host: "PC", User: `PC\u`, Kind: event.ProcessOpen, Key: key,
		PID: 77, Image: `C:\Users\u\Downloads\` + key + `.exe`, TargetImage: sys32 + "lsass.exe", Access: "0x1010"})
	if err != nil {
		t.Fatal(err)
	}
	fs := e.Security.Findings(false)
	if len(fs) != before+1 {
		t.Fatalf("%d findings, want %d", len(fs), before+1)
	}
	return fs[0].ID
}

func TestDecisionsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir)
	closed, waiting := raise(t, e, "a"), raise(t, e, "b")
	if _, err := e.Dismiss(closed); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}

	e = open(t, dir)
	f, _ := e.Security.Finding(closed)
	if f.Status != security.StatusDismissed {
		t.Errorf("a closed finding came back as %q", f.Status)
	}
	f, _ = e.Security.Finding(waiting)
	if len(f.EvidenceSeq) == 0 {
		t.Error("a finding lost its evidence records")
	}
	// The new question must belong to this finding, not to another one
	// that happens to have the same number.
	qs := e.Assist.List(true)
	if len(qs) != 1 || qs[0].FindingID != waiting || qs[0].ID != f.QuestionID || qs[0].Interrupt {
		t.Errorf("waiting questions after a restart: %+v (finding points to %q)", qs, f.QuestionID)
	}
	fresh := raise(t, e, "c")
	g, _ := e.Security.Finding(fresh)
	if g.QuestionID == f.QuestionID || g.QuestionID == "" {
		t.Errorf("two findings share question %q", g.QuestionID)
	}
	if len(e.Journal.Recent(10)) < 3 {
		t.Error("recent activity is empty after a restart")
	}

	if err := e.DeleteData(false); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = open(t, dir)
	defer e.Close()
	if n := len(e.Security.Findings(false)); n != 0 {
		t.Errorf("%d deleted findings came back after a restart", n)
	}
}

func TestSleepIsNotASilentSensor(t *testing.T) {
	e := open(t, t.TempDir())
	defer e.Close()
	start := time.Now()
	e.Health.Register("sysmon", 15*time.Second, start)
	e.housekeeping(start, 1)
	woke := start.Add(8 * time.Hour)
	e.housekeeping(woke, 2)
	if n := len(e.Security.Findings(false)); n != 0 {
		t.Fatalf("waking up raised %d findings", n)
	}
	for i := 1; i <= 20; i++ {
		e.housekeeping(woke.Add(time.Duration(i)*time.Second), uint64(2+i))
	}
	if n := len(e.Security.Findings(false)); n != 1 {
		t.Fatalf("a sensor that stays silent after waking raised %d findings, want 1", n)
	}
}

// TestKeyStaysWithItsAddress: changing the AI address must not send the key
// entered for the old one to the new one.
func TestKeyStaysWithItsAddress(t *testing.T) {
	e := open(t, t.TempDir())
	defer e.Close()
	s := e.Settings()
	s.AI = config.AI{Provider: config.AIOpenAI, URL: "https://api.one.example/v1", Model: "m", RemoteConsent: true}
	key := "sk-secret"
	if err := e.SetSettingsWith(s, SecretUpdate{AIKey: &key}); err != nil {
		t.Fatal(err)
	}
	s.AI.Model = "n"
	if err := e.SetSettings(s); err != nil || !e.Settings().AI.HasKey {
		t.Fatalf("changing the model lost the key (%v)", err)
	}
	s.AI.URL = "https://api.two.example/v1"
	if err := e.SetSettings(s); err != nil || e.Settings().AI.HasKey {
		t.Fatalf("the key moved to another address (%v)", err)
	}
}
