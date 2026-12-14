// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/security/security_test.go
//  Description:  Tests for correlation and memory bounds: activity from one
//                origin stays one finding, and long runs do not grow without
//                limit, and score terms add up.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package security

import (
	"fmt"
	"testing"
	"time"

	"palamedes/internal/baseline"
	"palamedes/internal/event"
	"palamedes/internal/graph"
	"palamedes/internal/intent"
)

const ps = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

func script(at time.Time, key string) event.Event {
	return event.Event{Time: at, Kind: event.ProcessStart, Source: "t", Key: key, ParentKey: "word:" + key,
		Image: ps, ParentImage: `C:\Office\WINWORD.EXE`, CommandLine: "powershell -nop"}
}

func newEngine() (*Engine, *graph.Graph) {
	g := graph.New()
	return New(g, baseline.New()), g
}

var reading = intent.Intent{Label: "working on documents", Class: intent.Documents, Confidence: 0.8}

func TestOneOriginOneFinding(t *testing.T) {
	s, g := newEngine()
	t0 := time.Now()
	for i := 0; i < 5; i++ {
		e := script(t0.Add(time.Duration(i)*time.Second), "a")
		e.Key = fmt.Sprintf("a%d", i)
		e.ParentKey = "word:a"
		g.Add(event.Event{Time: t0, Kind: event.ProcessStart, Source: "t", Key: "word:a", Image: `C:\Office\WINWORD.EXE`})
		g.Add(e)
		s.Analyze(e, reading)
	}
	if n := len(s.Findings(false)); n != 1 {
		t.Fatalf("five script hosts from one Word window should be one finding, got %d", n)
	}
}

func TestCorrelationWindowCloses(t *testing.T) {
	s, g := newEngine()
	t0 := time.Now()
	for _, at := range []time.Time{t0, t0.Add(CorrelateWindow + time.Minute)} {
		e := script(at, "a")
		g.Add(e)
		s.Analyze(e, reading)
	}
	if n := len(s.Findings(false)); n != 2 {
		t.Fatalf("activity after the window should start a new finding, got %d", n)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	s, g := newEngine()
	t0 := time.Now()
	for i := 0; i < maxFindings+50; i++ {
		key := fmt.Sprintf("p%d", i)
		e := script(t0.Add(time.Duration(i)*time.Second), key)
		g.Add(e)
		if _, up := s.Analyze(e, reading); up != nil {
			_, _ = s.Mutate(up.Finding.ID, func(f *Finding) { f.Status = StatusDismissed })
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.findings) > maxFindings+1 {
		t.Fatalf("%d findings in memory, bound is %d", len(s.findings), maxFindings)
	}
	if len(s.byOrigin) > 700 { // only the last ten minutes' origins stay open
		t.Fatalf("%d correlation windows kept open", len(s.byOrigin))
	}
}

// The recorded terms must reproduce the score: the dashboard's score
// breakdown is only honest if it adds up.
func TestTermsReproduceScore(t *testing.T) {
	s, g := newEngine()
	e := script(time.Now(), "t")
	g.Add(e)
	a, up := s.Analyze(e, reading)
	if up == nil {
		t.Fatal("a script host from Word should report")
	}
	tm := a.Terms
	got := (1 - (1-tm.Intent)*(1-tm.Detection)*(1-tm.Novelty)) * tm.Familiar
	if d := got - a.Score; d > 0.006 || d < -0.006 {
		t.Fatalf("terms give %.4f, score is %.2f", got, a.Score)
	}
	if sig := up.Finding.Signals[0]; sig.Terms == nil || *sig.Terms != tm {
		t.Fatalf("signal did not keep its terms: %+v", sig.Terms)
	}
}
