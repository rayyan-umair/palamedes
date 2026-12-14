// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/intent/intent_test.go
//  Description:  Tests for the rule-based Intent Engine: activity from the
//                foreground category, confidence from input recency, "away"
//                after five quiet minutes, declared tasks and recent activity.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package intent

import (
	"testing"
	"time"

	"palamedes/internal/event"
)

func fg(at time.Time, app, cat string) event.Event {
	return event.Event{Time: at, Kind: event.Foreground, Source: "t", App: app, Category: cat}
}

func TestUnknownBeforeAnything(t *testing.T) {
	e := New()
	in := e.Current(time.Now())
	if in.Class != Unknown || in.Confidence > 0.3 {
		t.Fatalf("want low-confidence unknown before any signal, got %+v", in)
	}
}

func TestForegroundAndInputRaiseConfidence(t *testing.T) {
	e := New()
	t0 := time.Now()
	e.Observe(fg(t0, "code.exe", "development"))
	e.Observe(event.Event{Time: t0.Add(5 * time.Second), Kind: event.Input, Source: "t", ActiveSecs: 5})
	in := e.Current(t0.Add(10 * time.Second))
	if in.Class != Develop || in.Confidence < 0.75 {
		t.Fatalf("want confident develop, got %s %.2f", in.Class, in.Confidence)
	}
	stale := e.Current(t0.Add(90 * time.Second))
	if stale.Confidence >= in.Confidence {
		t.Fatalf("confidence should fall as input gets older: %.2f → %.2f", in.Confidence, stale.Confidence)
	}
}

func TestAwayAfterQuietPeriod(t *testing.T) {
	e := New()
	t0 := time.Now()
	e.Observe(fg(t0, "chrome.exe", "browser"))
	in := e.Current(t0.Add(IdleAfter + time.Second))
	if !in.Idle || in.Class != Idle {
		t.Fatalf("want idle after %s of quiet, got %+v", IdleAfter, in)
	}
}

func TestDeclaredTaskIsExpected(t *testing.T) {
	e := New()
	t0 := time.Now()
	e.Observe(fg(t0, "windowsterminal.exe", "terminal"))
	if err := e.Declare("system administration", t0, time.Hour); err != nil {
		t.Fatal(err)
	}
	in := e.Current(t0.Add(time.Second))
	if w := in.Expected()[Admin]; w != 1 {
		t.Fatalf("declared admin should be fully expected, weight %.1f", w)
	}
	if err := e.Declare("hacking the planet", t0, time.Hour); err == nil {
		t.Fatal("an unknown task was accepted")
	}
}

func TestRecentActivityStaysInPlay(t *testing.T) {
	e := New()
	t0 := time.Now()
	e.Observe(fg(t0, "setup.exe", "installer"))
	e.Observe(fg(t0.Add(30*time.Second), "chrome.exe", "browser"))
	in := e.Current(t0.Add(40 * time.Second))
	if w := in.Expected()[Install]; w == 0 || w >= 1 {
		t.Fatalf("a recent installer should still count, at reduced weight; got %.2f", w)
	}
}
