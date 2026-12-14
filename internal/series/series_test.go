// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/series/series_test.go
//  Description:  Tests for the time series: bucketing, bounds, windows and
//                persistence.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package series

import (
	"path/filepath"
	"testing"
	"time"
)

func TestBucketsBoundsAndWindows(t *testing.T) {
	r := New()
	t0 := time.Date(2027, 5, 3, 9, 0, 0, 0, time.UTC)
	for i := 0; i < MaxMinutes+90; i++ {
		at := t0.Add(time.Duration(i) * time.Minute)
		r.Event(at, LaneProcess)
		r.Event(at.Add(10*time.Second), LaneNetwork)
	}
	r.Signal(t0.Add(time.Duration(MaxMinutes+80)*time.Minute), 0.9, 0.8)
	r.Finding(t0.Add(time.Duration(MaxMinutes+80)*time.Minute), "critical")
	if len(r.Minutes) != MaxMinutes {
		t.Fatalf("%d minutes kept, bound %d", len(r.Minutes), MaxMinutes)
	}
	if m := r.Minutes[0]; m.Events != 2 || m.Lanes[LaneProcess] != 1 || m.Lanes[LaneNetwork] != 1 {
		t.Fatalf("two events in one minute counted as %d, lanes %v", m.Events, m.Lanes)
	}
	mins, _ := r.Window(t0.Add(time.Duration(MaxMinutes+70) * time.Minute))
	if len(mins) != 20 {
		t.Fatalf("window returned %d minutes, want 20", len(mins))
	}
	hrs := r.HoursSince(t0)
	if last := hrs[len(hrs)-1]; last.Critical != 1 || last.MaxScore != 0.9 {
		t.Fatalf("hour bucket: %+v", last)
	}
	r.Intent(Intent{T: t0, Label: "developing", Class: "develop", Confidence: 0.8})
	r.Posture(t0.Add(time.Hour), 64)
	path := filepath.Join(t.TempDir(), "trends.json")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	if again := Load(path); len(again.Minutes) != len(r.Minutes) || len(again.Intents) != 1 {
		t.Fatal("series did not survive save and load")
	}
}
