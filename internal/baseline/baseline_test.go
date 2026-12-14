// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/baseline/baseline_test.go
//  Description:  Tests for the personal baseline: novelty falls with
//                familiarity, feedback counts extra, state survives a save,
//                and stability needs a full week.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package baseline

import (
	"path/filepath"
	"testing"
	"time"

	"palamedes/internal/event"
)

func spawn(at time.Time, parent, child string) event.Event {
	return event.Event{Time: at, Kind: event.ProcessStart, Source: "t", Key: "k", Image: child, ParentImage: parent}
}

func TestNoveltyFallsWithFamiliarity(t *testing.T) {
	b := New()
	e := spawn(time.Now(), `C:\code.exe`, `C:\go.exe`)
	if n := b.Score(e); n.Score != 1 {
		t.Fatalf("never-seen behaviour should be fully novel, got %.2f", n.Score)
	}
	for i := 0; i < 9; i++ {
		b.Learn(e)
	}
	if n := b.Score(e); n.Score > 0.11 {
		t.Fatalf("seen nine times should be routine, got %.2f (%s)", n.Score, n.Reason)
	}
}

func TestFeedbackCountsExtra(t *testing.T) {
	b := New()
	e := spawn(time.Now(), `C:\a.exe`, `C:\b.exe`)
	b.MarkExpected(e)
	if n := b.Score(e); n.Score > 0.2 {
		t.Fatalf("one 'that was me' should quiet the pattern, got %.2f", n.Score)
	}
}

func TestSaveLoadAndStability(t *testing.T) {
	b := New()
	t0 := time.Now().Add(-8 * 24 * time.Hour)
	for d := 0; d <= 8; d++ {
		b.Learn(spawn(t0.Add(time.Duration(d)*24*time.Hour), `C:\explorer.exe`, `C:\chrome.exe`))
	}
	if !b.Status().Stable {
		t.Fatalf("eight days of repeated behaviour should be stable: %+v", b.Status())
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status().Features != b.Status().Features {
		t.Fatal("baseline changed across save and load")
	}
	if fresh := New(); fresh.Status().Stable {
		t.Fatal("an empty baseline cannot be stable")
	}
}
