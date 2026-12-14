// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/store/store_test.go
//  Description:  Tests for the day-partitioned journal: append, recent reads,
//                replay after restart, retention and deletion.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package store

import (
	"testing"
	"time"

	"palamedes/internal/event"
)

func ev(t time.Time, k event.Kind) event.Event {
	return event.Event{Time: t, Kind: k, Source: "t", Key: "p", Image: "x.exe", DestIP: "1.2.3.4"}
}

func TestAppendRecentReplay(t *testing.T) {
	dir := t.TempDir()
	j, err := Open(dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 20; i++ {
		k := event.ProcessStart
		if i%2 == 0 {
			k = event.Network
		}
		if err := j.Append(ev(now.Add(time.Duration(i)*time.Second), k)); err != nil {
			t.Fatal(err)
		}
	}
	if r := j.Recent(5); len(r) != 5 || !r[0].Time.After(r[1].Time) {
		t.Fatal("Recent should return the newest events first")
	}
	if r := j.Recent(100, event.Network); len(r) != 8 { // ring holds 16, half are network
		t.Fatalf("kind filter returned %d", len(r))
	}
	_ = j.Close()

	j2, _ := Open(dir, 16)
	n := 0
	_ = j2.Replay(now.Add(-time.Hour), func(event.Event) error { n++; return nil })
	if n != 20 {
		t.Fatalf("replay after restart saw %d of 20 events", n)
	}
}

func TestPruneAndDelete(t *testing.T) {
	j, _ := Open(t.TempDir(), 16)
	now := time.Now()
	_ = j.Append(ev(now.Add(-40*24*time.Hour), event.Network))
	_ = j.Append(ev(now, event.Network))
	if removed, err := j.Prune(now, 30*24*time.Hour); err != nil || removed != 1 {
		t.Fatalf("prune removed %d (%v), want 1", removed, err)
	}
	if err := j.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if st := j.Stats(); st.Files != 0 || len(j.Recent(10)) != 0 {
		t.Fatalf("data left after DeleteAll: %+v", st)
	}
}
