// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/bench_test.go
//  Description:  Benchmark of the whole per-event pipeline (journal, graph,
//                intent, series, scoring, baseline) on a simulated working
//                day, against a baseline trained on a simulated week.
//                Run: go test -bench Ingest -benchmem ./internal/engine
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"palamedes/internal/baseline"
	"palamedes/internal/collect"
	"palamedes/internal/event"
	"palamedes/internal/privacy"
)

func BenchmarkIngest(b *testing.B) {
	sim := collect.NewSimulator(7, nil, privacy.EphemeralHasher())
	week := time.Date(2027, 5, 3, 0, 0, 0, 0, time.Local)
	all := sim.TrainingWeek(week)
	trained := baseline.New()
	var day []event.Event
	for _, e := range all {
		if e.Kind == event.Health {
			continue
		}
		if e.Time.Before(week.Add(6 * 24 * time.Hour)) {
			trained.Learn(e)
		} else {
			day = append(day, e)
		}
	}
	eng, err := New(Config{DataDir: b.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		b.Fatal(err)
	}
	defer eng.Close()
	eng.SetBaseline(trained)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e := day[i%len(day)]
		e.Time = e.Time.Add(time.Duration(i/len(day)) * 24 * time.Hour)
		if err := eng.Ingest(e); err != nil {
			b.Fatal(err)
		}
	}
}
