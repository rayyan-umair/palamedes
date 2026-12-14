// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/eval/harness.go
//  Description:  The evaluation harness. Divergence detection is only
//                credible if it is measured, so this replays every scripted
//                scenario through a real engine and reports:
//
//                  detection coverage   malicious scenarios reaching medium+
//                  false-positive rate  benign scenarios reaching medium+
//                  detection latency    processing time to the first medium+
//                                       finding, and scenario time to it
//                  interruptions        questions that would have popped up
//
//                Each scenario gets a fresh engine and its own copy of a
//                baseline trained on a simulated normal week, so results do
//                not depend on order. Deterministic for a given seed.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package eval measures Palamedes against scripted scenarios.
package eval

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/baseline"
	"palamedes/internal/collect"
	"palamedes/internal/engine"
	"palamedes/internal/event"
	"palamedes/internal/privacy"
	"palamedes/internal/scenario"
	"palamedes/internal/security"
	"palamedes/internal/version"
)

// Result is the outcome of one scenario.
type Result struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	Title         string   `json:"title"`
	Techniques    []string `json:"techniques,omitempty"`
	Findings      int      `json:"findings"`
	MaxSeverity   string   `json:"max_severity"`
	MaxScore      float64  `json:"max_score"`
	TopFinding    string   `json:"top_finding,omitempty"`
	Explanation   []string `json:"explanation,omitempty"`
	Alerted       bool     `json:"alerted"` // a medium-or-higher finding
	Correct       bool     `json:"correct"` // alerted on malicious, quiet on benign
	LatencyMs     float64  `json:"latency_ms,omitempty"`
	ScenarioSecs  float64  `json:"scenario_secs,omitempty"` // scenario time to first alert
	Interruptions int      `json:"interruptions"`
	Events        int      `json:"events"`
}

// Metrics summarizes a run.
type Metrics struct {
	Malicious         int      `json:"malicious"`
	Detected          int      `json:"detected"`
	DetectionRate     float64  `json:"detection_rate"`
	Benign            int      `json:"benign"`
	FalsePositives    int      `json:"false_positives"`
	FalsePositiveRate float64  `json:"false_positive_rate"`
	MeanLatencyMs     float64  `json:"mean_latency_ms"`
	MaxLatencyMs      float64  `json:"max_latency_ms"`
	BenignInterrupts  int      `json:"benign_interruptions"`
	TechniquesCovered []string `json:"techniques_covered"`
}

// Report is a full evaluation run.
type Report struct {
	Product        string    `json:"product"`
	Version        string    `json:"version"`
	Generated      time.Time `json:"generated"`
	Seed           int64     `json:"seed"`
	BaselineEvents int       `json:"baseline_events"`
	Baseline       string    `json:"baseline"`
	Metrics        Metrics   `json:"metrics"`
	Results        []Result  `json:"results"`
}

// Run evaluates every scenario.
func Run(scs []scenario.Scenario, seed int64) (Report, error) {
	rep := Report{Product: version.Product, Version: version.Version, Generated: time.Now().UTC(), Seed: seed}

	// Train a baseline on a simulated normal week.
	hasher := privacy.EphemeralHasher()
	sim := collect.NewSimulator(seed, nil, hasher)
	weekStart := time.Date(2027, 5, 3, 0, 0, 0, 0, time.Local)
	trained := baseline.New()
	for _, e := range sim.TrainingWeek(weekStart) {
		if e.Kind != event.Health {
			trained.Learn(e)
			rep.BaselineEvents++
		}
	}
	rep.Baseline = trained.Status().Explanation
	boot := sim.Boot(weekStart)
	scStart := weekStart.Add(8*24*time.Hour + 14*time.Hour)

	for _, sc := range scs {
		r, err := runOne(sc, sim.Session(), boot, trained, hasher, scStart)
		if err != nil {
			return rep, fmt.Errorf("eval %s: %w", sc.ID, err)
		}
		rep.Results = append(rep.Results, r)
	}
	rep.Metrics = summarize(rep.Results)
	return rep, nil
}

func runOne(sc scenario.Scenario, sess *scenario.Session, boot []event.Event, trained *baseline.Baseline,
	hasher *privacy.Hasher, start time.Time) (Result, error) {

	dir, err := os.MkdirTemp("", "palamedes-eval-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir)

	eng, err := engine.New(engine.Config{DataDir: dir, Mode: action.Assist, Executor: action.NewSimulator(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		return Result{}, err
	}
	defer eng.Close()
	eng.SetBaseline(trained.Clone())
	for _, e := range boot {
		eng.Graph.Add(e) // the machine was already running
	}
	if sc.Declared != "" {
		if err := eng.DeclareAt(sc.Declared, start); err != nil {
			return Result{}, err
		}
	}

	r := Result{ID: sc.ID, Label: sc.Label, Title: sc.Title, Techniques: sc.Techniques}
	evs := sess.Compile(sc, start, hasher)
	r.Events = len(evs)
	var first time.Time
	clock := time.Now()
	for _, e := range evs {
		if err := eng.Ingest(e); err != nil {
			return r, err
		}
		if !r.Alerted {
			for _, f := range eng.Security.Findings(false) {
				if security.Rank(f.Severity) >= security.Rank(security.Medium) {
					r.Alerted = true
					r.LatencyMs = float64(time.Since(clock).Microseconds()) / 1000
					first = e.Time
					break
				}
			}
		}
	}
	if r.Alerted {
		r.ScenarioSecs = first.Sub(start).Seconds()
	}

	fs := eng.Security.Findings(false)
	r.Findings = len(fs)
	for _, f := range fs {
		if f.Score > r.MaxScore {
			r.MaxScore, r.MaxSeverity, r.TopFinding, r.Explanation = f.Score, f.Severity, f.Title, f.Explanation
		}
	}
	if r.MaxSeverity == "" {
		r.MaxSeverity = "none"
	}
	for _, q := range eng.Assist.List(false) {
		if q.Interrupt {
			r.Interruptions++
		}
	}
	r.Correct = r.Alerted == (sc.Label == scenario.Malicious)
	return r, nil
}

func summarize(rs []Result) Metrics {
	var m Metrics
	var lat []float64
	tech := map[string]bool{}
	for _, r := range rs {
		if r.Label == scenario.Malicious {
			m.Malicious++
			if r.Alerted {
				m.Detected++
				lat = append(lat, r.LatencyMs)
				for _, t := range r.Techniques {
					tech[t] = true
				}
			}
		} else {
			m.Benign++
			m.BenignInterrupts += r.Interruptions
			if r.Alerted {
				m.FalsePositives++
			}
		}
	}
	if m.Malicious > 0 {
		m.DetectionRate = float64(m.Detected) / float64(m.Malicious)
	}
	if m.Benign > 0 {
		m.FalsePositiveRate = float64(m.FalsePositives) / float64(m.Benign)
	}
	for _, l := range lat {
		m.MeanLatencyMs += l / float64(len(lat))
		m.MaxLatencyMs = max(m.MaxLatencyMs, l)
	}
	for t := range tech {
		m.TechniquesCovered = append(m.TechniquesCovered, t)
	}
	sort.Strings(m.TechniquesCovered)
	return m
}

// Markdown renders the report for docs/EVALUATION results.
func (rep Report) Markdown() string {
	var b strings.Builder
	m := rep.Metrics
	fmt.Fprintf(&b, "# %s evaluation results\n\n", rep.Product)
	fmt.Fprintf(&b, "Version %s, generated %s, seed %d. Baseline: %s (%d simulated events).\n\n",
		rep.Version, rep.Generated.Format("2006-01-02 15:04 MST"), rep.Seed, rep.Baseline, rep.BaselineEvents)
	b.WriteString("These are Palamedes' own scripted scenarios, replayed through the real engine. They show the\n")
	b.WriteString("method works end to end; they are not a substitute for Atomic Red Team runs in the lab VM.\n\n")
	b.WriteString("| Measure | Result | Target |\n| --- | --- | --- |\n")
	fmt.Fprintf(&b, "| Detection coverage (medium or higher) | %d of %d (%.0f%%) | all scripted techniques |\n", m.Detected, m.Malicious, m.DetectionRate*100)
	fmt.Fprintf(&b, "| False positives (medium or higher) | %d of %d (%.0f%%) | under 1 per machine-day |\n", m.FalsePositives, m.Benign, m.FalsePositiveRate*100)
	fmt.Fprintf(&b, "| Mean processing latency to alert | %.2f ms | under 10 s |\n", m.MeanLatencyMs)
	fmt.Fprintf(&b, "| Worst processing latency to alert | %.2f ms | under 10 s |\n", m.MaxLatencyMs)
	fmt.Fprintf(&b, "| Interruptions across benign scenarios | %d | 3 or fewer per day |\n", m.BenignInterrupts)
	fmt.Fprintf(&b, "| ATT&CK techniques in detected scenarios | %d | |\n\n", len(m.TechniquesCovered))
	b.WriteString("| Scenario | Label | Alert | Top finding | Score | Seen after |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, r := range rep.Results {
		mark := "✓"
		if !r.Correct {
			mark = "✗"
		}
		after := "—"
		if r.Alerted {
			after = fmt.Sprintf("%.1f s", r.ScenarioSecs)
		}
		top := r.TopFinding
		if top == "" {
			top = "—"
		}
		fmt.Fprintf(&b, "| %s %s | %s | %s | %s | %.2f | %s |\n", mark, r.ID, r.Label, r.MaxSeverity, top, r.MaxScore, after)
	}
	b.WriteString("\nTechniques: " + strings.Join(m.TechniquesCovered, ", ") + "\n")
	return b.String()
}
