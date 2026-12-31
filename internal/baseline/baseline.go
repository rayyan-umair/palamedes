// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/baseline/baseline.go
//  Description:  The personal baseline: what normal looks like for this user
//                on this machine. It counts behavioural features (which
//                program starts which, which program talks to which host,
//                where programs write, when things run) and scores how novel
//                a new event is against them. No AI: counting and simple,
//                explainable arithmetic. Stability is judged over 7 days so a
//                weekly rhythm is captured before the baseline is trusted.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package baseline learns per-user normal behaviour and scores novelty.
package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"palamedes/internal/event"
	"palamedes/internal/platform"
)

// StableAfter is how long the baseline must observe before it is trusted.
const StableAfter = 7 * 24 * time.Hour

// stableNewRate is the share of new features, over the last observed day,
// below which the baseline is considered settled.
const stableNewRate = 0.05

// Novelty is how unusual an event is, with the reason in plain words.
type Novelty struct {
	Score  float64 `json:"score"`  // 0 (routine) … 1 (never seen)
	Reason string  `json:"reason"` // e.g. "acrord32.exe has never started powershell.exe"
}

// Status summarizes the baseline for the dashboard and CLI.
type Status struct {
	Features    int       `json:"features"`
	Observed    uint64    `json:"observed"`
	First       time.Time `json:"first,omitempty"`
	Last        time.Time `json:"last,omitempty"`
	Span        string    `json:"span"`
	NewRate     float64   `json:"new_rate"` // share of new features on the last day
	Stable      bool      `json:"stable"`
	Explanation string    `json:"explanation"`
}

// Baseline is safe for concurrent use.
type Baseline struct {
	mu       sync.RWMutex
	Counts   map[string]int `json:"counts"`
	Hours    [24]int        `json:"hours"`
	First    time.Time      `json:"first"`
	Last     time.Time      `json:"last"`
	Observed uint64         `json:"observed"`
	DayNew   map[string]int `json:"day_new"`   // day → features first seen that day
	DayTotal map[string]int `json:"day_total"` // day → feature observations that day
}

// New returns an empty baseline.
func New() *Baseline {
	return &Baseline{Counts: map[string]int{}, DayNew: map[string]int{}, DayTotal: map[string]int{}}
}

// features returns the feature keys an event contributes, most specific first.
func features(e event.Event) []string {
	n := e.Name()
	switch e.Kind {
	case event.ProcessStart:
		return []string{"spawn:" + e.ParentName() + ">" + n, "proc:" + n}
	case event.Network:
		return []string{"dest:" + n + ">" + strings.ToLower(e.Destination()), "port:" + n + ">" + strconv.Itoa(e.DestPort)}
	case event.DNS:
		return []string{"dest:" + n + ">" + strings.ToLower(e.Destination())}
	case event.FileCreate, event.FileRead:
		return []string{"fs:" + string(e.Kind) + ":" + n + ">" + PathClass(e.Path)}
	case event.Registry:
		return []string{"reg:" + n + ">" + regClass(e.Path)}
	case event.ProcessOpen:
		return []string{"open:" + n + ">" + event.ExeName(e.TargetImage)}
	}
	return nil
}

// Score returns how novel e is against what has been learned. It does not learn.
func (b *Baseline) Score(e event.Event) Novelty {
	fs := features(e)
	if len(fs) == 0 {
		return Novelty{}
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	c := b.Counts[fs[0]]
	score := 1.0 / (1.0 + float64(c)) // 0 seen → 1.0, 1 → 0.5, 9 → 0.1
	reason := describe(fs[0], c)

	if e.Kind == event.ProcessStart && b.Observed > 500 {
		h := e.Time.Local().Hour()
		total := 0
		for _, v := range b.Hours {
			total += v
		}
		if total > 0 && float64(b.Hours[h])/float64(total) < 0.005 {
			score = min(1, score+0.3)
			reason += fmt.Sprintf("; programs rarely start at %02d:00 on this machine", h)
		}
	}
	return Novelty{Score: round2(score), Reason: reason}
}

// maxFeatures bounds the baseline on computers that contact ever new hosts.
const maxFeatures = 100_000

// matureAfter is how many observations make novelty fully meaningful: an
// hour or two of a Windows computer's normal activity.
const matureAfter = 3000

// Maturity is how much weight novelty deserves, from 0 (nothing learned, so
// everything is new) to 1.
func (b *Baseline) Maturity() float64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return min(1, float64(b.Observed)/matureAfter)
}

// Learn folds e into the baseline.
func (b *Baseline) Learn(e event.Event) { b.learn(e, 1) }

// MarkExpected teaches the baseline that e is normal, from user feedback.
// It counts as several observations so one answer quiets the pattern.
func (b *Baseline) MarkExpected(e event.Event) { b.learn(e, 5) }

func (b *Baseline) learn(e event.Event, weight int) {
	fs := features(e)
	if len(fs) == 0 {
		return
	}
	day := e.Time.UTC().Format("2006-01-02")
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range fs {
		if b.Counts[f] == 0 {
			b.DayNew[day]++
		}
		b.Counts[f] += weight
		b.DayTotal[day]++
	}
	if e.Kind == event.ProcessStart {
		b.Hours[e.Time.Local().Hour()]++
	}
	if b.First.IsZero() || e.Time.Before(b.First) {
		b.First = e.Time
	}
	if e.Time.After(b.Last) {
		b.Last = e.Time
	}
	b.Observed++
	if len(b.Counts) > maxFeatures {
		for f, n := range b.Counts {
			if n <= 1 {
				delete(b.Counts, f) // seen once in months: as good as new
			}
		}
	}
}

// Status reports size, span and stability.
func (b *Baseline) Status() Status {
	b.mu.RLock()
	defer b.mu.RUnlock()
	s := Status{Features: len(b.Counts), Observed: b.Observed, First: b.First, Last: b.Last}
	span := b.Last.Sub(b.First)
	s.Span = humanSpan(span)
	if !b.Last.IsZero() {
		day := b.Last.UTC().Format("2006-01-02")
		if t := b.DayTotal[day]; t > 0 {
			s.NewRate = round2(float64(b.DayNew[day]) / float64(t))
		}
	}
	switch {
	case b.Observed == 0:
		s.Explanation = "No activity observed yet."
	case span < StableAfter:
		s.Explanation = fmt.Sprintf("Learning: %s of %s observed.", s.Span, humanSpan(StableAfter))
	case s.NewRate >= stableNewRate:
		s.Explanation = fmt.Sprintf("Still settling: %.0f%% of yesterday's behaviour was new.", s.NewRate*100)
	default:
		s.Stable = true
		s.Explanation = fmt.Sprintf("Stable: %d behaviours learned over %s.", s.Features, s.Span)
	}
	return s
}

// Clone returns an independent copy (the evaluation harness gives each
// scenario its own copy of a trained baseline).
func (b *Baseline) Clone() *Baseline {
	b.mu.RLock()
	defer b.mu.RUnlock()
	c := New()
	for k, v := range b.Counts {
		c.Counts[k] = v
	}
	for k, v := range b.DayNew {
		c.DayNew[k] = v
	}
	for k, v := range b.DayTotal {
		c.DayTotal[k] = v
	}
	c.Hours, c.First, c.Last, c.Observed = b.Hours, b.First, b.Last, b.Observed
	return c
}

// Save writes the baseline to path atomically (temp file, then rename).
func (b *Baseline) Save(path string) error {
	b.mu.RLock()
	data, err := json.Marshal(b)
	b.mu.RUnlock()
	if err != nil {
		return err
	}
	return platform.WriteFile(path, data)
}

// Load reads a baseline saved by Save. A missing file yields an empty baseline.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return New(), nil
	}
	if err != nil {
		return nil, err
	}
	b := New()
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("baseline: %s is damaged: %w", path, err)
	}
	if b.Counts == nil || b.DayNew == nil || b.DayTotal == nil {
		return nil, fmt.Errorf("baseline: %s is damaged: parts of it are missing", path)
	}
	return b, nil
}

// PathClass reduces a file path to a coarse location class.
func PathClass(p string) string {
	l := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	switch {
	case strings.Contains(l, `\temp\`) || strings.Contains(l, `\tmp\`):
		return "temp"
	case strings.Contains(l, `\downloads\`):
		return "downloads"
	case strings.Contains(l, `\startup\`):
		return "startup"
	case strings.Contains(l, `\appdata\`):
		return "appdata"
	case strings.Contains(l, `\windows\`):
		return "windows"
	case strings.Contains(l, `\program files`):
		return "programs"
	case strings.Contains(l, `\users\`):
		return "profile"
	}
	return "other"
}

// regClass reduces a registry path to a coarse class.
func regClass(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.Contains(l, `\currentversion\run\`), strings.Contains(l, `\currentversion\runonce`):
		return "autorun"
	case strings.Contains(l, `\services\`):
		return "services"
	case strings.Contains(l, `\windows defender`):
		return "defender"
	case strings.Contains(l, `\policies\`):
		return "policies"
	}
	return "other"
}

// describe turns a feature key and its count into a plain sentence.
func describe(f string, count int) string {
	kind, rest, _ := strings.Cut(f, ":")
	a, b, _ := strings.Cut(rest, ">")
	var act string
	switch kind {
	case "spawn":
		act = "started " + b
	case "dest":
		act = "contacted " + b
	case "fs":
		verb, who, _ := strings.Cut(a, ":")
		a = who
		if verb == string(event.FileRead) {
			act = "read files in the " + b + " area"
		} else {
			act = "written files in the " + b + " area"
		}
	case "reg":
		act = "changed " + b + " registry settings"
	case "open":
		act = "opened " + b
	default:
		act = "done this"
	}
	switch count {
	case 0:
		return fmt.Sprintf("%s has never %s before", a, act)
	case 1:
		return fmt.Sprintf("%s has %s once before", a, act)
	}
	return fmt.Sprintf("%s has %s %d times before", a, act, count)
}

func humanSpan(d time.Duration) string {
	switch {
	case d <= 0:
		return "0 hours"
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.0f hours", d.Hours())
	}
	return fmt.Sprintf("%.1f days", d.Hours()/24)
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

// Feature is one learned behaviour, for the baseline explorer.
type Feature struct {
	From  string `json:"from"`  // e.g. code.exe
	To    string `json:"to"`    // e.g. powershell.exe, github.com, temp
	Count int    `json:"count"` // observations (feedback counts five)
}

// Day is one day of learning.
type Day struct {
	Day   string `json:"day"`
	New   int    `json:"new"`
	Total int    `json:"total"`
}

// Exploration is what normal looks like on this machine, for the dashboard.
type Exploration struct {
	Status Status               `json:"status"`
	Hours  [24]int              `json:"hours"` // process starts by local hour
	Top    map[string][]Feature `json:"top"`   // per kind: spawn, dest, fs, reg, open
	Days   []Day                `json:"days"`  // the last 14 days of learning
}

// Explore summarizes the baseline: activity by hour, the most frequent
// behaviours of each kind and how much was new each day.
func (b *Baseline) Explore() Exploration {
	st := b.Status()
	b.mu.RLock()
	defer b.mu.RUnlock()
	x := Exploration{Status: st, Hours: b.Hours, Top: map[string][]Feature{}}
	for k, c := range b.Counts {
		kind, rest, _ := strings.Cut(k, ":")
		if kind == "proc" || kind == "port" {
			continue
		}
		if kind == "fs" {
			_, rest, _ = strings.Cut(rest, ":") // drop the read/write verb
		}
		from, to, _ := strings.Cut(rest, ">")
		x.Top[kind] = append(x.Top[kind], Feature{From: from, To: to, Count: c})
	}
	for k, fs := range x.Top {
		sort.Slice(fs, func(i, j int) bool {
			if fs[i].Count != fs[j].Count {
				return fs[i].Count > fs[j].Count
			}
			return fs[i].From+fs[i].To < fs[j].From+fs[j].To
		})
		if len(fs) > 12 {
			fs = fs[:12]
		}
		x.Top[k] = fs
	}
	days := make([]string, 0, len(b.DayTotal))
	for d := range b.DayTotal {
		days = append(days, d)
	}
	sort.Strings(days)
	if len(days) > 14 {
		days = days[len(days)-14:]
	}
	x.Days = make([]Day, 0, len(days))
	for _, d := range days {
		x.Days = append(x.Days, Day{Day: d, New: b.DayNew[d], Total: b.DayTotal[d]})
	}
	return x
}
