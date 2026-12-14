// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/series/series.go
//  Description:  Time series for the dashboard's charts. Three shapes, all
//                bounded:
//
//                  minutes  24 h of one-minute buckets: events, the highest
//                           finding score and divergence, new findings, the
//                           intent class in play, posture
//                  hours    7 days of one-hour buckets: events, lowest
//                           posture, new findings by severity
//                  intents  the last 2,000 changes of the intent estimate,
//                           so any finding can be drawn against what the
//                           user was doing at the time
//
//                Saved alongside the baseline so trends survive restarts.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package series records bounded time series for charts and trends.
package series

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Bounds.
const (
	MaxMinutes = 24 * 60
	MaxHours   = 7 * 24
	MaxIntents = 2000
)

// Minute is one minute of activity.
type Minute struct {
	T          time.Time  `json:"t"`
	Events     int        `json:"events"`
	Lanes      [Lanes]int `json:"lanes"`      // events by lane: process, network, file, registry, access, user
	Score      float64    `json:"score"`      // highest behaviour score this minute
	Divergence float64    `json:"divergence"` // highest divergence this minute
	Findings   int        `json:"findings"`   // findings created this minute
	Class      string     `json:"class"`      // intent class in play at the end of the minute
	Idle       bool       `json:"idle"`
	Posture    int        `json:"posture"`
}

// Hour is one hour of activity.
type Hour struct {
	T        time.Time `json:"t"`
	Events   int       `json:"events"`
	Posture  int       `json:"posture"` // lowest posture seen this hour
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Medium   int       `json:"medium"`
	Low      int       `json:"low"`
	MaxScore float64   `json:"max_score"`
}

// Intent is one change of the intent estimate.
type Intent struct {
	T          time.Time `json:"t"`
	Label      string    `json:"label"`
	Class      string    `json:"class"`
	Confidence float64   `json:"confidence"`
	Idle       bool      `json:"idle"`
	Declared   string    `json:"declared,omitempty"`
}

// Recorder is safe for concurrent use.
type Recorder struct {
	mu      sync.Mutex
	Minutes []Minute `json:"minutes"`
	Hours   []Hour   `json:"hours"`
	Intents []Intent `json:"intents"`
	class   string
	idle    bool
	posture int
}

// New returns an empty recorder with a healthy posture.
func New() *Recorder { return &Recorder{posture: 100} }

// minuteLocked returns the bucket for t, creating it (and trimming) as needed.
func (r *Recorder) minuteLocked(t time.Time) *Minute {
	k := t.Truncate(time.Minute)
	for i := len(r.Minutes) - 1; i >= 0 && i >= len(r.Minutes)-5; i-- {
		if r.Minutes[i].T.Equal(k) {
			return &r.Minutes[i]
		}
		if r.Minutes[i].T.Before(k) {
			break
		}
	}
	if n := len(r.Minutes); n > 0 && !r.Minutes[n-1].T.Before(k) {
		return &r.Minutes[n-1] // a late event: fold into the newest bucket
	}
	r.Minutes = append(r.Minutes, Minute{T: k, Class: r.class, Idle: r.idle, Posture: r.posture})
	if len(r.Minutes) > MaxMinutes { // shift in place: the backing array is reused, never reallocated
		r.Minutes = r.Minutes[:copy(r.Minutes, r.Minutes[len(r.Minutes)-MaxMinutes:])]
	}
	return &r.Minutes[len(r.Minutes)-1]
}

func (r *Recorder) hourLocked(t time.Time) *Hour {
	k := t.Truncate(time.Hour)
	if n := len(r.Hours); n > 0 && !r.Hours[n-1].T.Before(k) {
		return &r.Hours[n-1]
	}
	r.Hours = append(r.Hours, Hour{T: k, Posture: r.posture})
	if len(r.Hours) > MaxHours { // shift in place: the backing array is reused, never reallocated
		r.Hours = r.Hours[:copy(r.Hours, r.Hours[len(r.Hours)-MaxHours:])]
	}
	return &r.Hours[len(r.Hours)-1]
}

// Lanes is the number of activity lanes a minute is split into. The
// dashboard draws one swimlane per lane, in this order.
const Lanes = 6

// Lane indexes Minute.Lanes. NoLane counts an event in the total only.
const (
	LaneProcess  = 0 // process start and exit
	LaneNetwork  = 1 // connections and name lookups
	LaneFile     = 2 // files written or sensitive files read
	LaneRegistry = 3 // registry values set
	LaneAccess   = 4 // one process opening another, authentication
	LaneUser     = 5 // foreground changes and input counts
	NoLane       = -1
)

// Event counts one observed event in lane (or NoLane).
func (r *Recorder) Event(t time.Time, lane int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.minuteLocked(t)
	m.Events++
	if lane >= 0 && lane < Lanes {
		m.Lanes[lane]++
	}
	r.hourLocked(t).Events++
}

// Signal records a scored behaviour.
func (r *Recorder) Signal(t time.Time, score, divergence float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.minuteLocked(t)
	m.Score = max(m.Score, score)
	m.Divergence = max(m.Divergence, divergence)
	h := r.hourLocked(t)
	h.MaxScore = max(h.MaxScore, score)
}

// Finding records a new finding of the given severity.
func (r *Recorder) Finding(t time.Time, severity string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.minuteLocked(t).Findings++
	h := r.hourLocked(t)
	switch severity {
	case "critical":
		h.Critical++
	case "high":
		h.High++
	case "medium":
		h.Medium++
	default:
		h.Low++
	}
}

// Intent records a change of the intent estimate.
func (r *Recorder) Intent(i Intent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.class, r.idle = i.Class, i.Idle
	m := r.minuteLocked(i.T)
	m.Class, m.Idle = i.Class, i.Idle
	r.Intents = append(r.Intents, i)
	if len(r.Intents) > MaxIntents {
		r.Intents = r.Intents[:copy(r.Intents, r.Intents[len(r.Intents)-MaxIntents:])]
	}
}

// Posture records the current posture score.
func (r *Recorder) Posture(t time.Time, p int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.posture = p
	r.minuteLocked(t).Posture = p
	h := r.hourLocked(t)
	h.Posture = min(h.Posture, p)
}

// Window returns the minutes and intent changes since t.
func (r *Recorder) Window(since time.Time) ([]Minute, []Intent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := sort.Search(len(r.Minutes), func(i int) bool { return !r.Minutes[i].T.Before(since) })
	mins := append([]Minute(nil), r.Minutes[i:]...)
	j := sort.Search(len(r.Intents), func(j int) bool { return !r.Intents[j].T.Before(since) })
	if j > 0 {
		j-- // include the estimate already in force at the window's start
	}
	return mins, append([]Intent(nil), r.Intents[j:]...)
}

// HoursSince returns the hourly buckets since t.
func (r *Recorder) HoursSince(since time.Time) []Hour {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := sort.Search(len(r.Hours), func(i int) bool { return !r.Hours[i].T.Before(since) })
	return append([]Hour(nil), r.Hours[i:]...)
}

// Reset forgets everything ("delete my data").
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Minutes, r.Hours, r.Intents, r.posture = nil, nil, nil, 100
}

// Save writes the recorder to path atomically.
func (r *Recorder) Save(path string) error {
	r.mu.Lock()
	data, err := json.Marshal(r)
	r.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a recorder saved by Save; a missing or unreadable file yields
// an empty one (trends are a convenience, never a reason not to start).
func Load(path string) *Recorder {
	r := New()
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, r)
	}
	if n := len(r.Minutes); n > 0 {
		r.posture, r.class, r.idle = r.Minutes[n-1].Posture, r.Minutes[n-1].Class, r.Minutes[n-1].Idle
	}
	return r
}
