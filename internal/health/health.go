// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/health/health.go
//  Description:  Self-monitoring (milestone M7). Every sensor sends a
//                heartbeat; the monitor notices when one falls silent or
//                reports an error. Fail closed: silence is never treated as
//                safety. A silent sensor marks its data untrusted and raises a
//                high-severity finding; containment still follows the tiers.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package health tracks sensor heartbeats and detects silencing.
package health

import (
	"sort"
	"sync"
	"time"
)

// Sensor states.
const (
	StateOK     = "ok"
	StateSilent = "silent" // no heartbeat within the allowed interval
	StateError  = "error"  // the sensor reported a failure
)

// Status describes one sensor.
type Status struct {
	Name     string    `json:"name"`
	State    string    `json:"state"`
	LastBeat time.Time `json:"last_beat"`
	Detail   string    `json:"detail,omitempty"`
	Beats    uint64    `json:"beats"`
}

// Change is a state transition the engine must act on.
type Change struct {
	Sensor Status
	From   string
}

type sensor struct {
	Status
	maxGap time.Duration
}

// Monitor is safe for concurrent use.
type Monitor struct {
	mu      sync.Mutex
	sensors map[string]*sensor
}

// New returns an empty monitor.
func New() *Monitor { return &Monitor{sensors: map[string]*sensor{}} }

// Register adds a sensor that must beat at least every maxGap.
func (m *Monitor) Register(name string, maxGap time.Duration, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sensors[name] = &sensor{Status: Status{Name: name, State: StateOK, LastBeat: now}, maxGap: maxGap}
}

// Beat records a heartbeat, optionally with an error detail.
func (m *Monitor) Beat(name string, at time.Time, errDetail string) *Change {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sensors[name]
	if !ok {
		return nil
	}
	from := s.State
	s.LastBeat, s.Beats = at, s.Beats+1
	if errDetail != "" {
		s.State, s.Detail = StateError, errDetail
	} else {
		s.State, s.Detail = StateOK, ""
	}
	if s.State != from {
		return &Change{Sensor: s.Status, From: from}
	}
	return nil
}

// Resume gives every sensor its full interval again from now, after the
// whole computer was asleep.
func (m *Monitor) Resume(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sensors {
		if s.LastBeat.Before(now) {
			s.LastBeat = now
		}
	}
}

// Check marks sensors silent when their heartbeat is overdue and returns
// every transition since the last check.
func (m *Monitor) Check(now time.Time) []Change {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Change
	for _, s := range m.sensors {
		if s.State == StateOK && now.Sub(s.LastBeat) > s.maxGap {
			from := s.State
			s.State, s.Detail = StateSilent, "no heartbeat for "+now.Sub(s.LastBeat).Round(time.Second).String()
			out = append(out, Change{Sensor: s.Status, From: from})
		}
	}
	return out
}

// Snapshot returns every sensor's status, sorted by name.
func (m *Monitor) Snapshot() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.sensors))
	for _, s := range m.sensors {
		out = append(out, s.Status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Trusted reports whether every sensor is healthy.
func (m *Monitor) Trusted() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sensors {
		if s.State != StateOK {
			return false
		}
	}
	return true
}
