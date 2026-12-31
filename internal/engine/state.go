// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/state.go
//  Description:  The engine's state snapshot: one consistent picture of
//                everything the dashboard's overview shows (mode, intent,
//                posture, counts, sensors, baseline, evidence, storage).
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"runtime"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/assist"
	"palamedes/internal/baseline"
	"palamedes/internal/event"
	"palamedes/internal/health"
	"palamedes/internal/intent"
	"palamedes/internal/platform"
	"palamedes/internal/security"
	"palamedes/internal/store"
	"palamedes/internal/version"
)

// State is the dashboard's overview snapshot.
type State struct {
	Product  string    `json:"product"`
	Codename string    `json:"codename"`
	Version  string    `json:"version"`
	Build    string    `json:"build"` // tells two builds of one version apart
	Author   string    `json:"author"`
	Platform string    `json:"platform"`
	Demo     bool      `json:"demo"`
	Executor string    `json:"executor"`
	Mode     string    `json:"mode"`
	Started  time.Time `json:"started"`
	Uptime   float64   `json:"uptime_secs"`

	Intent  intent.Intent `json:"intent"`
	Posture int           `json:"posture"`
	Trusted bool          `json:"trusted"`

	Events struct {
		Total   uint64                `json:"total"`
		PerMin  uint32                `json:"per_min"`
		PerKind map[event.Kind]uint64 `json:"per_kind"`
	} `json:"events"`
	Findings struct {
		Open     int `json:"open"`
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
		Total    int `json:"total"`
	} `json:"findings"`
	Questions struct {
		Pending int           `json:"pending"`
		Budget  assist.Budget `json:"budget"`
	} `json:"questions"`
	Actions struct {
		Awaiting int `json:"awaiting"`
		Verified int `json:"verified"`
		Total    int `json:"total"`
	} `json:"actions"`
	Sensors  []health.Status `json:"sensors"`
	Baseline baseline.Status `json:"baseline"`
	Evidence struct {
		Records        uint64    `json:"records"`
		Head           string    `json:"head"`
		LastCheckpoint time.Time `json:"last_checkpoint,omitempty"`
		PublicKey      string    `json:"public_key"`
		SealedAtRest   bool      `json:"sealed_at_rest"`
	} `json:"evidence"`
	Graph struct {
		Nodes int `json:"nodes"`
		Edges int `json:"edges"`
	} `json:"graph"`
	Storage store.Stats `json:"storage"`
	Memory  uint64      `json:"memory_bytes"`
}

// State returns a consistent snapshot for the dashboard.
func (e *Engine) State() State {
	var s State
	s.Build = version.Commit
	s.Product, s.Codename, s.Version, s.Author = version.Product, version.Codename, version.Version, version.Author
	s.Platform = runtime.GOOS + "/" + runtime.GOARCH
	s.Demo, s.Executor = e.cfg.Demo, e.cfg.Executor.Name()
	s.Mode = string(e.Actions.Mode())
	s.Started, s.Uptime = e.started, time.Since(e.started).Seconds()

	s.Intent = e.Intent.Current(e.now())
	s.Posture = e.Security.Posture()
	s.Trusted = e.Health.Trusted()

	e.statsMu.Lock()
	s.Events.PerKind = make(map[event.Kind]uint64, len(e.perKind))
	for k, v := range e.perKind {
		s.Events.PerKind[k] = v
		s.Events.Total += v
	}
	// Seconds older than a minute are stale slots in the ring.
	nowSec := time.Now().Unix()
	if nowSec-e.secondSlot < 60 {
		for _, v := range e.perSecond {
			s.Events.PerMin += v
		}
	}
	e.statsMu.Unlock()

	for _, f := range e.Security.Findings(false) {
		s.Findings.Total++
		if !f.Active() {
			continue
		}
		s.Findings.Open++
		switch f.Severity {
		case security.Critical:
			s.Findings.Critical++
		case security.High:
			s.Findings.High++
		case security.Medium:
			s.Findings.Medium++
		default:
			s.Findings.Low++
		}
	}
	s.Questions.Pending = len(e.Assist.List(true))
	s.Questions.Budget = e.Assist.Budget(e.now())
	for _, a := range e.Actions.List() {
		s.Actions.Total++
		switch a.Status {
		case action.StatusAwaiting:
			s.Actions.Awaiting++
		case action.StatusVerified:
			s.Actions.Verified++
		}
	}
	s.Sensors = e.Health.Snapshot()
	s.Baseline = e.Baseline().Status()

	seq, head := e.Chain().Head()
	s.Evidence.Records, s.Evidence.Head = seq, head
	if cp := e.lastCP.Load(); cp != 0 {
		s.Evidence.LastCheckpoint = time.Unix(0, cp).UTC()
	}
	s.Evidence.PublicKey = e.signer.PublicKey()
	s.Evidence.SealedAtRest = platform.SealedAtRest()

	s.Graph.Nodes, s.Graph.Edges = e.Graph.Size()
	s.Storage = e.Journal.Stats()

	s.Memory = e.memory()
	return s
}

// memory reports heap use, refreshed at most every ten seconds:
// ReadMemStats briefly stops the world, so the 2-second state tick
// should not call it every time.
func (e *Engine) memory() uint64 {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	if time.Since(e.memAt) > 10*time.Second {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		e.memVal, e.memAt = ms.Alloc, time.Now()
	}
	return e.memVal
}
