// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/action.go
//  Description:  The Action Engine (milestone M6) and its permission model.
//                Palamedes earns the right to act:
//
//                  Mode     Observe  record only, never propose
//                           Assist   propose, never execute
//                           Execute  act within the tiers below
//
//                  Tier T1  reversible, low impact   runs automatically
//                       T2  confirm                  waits for one click
//                       T3  strong confirm           waits for a typed word
//                       T4  never automatic          not proposed at all
//
//                Every action is executed through an Executor, verified
//                afterwards, logged step by step and undoable where possible.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package action plans, gates, executes and verifies responses.
package action

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mode is the operating mode.
type Mode string

// Operating modes.
const (
	Observe Mode = "observe"
	Assist  Mode = "assist"
	Execute Mode = "execute"
)

// ParseMode validates a mode name.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case Observe, Assist, Execute:
		return m, nil
	}
	return "", fmt.Errorf("action: unknown mode %q (observe, assist or execute)", s)
}

// Tier is a permission tier.
type Tier int

// Permission tiers.
const (
	T0 Tier = iota // read-only: collecting, analysing, reporting
	T1             // reversible, low impact: automatic in Execute mode
	T2             // confirm
	T3             // strong confirm (typed phrase)
	T4             // never automatic
)

func (t Tier) String() string { return fmt.Sprintf("T%d", int(t)) }

// Kind is a kind of response.
type Kind string

// Response kinds and their tiers.
const (
	BlockDestination Kind = "block_destination" // T1: outbound firewall rule for one address
	SuspendProcess   Kind = "suspend_process"   // T2: freeze a process, resumable
	QuarantineFile   Kind = "quarantine_file"   // T2: move a file aside, restorable
	IsolateHost      Kind = "isolate_host"      // T3: block all outbound traffic
)

// TierOf returns the tier of a kind.
func TierOf(k Kind) Tier {
	switch k {
	case BlockDestination:
		return T1
	case SuspendProcess, QuarantineFile:
		return T2
	case IsolateHost:
		return T3
	}
	return T4
}

// ConfirmPhrase is what the user types to approve a T3 action.
const ConfirmPhrase = "CONFIRM"

// Statuses.
const (
	StatusProposed = "proposed"              // Assist mode: a suggestion
	StatusAwaiting = "awaiting_confirmation" // Execute mode, T2/T3
	StatusVerified = "verified"              // executed and verified
	StatusFailed   = "failed"
	StatusRejected = "rejected"
	StatusUndone   = "undone"
)

// Target is what an action acts on.
type Target struct {
	ProcessKey string `json:"process_key,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Image      string `json:"image,omitempty"`
	Path       string `json:"path,omitempty"`
	IP         string `json:"ip,omitempty"`
	Host       string `json:"host,omitempty"`
}

// Step is one line of an action's log.
type Step struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Action is one response.
type Action struct {
	ID         string    `json:"id"`
	FindingID  string    `json:"finding_id"`
	Kind       Kind      `json:"kind"`
	Tier       Tier      `json:"tier"`
	TierName   string    `json:"tier_name"`
	Title      string    `json:"title"`
	Reason     string    `json:"reason"`
	Target     Target    `json:"target"`
	Status     string    `json:"status"`
	Reversible bool      `json:"reversible"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
	Log        []Step    `json:"log"`
	Executor   string    `json:"executor,omitempty"`
	Undo       string    `json:"undo_state,omitempty"` // executor's note for undo
}

func (a *Action) logf(now time.Time, format string, args ...any) {
	a.Log = append(a.Log, Step{Time: now, Text: fmt.Sprintf(format, args...)})
	a.Updated = now
}

// Executor carries out actions on a real or simulated machine.
type Executor interface {
	Name() string
	Execute(a *Action) error
	Verify(a *Action) (bool, string)
	Revert(a *Action) error
}

// Proposal is a planned action before the manager gates it.
type Proposal struct {
	Kind   Kind
	Title  string
	Reason string
	Target Target
}

// Manager gates, runs and tracks actions. Safe for concurrent use.
type Manager struct {
	mu       sync.Mutex
	mode     Mode
	exec     Executor
	actions  []*Action
	byID     map[string]*Action
	nextID   int
	onChange func(Action)
	now      func() time.Time
}

// New returns a manager in the given mode. onChange is called (outside the
// lock) with a snapshot whenever an action changes; it may be nil.
func New(mode Mode, exec Executor, onChange func(Action)) *Manager {
	if onChange == nil {
		onChange = func(Action) {}
	}
	return &Manager{mode: mode, exec: exec, byID: map[string]*Action{}, onChange: onChange, now: time.Now}
}

// SetClock replaces the clock (tests and replay use event time).
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

// Mode returns the current mode.
func (m *Manager) Mode() Mode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mode
}

// SetMode changes the mode. Pending confirmations stay pending.
func (m *Manager) SetMode(mode Mode) {
	m.mu.Lock()
	m.mode = mode
	m.mu.Unlock()
}

// Submit gates proposals by mode and tier. In Execute mode T1 actions run at
// once; T2 and T3 wait for confirmation. T4 is never accepted. Proposals the
// manager already holds for the finding are ignored; the returned slice (and
// the change callback) covers only newly created actions.
func (m *Manager) Submit(findingID string, ps []Proposal) []Action {
	var changed []Action
	m.mu.Lock()
	if m.mode == Observe {
		m.mu.Unlock()
		return nil
	}
	var toRun, created []*Action
	for _, p := range ps {
		tier := TierOf(p.Kind)
		if tier >= T4 || m.duplicateLocked(findingID, p) {
			continue
		}
		now := m.now()
		m.nextID++
		a := &Action{ID: fmt.Sprintf("A-%05d", m.nextID), FindingID: findingID, Kind: p.Kind,
			Tier: tier, TierName: tier.String(), Title: p.Title, Reason: p.Reason, Target: p.Target,
			Reversible: true, Created: now, Executor: m.exec.Name()}
		switch {
		case m.mode == Assist:
			a.Status = StatusProposed
			a.logf(now, "Proposed (%s). Assist mode suggests; switch to Execute to allow actions.", tier)
		case tier == T1:
			a.Status = StatusAwaiting // transient; runLocked sets the outcome
			a.logf(now, "Approved automatically: %s actions are reversible and low impact.", tier)
			toRun = append(toRun, a)
		case tier == T2:
			a.Status = StatusAwaiting
			a.logf(now, "Waiting for your confirmation (%s).", tier)
		default:
			a.Status = StatusAwaiting
			a.logf(now, "Waiting for strong confirmation (%s): type %s to approve.", tier, ConfirmPhrase)
		}
		m.actions = append(m.actions, a)
		m.byID[a.ID] = a
		created = append(created, a)
	}
	for _, a := range toRun {
		m.runLocked(a)
	}
	for _, a := range created {
		changed = append(changed, *a)
	}
	m.mu.Unlock()
	for _, a := range changed {
		m.onChange(a)
	}
	return changed
}

func (m *Manager) duplicateLocked(findingID string, p Proposal) bool {
	for _, a := range m.actions {
		if a.FindingID == findingID && a.Kind == p.Kind && a.Target == p.Target {
			return true
		}
	}
	return false
}

// runLocked executes and verifies an action. Caller holds mu.
func (m *Manager) runLocked(a *Action) {
	now := m.now()
	a.logf(now, "Executing with the %s executor.", m.exec.Name())
	if err := m.exec.Execute(a); err != nil {
		a.Status = StatusFailed
		a.logf(m.now(), "Failed: %v", err)
		return
	}
	ok, detail := m.exec.Verify(a)
	if !ok {
		a.Status = StatusFailed
		a.logf(m.now(), "Verification failed: %s", detail)
		return
	}
	a.Status = StatusVerified
	a.logf(m.now(), "Verified: %s", detail)
}

// Confirm approves a waiting action. T3 requires the confirmation phrase.
func (m *Manager) Confirm(id, phrase string) (Action, error) {
	m.mu.Lock()
	a, ok := m.byID[id]
	if !ok {
		m.mu.Unlock()
		return Action{}, fmt.Errorf("action: no action %s", id)
	}
	var refused error
	switch {
	case m.mode != Execute:
		refused = errors.New("action: switch to Execute mode to run actions")
	case a.Status != StatusAwaiting && a.Status != StatusProposed:
		refused = fmt.Errorf("action: %s is %s", id, a.Status)
	case a.Tier >= T3 && strings.TrimSpace(phrase) != ConfirmPhrase:
		refused = fmt.Errorf("action: type %s to approve a %s action", ConfirmPhrase, a.Tier)
	}
	if refused != nil {
		snap := *a
		m.mu.Unlock()
		return snap, refused
	}
	a.logf(m.now(), "Confirmed by the user.")
	m.runLocked(a)
	snap := *a
	m.mu.Unlock()
	m.onChange(snap)
	return snap, nil
}

// Reject declines a waiting or proposed action.
func (m *Manager) Reject(id string) (Action, error) {
	return m.transition(id, func(a *Action) error {
		if a.Status != StatusAwaiting && a.Status != StatusProposed {
			return fmt.Errorf("action: %s is %s", id, a.Status)
		}
		a.Status = StatusRejected
		a.logf(m.now(), "Rejected by the user.")
		return nil
	})
}

// RejectForFinding rejects every pending action of a finding (the user said
// the activity was theirs).
func (m *Manager) RejectForFinding(findingID string) {
	m.mu.Lock()
	var ids []string
	for _, a := range m.actions {
		if a.FindingID == findingID && (a.Status == StatusAwaiting || a.Status == StatusProposed) {
			ids = append(ids, a.ID)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		_, _ = m.Reject(id)
	}
}

// Undo reverts a verified action.
func (m *Manager) Undo(id string) (Action, error) {
	return m.transition(id, func(a *Action) error {
		if a.Status != StatusVerified {
			return fmt.Errorf("action: only verified actions can be undone (%s is %s)", id, a.Status)
		}
		if err := m.exec.Revert(a); err != nil {
			a.logf(m.now(), "Undo failed: %v", err)
			return err
		}
		a.Status = StatusUndone
		a.logf(m.now(), "Undone by the user.")
		return nil
	})
}

func (m *Manager) transition(id string, fn func(*Action) error) (Action, error) {
	m.mu.Lock()
	a, ok := m.byID[id]
	if !ok {
		m.mu.Unlock()
		return Action{}, fmt.Errorf("action: no action %s", id)
	}
	err := fn(a)
	snap := *a
	m.mu.Unlock()
	m.onChange(snap)
	return snap, err
}

// List returns actions newest first.
func (m *Manager) List() []Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Action, 0, len(m.actions))
	for i := len(m.actions) - 1; i >= 0; i-- {
		out = append(out, *m.actions[i])
	}
	return out
}

// Restore re-adds actions loaded from the evidence log at start-up.
func (m *Manager) Restore(as []Action) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sort.Slice(as, func(i, j int) bool { return as[i].Created.Before(as[j].Created) })
	for i := range as {
		a := as[i]
		if _, dup := m.byID[a.ID]; dup {
			continue
		}
		m.actions = append(m.actions, &a)
		m.byID[a.ID] = &a
		var n int
		if _, err := fmt.Sscanf(a.ID, "A-%d", &n); err == nil && n > m.nextID {
			m.nextID = n
		}
	}
}

// Reset forgets every action ("delete my data").
func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions, m.byID, m.nextID = nil, map[string]*Action{}, 0
}

// neverSuspend are programs Windows cannot run without: freezing one hangs
// the computer, which is worse than most of what a finding could be about.
var neverSuspend = map[string]bool{"system": true, "registry": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "services.exe": true, "lsass.exe": true, "svchost.exe": true, "dwm.exe": true, "explorer.exe": true,
	"fontdrvhost.exe": true, "sihost.exe": true, "msmpeng.exe": true, "sysmon.exe": true, "sysmon64.exe": true, "palamedes.exe": true}

// Suspendable reports whether a program may be suspended at all.
func Suspendable(name string) bool { return !neverSuspend[strings.ToLower(name)] }

// IsPublicIP reports whether ip is a routable internet address: Palamedes
// never proposes blocking loopback, private or link-local addresses.
func IsPublicIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsMulticast() && !ip.IsUnspecified()
}
