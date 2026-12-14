// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/sim.go
//  Description:  The simulated executor, used by the demo and the evaluation
//                harness. It keeps an in-memory model of the machine (blocked
//                addresses, suspended processes, quarantined files, isolation)
//                so execute, verify and undo behave exactly as they would on
//                a real host, without touching one.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package action

import (
	"fmt"
	"sync"
)

// Simulator is an Executor over an in-memory machine model.
type Simulator struct {
	mu          sync.Mutex
	blocked     map[string]bool
	suspended   map[string]bool
	quarantined map[string]bool
	isolated    bool
}

// NewSimulator returns a simulator with a clean machine model.
func NewSimulator() *Simulator {
	return &Simulator{blocked: map[string]bool{}, suspended: map[string]bool{}, quarantined: map[string]bool{}}
}

// Name implements Executor.
func (s *Simulator) Name() string { return "simulated" }

// Execute implements Executor.
func (s *Simulator) Execute(a *Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch a.Kind {
	case BlockDestination:
		s.blocked[a.Target.IP] = true
	case SuspendProcess:
		s.suspended[a.Target.ProcessKey] = true
	case QuarantineFile:
		s.quarantined[a.Target.Path] = true
	case IsolateHost:
		s.isolated = true
	default:
		return fmt.Errorf("simulator: unsupported action %s", a.Kind)
	}
	return nil
}

// Verify implements Executor.
func (s *Simulator) Verify(a *Action) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch a.Kind {
	case BlockDestination:
		return s.blocked[a.Target.IP], "outbound traffic to " + a.Target.IP + " is blocked"
	case SuspendProcess:
		return s.suspended[a.Target.ProcessKey], a.Target.Image + " is suspended"
	case QuarantineFile:
		return s.quarantined[a.Target.Path], a.Target.Path + " is in quarantine"
	case IsolateHost:
		return s.isolated, "all outbound traffic is blocked"
	}
	return false, "unknown action"
}

// Revert implements Executor.
func (s *Simulator) Revert(a *Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch a.Kind {
	case BlockDestination:
		delete(s.blocked, a.Target.IP)
	case SuspendProcess:
		delete(s.suspended, a.Target.ProcessKey)
	case QuarantineFile:
		delete(s.quarantined, a.Target.Path)
	case IsolateHost:
		s.isolated = false
	}
	return nil
}
