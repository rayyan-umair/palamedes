// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/security/allow.go
//  Description:  Allow rules: the user's "always allow this". A rule names a
//                program and, optionally, the behaviour classes it may show;
//                matching activity is still observed and learned, but scores
//                nothing. Rules can expire. One line is never crossed: an
//                intrinsic detection (credential dumping, log clearing,
//                disabling security tools) is never suppressed, so an allow
//                rule cannot become a hiding place.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package security

import (
	"errors"
	"fmt"
	"strings"
	"time"

	b "palamedes/internal/behaviour"
	"palamedes/internal/detect"
)

// AllowRule lets a program show some behaviours without scoring.
type AllowRule struct {
	ID        string    `json:"id"`
	Program   string    `json:"program"`           // executable name, lower case
	Classes   []b.Class `json:"classes,omitempty"` // empty: any behaviour
	Reason    string    `json:"reason,omitempty"`
	FindingID string    `json:"finding_id,omitempty"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires,omitempty"` // zero: never
	Hits      int       `json:"hits"`
	LastHit   time.Time `json:"last_hit,omitempty"`
}

// Active reports whether the rule applies at t.
func (r AllowRule) Active(t time.Time) bool { return r.Expires.IsZero() || t.Before(r.Expires) }

func (r AllowRule) covers(c b.Class) bool {
	if len(r.Classes) == 0 {
		return true
	}
	for _, x := range r.Classes {
		if x == c {
			return true
		}
	}
	return false
}

// AddAllow validates and stores a rule; it returns the stored copy.
func (s *Engine) AddAllow(r AllowRule, now time.Time) (AllowRule, error) {
	r.Program = strings.ToLower(strings.TrimSpace(r.Program))
	if r.Program == "" || strings.ContainsAny(r.Program, `\/`) {
		return r, errors.New("allow: give a program name such as code.exe")
	}
	if len(r.Reason) > 500 {
		return r, errors.New("allow: reason is too long")
	}
	for _, c := range r.Classes {
		if c == b.CredentialAccess || c == b.DefenseEvasion {
			return r, fmt.Errorf("allow: %s cannot be allowed; it is never routine", strings.ReplaceAll(string(c), "_", " "))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextAllow++
	r.ID, r.Created, r.Hits, r.LastHit = fmt.Sprintf("R-%04d", s.nextAllow), now, 0, time.Time{}
	s.allows = append(s.allows, r)
	return r, nil
}

// RemoveAllow deletes a rule.
func (s *Engine) RemoveAllow(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.allows {
		if r.ID == id {
			s.allows = append(s.allows[:i], s.allows[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("allow: no rule %s", id)
}

// Allows returns every rule, newest first.
func (s *Engine) Allows() []AllowRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AllowRule, len(s.allows))
	for i, r := range s.allows {
		out[len(s.allows)-1-i] = r
	}
	return out
}

// SetAllows replaces the rules (loading them at start-up).
func (s *Engine) SetAllows(rs []AllowRule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allows = append([]AllowRule(nil), rs...)
	for _, r := range rs {
		var n int
		if _, err := fmt.Sscanf(r.ID, "R-%d", &n); err == nil && n > s.nextAllow {
			s.nextAllow = n
		}
	}
}

// allowed returns the rule that covers this behaviour, if any. Programs are
// matched against the actor, its parent and the user-facing origin, so a rule
// for code.exe also covers the terminal and build tools it starts.
func (s *Engine) allowed(at time.Time, class b.Class, dets []detect.Detection, programs ...string) (string, bool) {
	if class == b.CredentialAccess || class == b.DefenseEvasion {
		return "", false // also for a rule that names no classes
	}
	for _, d := range dets {
		if d.Intrinsic {
			return "", false // never suppressed, whatever the rules say
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.allows {
		r := &s.allows[i]
		if !r.Active(at) || !r.covers(class) {
			continue
		}
		for _, p := range programs {
			if p != "" && p == r.Program {
				r.Hits++
				r.LastHit = at
				return r.ID, true
			}
		}
	}
	return "", false
}
