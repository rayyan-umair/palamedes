// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/assist/assist_test.go
//  Description:  Tests for the interruption budget: urgent findings always
//                interrupt, others only while the day's budget lasts.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package assist

import (
	"testing"
	"time"
)

func TestBudget(t *testing.T) {
	m := New(2)
	now := time.Now()
	a := m.Ask("F-1", "medium", "x", "", false, false, now)
	b := m.Ask("F-2", "medium", "x", "", false, false, now)
	c := m.Ask("F-3", "medium", "x", "", false, false, now)
	d := m.Ask("F-4", "critical", "x", "", true, false, now)
	if !a.Interrupt || !b.Interrupt || c.Interrupt || !d.Interrupt {
		t.Fatalf("budget not applied: %v %v %v %v", a.Interrupt, b.Interrupt, c.Interrupt, d.Interrupt)
	}
	if _, err := m.Answer(a.ID, "maybe", now); err == nil {
		t.Fatal("an unknown answer was accepted")
	}
	if _, err := m.Answer(a.ID, AnswerExpected, now); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Answer(a.ID, AnswerExpected, now); err == nil {
		t.Fatal("a question was answered twice")
	}
	if n := len(m.List(true)); n != 3 {
		t.Fatalf("want 3 pending, got %d", n)
	}
	if quiet := m.Ask("F-6", "medium", "x", "", false, true, now.Add(48*time.Hour)); quiet.Interrupt {
		t.Fatal("a medium finding interrupted during quiet hours")
	}
	if urgent := m.Ask("F-7", "critical", "x", "", true, true, now.Add(48*time.Hour)); !urgent.Interrupt {
		t.Fatal("a critical finding must interrupt even during quiet hours")
	}
	if next := m.Ask("F-5", "medium", "x", "", false, false, now.Add(24*time.Hour)); !next.Interrupt {
		t.Fatal("the budget should reset the next day")
	}
}

func TestBudgetCountsUrgentApart(t *testing.T) {
	m := New(2)
	now := time.Now()
	m.Ask("F-1", "critical", "t", "d", true, false, now)
	m.Ask("F-2", "medium", "t", "d", false, false, now)
	m.Ask("F-3", "medium", "t", "d", false, false, now)  // the budget is spent: waits
	m.Ask("F-4", "critical", "t", "d", true, false, now) // urgent: asks anyway
	if b := m.Budget(now); b.Used != 3 || b.Urgent != 2 || b.Used-b.Urgent > b.Limit {
		t.Fatalf("budget = %+v, want 3 used, 2 urgent, the rest within the limit", b)
	}
}
