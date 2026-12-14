// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/action_test.go
//  Description:  Tests for the permission model: modes gate everything,
//                tiers gate execution, T3 needs the typed phrase, every
//                executed action is verified and can be undone.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package action

import "testing"

var proposals = []Proposal{
	{Kind: BlockDestination, Title: "block", Target: Target{IP: "203.0.113.9"}},
	{Kind: SuspendProcess, Title: "suspend", Target: Target{ProcessKey: "k", PID: 42, Image: "x.exe"}},
	{Kind: IsolateHost, Title: "isolate"},
}

func status(as []Action, k Kind) string {
	for _, a := range as {
		if a.Kind == k {
			return a.Status
		}
	}
	return ""
}

func TestObserveCreatesNothing(t *testing.T) {
	m := New(Observe, NewSimulator(), nil)
	if got := m.Submit("F-1", proposals); len(got) != 0 {
		t.Fatalf("observe mode created %d actions", len(got))
	}
}

func TestAssistOnlyProposes(t *testing.T) {
	m := New(Assist, NewSimulator(), nil)
	for _, a := range m.Submit("F-1", proposals) {
		if a.Status != StatusProposed {
			t.Fatalf("%s is %s in assist mode", a.Kind, a.Status)
		}
	}
	if _, err := m.Confirm(m.List()[0].ID, ""); err == nil {
		t.Fatal("assist mode allowed an action to run")
	}
}

func TestExecuteGatesByTier(t *testing.T) {
	m := New(Execute, NewSimulator(), nil)
	as := m.Submit("F-1", proposals)
	if s := status(as, BlockDestination); s != StatusVerified {
		t.Fatalf("T1 should run and verify automatically, is %s", s)
	}
	if s := status(as, SuspendProcess); s != StatusAwaiting {
		t.Fatalf("T2 should wait, is %s", s)
	}
	var t3 Action
	for _, a := range as {
		if a.Kind == IsolateHost {
			t3 = a
		}
	}
	if _, err := m.Confirm(t3.ID, "yes"); err == nil {
		t.Fatal("T3 ran without the confirmation phrase")
	}
	if a, err := m.Confirm(t3.ID, ConfirmPhrase); err != nil || a.Status != StatusVerified {
		t.Fatalf("T3 with the phrase should run: %v %s", err, a.Status)
	}
}

func TestUndoAndDuplicates(t *testing.T) {
	sim := NewSimulator()
	m := New(Execute, sim, nil)
	as := m.Submit("F-1", proposals[:1])
	a, err := m.Undo(as[0].ID)
	if err != nil || a.Status != StatusUndone {
		t.Fatalf("undo failed: %v %s", err, a.Status)
	}
	if ok, _ := sim.Verify(&a); ok {
		t.Fatal("the simulator still blocks after undo")
	}
	if again := m.Submit("F-1", proposals[:1]); len(again) != 0 {
		t.Fatal("a duplicate proposal created a second action")
	}
}

func TestTierFourIsNeverAccepted(t *testing.T) {
	m := New(Execute, NewSimulator(), nil)
	if got := m.Submit("F-1", []Proposal{{Kind: "delete_everything"}}); len(got) != 0 {
		t.Fatal("a T4 action was accepted")
	}
}

func TestPublicAddressGuard(t *testing.T) {
	for ip, want := range map[string]bool{"203.0.113.9": true, "10.0.0.1": false, "127.0.0.1": false, "192.168.1.5": false, "fe80::1": false, "nonsense": false} {
		if IsPublicIP(ip) != want {
			t.Fatalf("IsPublicIP(%q) != %v", ip, want)
		}
	}
}
