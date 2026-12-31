// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/plan.go
//  Description:  Response planning: from a finding's evidence, propose the
//                least drastic responses that would contain it. Reversible
//                first: block the addresses it talked to (T1), freeze the
//                process that did it (T2), set aside files it dropped (T2),
//                and only for critical credential or anti-forensics activity
//                propose isolating the host (T3). The action manager decides
//                what may actually run.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"fmt"
	"strings"

	"palamedes/internal/action"
	b "palamedes/internal/behaviour"
	"palamedes/internal/event"
	"palamedes/internal/security"
)

const maxPerKind = 3

// plan proposes responses for a finding.
func plan(f security.Finding) []action.Proposal {
	if strings.HasPrefix(f.OriginKey, "sensor:") {
		return nil // integrity findings need a person, not a firewall rule
	}
	var ps []action.Proposal

	// T1: block public destinations contacted by the activity.
	seenIP := map[string]bool{}
	for _, ev := range f.Events {
		if ev.Kind != event.Network || !action.IsPublicIP(ev.DestIP) || seenIP[ev.DestIP] || len(seenIP) >= maxPerKind {
			continue
		}
		seenIP[ev.DestIP] = true
		ps = append(ps, action.Proposal{
			Kind:   action.BlockDestination,
			Title:  fmt.Sprintf("Block outbound traffic to %s", ev.Destination()),
			Reason: fmt.Sprintf("%s connected to %s:%d as part of this finding.", ev.Name(), ev.Destination(), ev.DestPort),
			Target: action.Target{IP: ev.DestIP, Host: ev.DestHost},
		})
	}

	// T2: suspend the most suspicious process that is still running.
	if p, ok := actingProcess(f); ok && action.Suspendable(p.Name()) {
		ps = append(ps, action.Proposal{
			Kind:   action.SuspendProcess,
			Title:  fmt.Sprintf("Suspend %s (PID %d)", p.Name(), p.PID),
			Reason: "Freezes the process without killing it, so nothing is lost and it can be resumed.",
			Target: action.Target{ProcessKey: p.Key, PID: p.PID, Image: p.Image},
		})
	}

	// T2: quarantine executables the activity dropped.
	n := 0
	for _, ev := range f.Events {
		if ev.Kind == event.FileCreate && b.Classify(ev).Class == b.FileDrop && n < maxPerKind {
			n++
			ps = append(ps, action.Proposal{
				Kind:   action.QuarantineFile,
				Title:  "Quarantine " + baseName(ev.Path),
				Reason: fmt.Sprintf("%s wrote this executable file; quarantine moves it aside and can restore it.", ev.Name()),
				Target: action.Target{Path: ev.Path},
			})
		}
	}

	// T3: isolation only for critical credential theft or anti-forensics.
	if f.Severity == security.Critical && (hasClass(f.Behaviours, b.CredentialAccess) || hasClass(f.Behaviours, b.DefenseEvasion)) {
		ps = append(ps, action.Proposal{
			Kind:   action.IsolateHost,
			Title:  "Isolate this computer from the network",
			Reason: "Blocks all outbound traffic so stolen credentials or data cannot leave. Undo restores normal networking.",
		})
	}
	return ps
}

// actingProcess picks the process to suspend: the newest process start in
// the finding whose behaviour was suspicious, falling back to the newest.
func actingProcess(f security.Finding) (event.Event, bool) {
	var fallback event.Event
	found := false
	for i := len(f.Events) - 1; i >= 0; i-- {
		ev := f.Events[i]
		if ev.Kind != event.ProcessStart || ev.PID == 0 {
			continue
		}
		switch b.Classify(ev).Class {
		case b.ScriptExec, b.CredentialAccess, b.DefenseEvasion, b.Persistence:
			return ev, true
		}
		if !found {
			fallback, found = ev, true
		}
	}
	return fallback, found
}

func hasClass(cs []b.Class, c b.Class) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
