// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/collect.go
//  Description:  The Context Engine's collector contract. A collector turns
//                one source (Sysmon, the foreground window, a simulator, a
//                recorded scenario) into normalized events on a channel and
//                proves it is alive with heartbeat events. The interface is
//                small on purpose: the independent network observer of
//                milestone M7 plugs in here without any redesign.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package collect defines collectors and implements the platform sensors.
package collect

import (
	"context"
	"time"

	"palamedes/internal/event"
)

// Collector produces normalized events until ctx is cancelled.
type Collector interface {
	// Name identifies the sensor in health reports ("sysmon", "foreground").
	Name() string
	// Heartbeat is how often the collector promises a health event.
	Heartbeat() time.Duration
	// Run emits events to out and returns when ctx ends or the source fails.
	Run(ctx context.Context, out chan<- event.Event) error
}

// Beat builds a heartbeat event for a collector. detail is empty when healthy.
func Beat(name string, at time.Time, detail string) event.Event {
	state := "ok"
	if detail != "" {
		state = "error"
	}
	return event.Event{Time: at, Kind: event.Health, Source: name, State: state, Detail: detail}
}

// send delivers e unless ctx is done; it reports whether the collector
// should keep running.
func send(ctx context.Context, out chan<- event.Event, e event.Event) bool {
	select {
	case out <- e:
		return true
	case <-ctx.Done():
		return false
	}
}
