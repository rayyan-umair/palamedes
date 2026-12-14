// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/live.go
//  Description:  The set of live sensors for this platform. On Windows that
//                is Sysmon plus the foreground/input watcher; elsewhere there
//                is none yet and the caller is pointed at the demo.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package collect

import (
	"errors"
	"runtime"

	"palamedes/internal/privacy"
)

// ErrNoLiveSensors is returned on platforms without live collectors.
var ErrNoLiveSensors = errors.New("live sensors need Windows 11; run `palamedes demo` to see Palamedes on simulated activity")

// Live returns the live collectors for this platform.
func Live(h *privacy.Hasher) ([]Collector, error) {
	if runtime.GOOS != "windows" {
		return nil, ErrNoLiveSensors
	}
	return liveCollectors(h), nil
}
