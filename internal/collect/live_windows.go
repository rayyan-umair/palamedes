// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/live_windows.go
//  Description:  Windows sensor set: Sysmon and the foreground/input watcher.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package collect

import "palamedes/internal/privacy"

func liveCollectors(h *privacy.Hasher) []Collector {
	return []Collector{NewSysmon(), NewForeground(h)}
}
