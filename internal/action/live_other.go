// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/live_other.go
//  Description:  Placeholder live executor for non-Windows builds. Windows 11
//                is the v1.0 platform; elsewhere live actions fail with a
//                clear message and the demo uses the simulator instead.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package action

import "errors"

var errLiveUnsupported = errors.New("live actions are available on Windows only; use the demo's simulated executor")

// Live is unavailable on this platform.
type Live struct{ QuarantineDir string }

// NewLive returns the placeholder executor.
func NewLive(quarantineDir string) *Live { return &Live{QuarantineDir: quarantineDir} }

// Name implements Executor.
func (l *Live) Name() string { return "unsupported" }

// Execute implements Executor.
func (l *Live) Execute(*Action) error { return errLiveUnsupported }

// Verify implements Executor.
func (l *Live) Verify(*Action) (bool, string) { return false, errLiveUnsupported.Error() }

// Revert implements Executor.
func (l *Live) Revert(*Action) error { return errLiveUnsupported }
