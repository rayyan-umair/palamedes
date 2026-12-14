// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/live_other.go
//  Description:  No live sensors outside Windows yet (Linux and macOS follow
//                v1.0); Live reports ErrNoLiveSensors before this is reached.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package collect

import "palamedes/internal/privacy"

func liveCollectors(*privacy.Hasher) []Collector { return nil }
