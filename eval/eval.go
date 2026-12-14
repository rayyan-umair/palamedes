// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         eval/eval.go
//  Description:  Embeds the scripted evaluation scenarios (eval/scenarios)
//                into the binary, so `palamedes eval` and the demo's scenario
//                picker work from a single executable with no data files.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package eval carries the evaluation scenarios.
package eval

import "embed"

// Dir is the scenarios' directory inside FS.
const Dir = "scenarios"

// FS holds every scenario JSON file.
//
//go:embed scenarios/*.json
var FS embed.FS
