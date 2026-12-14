// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/version/version.go
//  Description:  Build identity. Name, version and schema numbers live here so
//                every component (CLI, API, evidence records, reports) quotes
//                the same values. Version and Commit can be overridden at link
//                time with -ldflags "-X palamedes/internal/version.Version=…".
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package version holds the product identity shared by every component.
package version

const (
	// Product is the public product name.
	Product = "Palamedes"
	// Codename is the internal name of the engine architecture.
	Codename = "OSIA"
	// Author is the project's author, quoted in reports and the dashboard.
	Author = "Rayyan Umair"
	// SchemaVersion is the version of the normalized event schema (event.Event).
	SchemaVersion = 1
	// EvidenceFormat is the version of the evidence record format.
	EvidenceFormat = 1
)

// Version and Commit are set at build time; the defaults describe a dev build.
var (
	Version = "0.4.0-m1"
	Commit  = "dev"
)

// String returns the human-readable identity, e.g. "Palamedes 0.4.0-m1 (dev)".
func String() string {
	return Product + " " + Version + " (" + Commit + ")"
}
