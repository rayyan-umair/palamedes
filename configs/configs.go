// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         configs/configs.go
//  Description:  Embeds the Sysmon configuration in the binary, so the setup
//                wizard can install it with no loose files. The XML next to
//                this file stays the single source: scripts\enable-sysmon.ps1
//                reads the same file.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package configs holds configuration files that ship inside the binary.
package configs

import _ "embed"

// Sysmon is configs/sysmon-palamedes.xml.
//
//go:embed sysmon-palamedes.xml
var Sysmon []byte
