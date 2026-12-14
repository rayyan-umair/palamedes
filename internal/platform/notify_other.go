// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/notify_other.go
//  Description:  Desktop notifications outside Windows: not implemented yet
//                (Linux and macOS follow v1.0). The dashboard still shows
//                its own in-page notifications.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package platform

// Notify is a no-op on this platform.
func Notify(title, body string) error { return nil }
