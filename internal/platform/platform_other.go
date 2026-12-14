// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/platform_other.go
//  Description:  Non-Windows half of the platform layer, used for development,
//                the demo and the evaluation harness on Linux and macOS.
//                There is no OS key store here: secrets are protected by file
//                permissions (0600) only, and SealedAtRest reports false so
//                the dashboard can say so honestly.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package platform

import (
	"os/exec"
	"runtime"
)

const sealedAtRest = false

func seal(plain []byte) ([]byte, error)    { return append([]byte(nil), plain...), nil }
func unseal(sealed []byte) ([]byte, error) { return append([]byte(nil), sealed...), nil }

func defaultDataDir() string { return fallbackDataDir() }

func openBrowser(url string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", url).Start()
	}
	return exec.Command("xdg-open", url).Start()
}

func detachConsole()   {}
func ownConsole() bool { return false }
