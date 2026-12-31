// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/platform.go
//  Description:  Operating-system services shared by every component: where
//                Palamedes keeps its data, how secrets are sealed at rest and
//                how the dashboard is opened. The OS-specific halves live in
//                platform_windows.go and platform_other.go.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package platform wraps the operating-system services Palamedes depends on.
package platform

import (
	"os"
	"path/filepath"
)

// DataDir returns the per-user data directory, creating it if needed:
// %LOCALAPPDATA%\Palamedes on Windows, $XDG_DATA_HOME/palamedes or
// ~/.local/share/palamedes elsewhere.
func DataDir() (string, error) {
	dir := defaultDataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func fallbackDataDir() string {
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		return filepath.Join(x, "palamedes")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "palamedes")
	}
	return filepath.Join(home, ".local", "share", "palamedes")
}

// SealedAtRest reports whether Seal uses an OS key store on this platform
// (DPAPI on Windows). When false, secrets rely on file permissions only.
func SealedAtRest() bool { return sealedAtRest }

// Seal protects a secret for storage on disk, bound to the current user.
func Seal(plain []byte) ([]byte, error) { return seal(plain) }

// Unseal reverses Seal.
func Unseal(sealed []byte) ([]byte, error) { return unseal(sealed) }

// ServiceState reports whether the Windows service name is installed and
// whether it is running. Elsewhere it reports neither.
func ServiceState(name string) (installed, running bool, err error) { return serviceState(name) }

// SysmonService returns the name of the running Sysmon service ("Sysmon64"
// or "Sysmon", whichever this machine has), or "" with the reason it is not.
func SysmonService() (name, problem string) {
	problem = "no Sysmon service is installed"
	for _, n := range []string{"Sysmon", "Sysmon64"} {
		installed, running, err := serviceState(n)
		switch {
		case running:
			return n, "" // the one that runs counts, even beside a stopped one
		case err != nil:
			problem = "cannot query the " + n + " service: " + err.Error()
		case installed:
			problem = "the " + n + " service is not running"
		}
	}
	return "", problem
}

// DetachConsole lets go of the console window, if any (run --background).
func DetachConsole() { detachConsole() }

// StartedByDoubleClick reports whether this process has a console of its
// own, as when started from Explorer rather than a terminal (Windows only).
func StartedByDoubleClick() bool { return ownConsole() }

// OpenBrowser opens url in the user's default browser.
func OpenBrowser(url string) error { return openBrowser(url) }
