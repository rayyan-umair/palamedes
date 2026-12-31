// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/platform_windows.go
//  Description:  Windows half of the platform layer. Secrets are sealed with
//                DPAPI (CryptProtectData, current-user scope), so the evidence
//                signing key on disk is useless if copied to another account
//                or machine. Data lives under %LOCALAPPDATA%\Palamedes.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const sealedAtRest = true

var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32.NewProc("LocalFree")
	procFreeConsole      = kernel32.NewProc("FreeConsole")
	procConsoleProcs     = kernel32.NewProc("GetConsoleProcessList")
	procConsoleWindow    = kernel32.NewProc("GetConsoleWindow")
	procSystemDir        = kernel32.NewProc("GetSystemDirectoryW")
	procShellExecute     = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW")
	procIsWindowVisible  = syscall.NewLazyDLL("user32.dll").NewProc("IsWindowVisible")
)

const (
	cryptprotectUIForbidden = 0x1
	swShowNormal            = 1
)

// dataBlob mirrors the Win32 DATA_BLOB structure.
type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newBlob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

// bytes copies the blob's contents into Go memory and frees the original.
func (d *dataBlob) bytes() []byte {
	out := make([]byte, d.cbData)
	copy(out, unsafe.Slice(d.pbData, d.cbData))
	procLocalFree.Call(uintptr(unsafe.Pointer(d.pbData)))
	return out
}

var entropy = []byte("palamedes/osia evidence key v1")

func seal(plain []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(newBlob(plain))), 0,
		uintptr(unsafe.Pointer(newBlob(entropy))), 0, 0,
		cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, errors.Join(errors.New("platform: CryptProtectData failed"), err)
	}
	return out.bytes(), nil
}

func unseal(sealed []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(newBlob(sealed))), 0,
		uintptr(unsafe.Pointer(newBlob(entropy))), 0, 0,
		cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, errors.Join(errors.New("platform: CryptUnprotectData failed (wrong user or machine?)"), err)
	}
	return out.bytes(), nil
}

func defaultDataDir() string {
	if base := os.Getenv("LOCALAPPDATA"); base != "" {
		return filepath.Join(base, "Palamedes")
	}
	return fallbackDataDir()
}

// openBrowser asks the shell to open url with the default browser, directly
// rather than through rundll32: starting that with a web address is what
// malware does, and security tools (this one included) look for it.
func openBrowser(url string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	u, err := syscall.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	runtime.LockOSThread() // the shell may use COM on the calling thread
	defer runtime.UnlockOSThread()
	// ShellExecuteW returns a value above 32 when it succeeds.
	if r, _, e := procShellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(u)), 0, 0, swShowNormal); r <= 32 {
		return fmt.Errorf("could not open the browser: %w", e)
	}
	return nil
}

// System32 returns the full path of a tool in Windows' own system folder.
// The folder comes from the system, not from PATH or %SystemRoot%, which
// any program of the same user can change.
func System32(name string) string {
	buf := make([]uint16, syscall.MAX_PATH)
	n, _, _ := procSystemDir.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) >= len(buf) {
		return filepath.Join(`C:\Windows\System32`, name)
	}
	return filepath.Join(syscall.UTF16ToString(buf[:n]), name)
}

// detachConsole lets go of a console only when it has a visible window. The
// sign-in task hosts Palamedes in conhost --headless, which has none; there
// Palamedes stays attached, so the task keeps running and Task Scheduler can
// restart it if it stops (detaching would end conhost and the task).
func detachConsole() {
	if hwnd, _, _ := procConsoleWindow.Call(); hwnd != 0 {
		if visible, _, _ := procIsWindowVisible.Call(hwnd); visible != 0 {
			procFreeConsole.Call()
		}
	}
}

// ownConsole reports whether this process is the only one attached to its
// console: true when Explorer started it (a double-click), false when it
// was typed into an existing terminal.
func ownConsole() bool {
	var ids [4]uint32
	n, _, _ := procConsoleProcs.Call(uintptr(unsafe.Pointer(&ids[0])), 4)
	return n == 1
}
