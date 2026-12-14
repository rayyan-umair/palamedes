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
	"os"
	"os/exec"
	"path/filepath"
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
)

const cryptprotectUIForbidden = 0x1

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

func openBrowser(url string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func detachConsole() { procFreeConsole.Call() }

// ownConsole reports whether this process is the only one attached to its
// console: true when Explorer started it (a double-click), false when it
// was typed into an existing terminal.
func ownConsole() bool {
	var ids [4]uint32
	n, _, _ := procConsoleProcs.Call(uintptr(unsafe.Pointer(&ids[0])), 4)
	return n == 1
}
