// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/cpu_windows.go
//  Description:  CPU time used by this process on Windows (GetProcessTimes),
//                for the Health view's "under 2% of one core" budget.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package platform

import (
	"syscall"
	"time"
	"unsafe"
)

var procGetProcessTimes = kernel32.NewProc("GetProcessTimes")

// CPUTime returns the user plus kernel CPU time this process has used.
func CPUTime() time.Duration {
	var creation, exit, kernel, user syscall.Filetime
	self := ^uintptr(0) // GetCurrentProcess() pseudo-handle (-1)
	r, _, _ := procGetProcessTimes.Call(self,
		uintptr(unsafe.Pointer(&creation)), uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return 0
	}
	ticks := func(f syscall.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration(ticks(kernel)+ticks(user)) * 100 // FILETIME counts 100 ns
}
