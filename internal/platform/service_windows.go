// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/service_windows.go
//  Description:  Asks the Service Control Manager whether a service exists
//                and runs (advapi32), with the least access there is. Used
//                to watch the Sysmon service without starting a process
//                every 30 seconds, which would itself show up as activity.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package platform

import (
	"syscall"
	"unsafe"
)

var (
	advapi32               = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManager      = advapi32.NewProc("OpenSCManagerW")
	procOpenService        = advapi32.NewProc("OpenServiceW")
	procQueryServiceStatus = advapi32.NewProc("QueryServiceStatus")
	procCloseServiceHandle = advapi32.NewProc("CloseServiceHandle")
)

const (
	scManagerConnect    = 0x0001
	serviceQueryStatus  = 0x0004
	serviceRunning      = 0x00000004
	errServiceNotExists = syscall.Errno(1060)
)

type serviceStatus struct {
	serviceType, currentState, controlsAccepted, win32ExitCode,
	serviceSpecificExitCode, checkPoint, waitHint uint32
}

func serviceState(name string) (bool, bool, error) {
	scm, _, err := procOpenSCManager.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return false, false, err
	}
	defer procCloseServiceHandle.Call(scm)
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return false, false, err
	}
	svc, _, err := procOpenService.Call(scm, uintptr(unsafe.Pointer(n)), serviceQueryStatus)
	if svc == 0 {
		if err == errServiceNotExists {
			return false, false, nil
		}
		return false, false, err
	}
	defer procCloseServiceHandle.Call(svc)
	var st serviceStatus
	if r, _, err := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st))); r == 0 {
		return true, false, err
	}
	return true, st.currentState == serviceRunning, nil
}
