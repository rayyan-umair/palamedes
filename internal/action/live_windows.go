// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/live_windows.go
//  Description:  The live Windows executor. Every action has a matching undo
//                and an independent verification step:
//
//                  block_destination  Windows Firewall outbound rule (netsh)
//                  suspend_process    NtSuspendProcess / NtResumeProcess, after
//                                     re-checking the PID still runs the same
//                                     image (Windows reuses PIDs)
//                  quarantine_file    move into the quarantine folder, restorable
//                  isolate_host       firewall policy blockoutbound on all profiles
//
//                Firewall changes need an elevated Palamedes; without it the
//                action fails cleanly and says so.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package action

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"palamedes/internal/platform"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	ntdll                  = syscall.NewLazyDLL("ntdll.dll")
	procOpenProcess        = kernel32.NewProc("OpenProcess")
	procQueryFullImageName = kernel32.NewProc("QueryFullProcessImageNameW")
	procOpenThread         = kernel32.NewProc("OpenThread")
	procSuspendThread      = kernel32.NewProc("SuspendThread")
	procResumeThread       = kernel32.NewProc("ResumeThread")
	procThread32First      = kernel32.NewProc("Thread32First")
	procThread32Next       = kernel32.NewProc("Thread32Next")
	procNtSuspendProcess   = ntdll.NewProc("NtSuspendProcess")
	procNtResumeProcess    = ntdll.NewProc("NtResumeProcess")
)

const (
	processSuspendResume = 0x0800
	threadSuspendResume  = 0x0002
	undoRules            = "firewall rules" // IsolateHost: how to undo it
	processQueryLimited  = 0x1000
	createNoWindow       = 0x08000000
	firewallRulePrefix   = "Palamedes-"
)

// Live executes actions on this Windows machine.
type Live struct {
	QuarantineDir string
}

// NewLive returns a live executor that quarantines files under dir.
func NewLive(quarantineDir string) *Live { return &Live{QuarantineDir: quarantineDir} }

// Name implements Executor.
func (l *Live) Name() string { return "windows" }

// Execute implements Executor.
func (l *Live) Execute(a *Action) error {
	switch a.Kind {
	case BlockDestination:
		if !IsPublicIP(a.Target.IP) {
			return fmt.Errorf("refusing to block non-public address %q", a.Target.IP)
		}
		return netsh("advfirewall", "firewall", "add", "rule", "name="+ruleName(a), "dir=out",
			"action=block", "remoteip="+a.Target.IP, "enable=yes")
	case SuspendProcess:
		if !Suspendable(filepath.Base(strings.ReplaceAll(a.Target.Image, `\`, "/"))) {
			return fmt.Errorf("refusing to suspend %s: Windows cannot run without it", a.Target.Image)
		}
		return withProcess(a, procNtSuspendProcess)
	case QuarantineFile:
		dst := filepath.Join(l.QuarantineDir, a.ID, filepath.Base(a.Target.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := move(a.Target.Path, dst); err != nil {
			return fmt.Errorf("move into quarantine: %w", err)
		}
		a.Undo = dst
		return nil
	case IsolateHost:
		// Two block rules, not a change of the firewall's default policy: a
		// block rule also overrides the allow rules Windows ships with, and
		// removing it leaves every other setting as it was.
		for _, dir := range []string{"out", "in"} {
			if err := netsh("advfirewall", "firewall", "add", "rule", "name="+ruleName(a), "dir="+dir,
				"action=block", "remoteip=any", "profile=any", "enable=yes"); err != nil {
				_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+ruleName(a))
				return err
			}
		}
		a.Undo = undoRules
		return nil
	}
	return fmt.Errorf("unsupported action %s", a.Kind)
}

// Verify implements Executor.
func (l *Live) Verify(a *Action) (bool, string) {
	switch a.Kind {
	case BlockDestination:
		out, err := netshOutput("advfirewall", "firewall", "show", "rule", "name="+ruleName(a))
		ok := err == nil && strings.Contains(out, a.Target.IP)
		return ok, "firewall rule " + ruleName(a) + " blocks " + a.Target.IP
	case SuspendProcess:
		frozen, total, err := suspendedThreads(a.Target.PID)
		if err != nil {
			return false, fmt.Sprintf("could not check the threads of PID %d: %v", a.Target.PID, err)
		}
		return total > 0 && frozen == total, fmt.Sprintf("%d of %d threads of PID %d (%s) are suspended", frozen, total, a.Target.PID, a.Target.Image)
	case QuarantineFile:
		_, srcErr := os.Stat(a.Target.Path)
		_, dstErr := os.Stat(a.Undo)
		return errors.Is(srcErr, os.ErrNotExist) && dstErr == nil, "file moved to " + a.Undo
	case IsolateHost:
		out, err := netshOutput("advfirewall", "firewall", "show", "rule", "name="+ruleName(a))
		ok := err == nil && strings.Count(out, ruleName(a)) >= 2
		return ok, "firewall rules " + ruleName(a) + " block all traffic, in and out, on every profile"
	}
	return false, "unknown action"
}

// Revert implements Executor.
func (l *Live) Revert(a *Action) error {
	switch a.Kind {
	case BlockDestination:
		return netsh("advfirewall", "firewall", "delete", "rule", "name="+ruleName(a))
	case SuspendProcess:
		return withProcess(a, procNtResumeProcess)
	case QuarantineFile:
		if _, err := os.Stat(a.Target.Path); err == nil {
			return fmt.Errorf("a file already exists at %s", a.Target.Path)
		}
		return move(a.Undo, a.Target.Path)
	case IsolateHost:
		if a.Undo == undoRules {
			return netsh("advfirewall", "firewall", "delete", "rule", "name="+ruleName(a))
		}
		// Isolated by an earlier build, which changed the default policy:
		// back to Windows' own default.
		return netsh("advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound")
	}
	return fmt.Errorf("unsupported action %s", a.Kind)
}

func ruleName(a *Action) string { return firewallRulePrefix + a.ID }

// withProcess opens the target PID, checks it still runs the expected image
// and calls fn (NtSuspendProcess or NtResumeProcess) on it.
func withProcess(a *Action, fn *syscall.LazyProc) error {
	h, _, err := procOpenProcess.Call(processSuspendResume|processQueryLimited, 0, uintptr(a.Target.PID))
	if h == 0 {
		return fmt.Errorf("open PID %d: %w", a.Target.PID, err)
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if r, _, err := procQueryFullImageName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return fmt.Errorf("read image of PID %d: %w", a.Target.PID, err)
	}
	image := syscall.UTF16ToString(buf[:size])
	var created, exited, kernel, user syscall.Filetime
	if syscall.GetProcessTimes(syscall.Handle(h), &created, &exited, &kernel, &user) == nil &&
		!a.Created.IsZero() && time.Unix(0, created.Nanoseconds()).After(a.Created.Add(5*time.Second)) {
		return fmt.Errorf("PID %d belongs to a newer program: refusing (the one in the finding has ended)", a.Target.PID)
	}
	if a.Target.Image != "" && !strings.EqualFold(filepath.Base(image), filepath.Base(a.Target.Image)) {
		return fmt.Errorf("PID %d now runs %s, not %s: refusing (PID reused)", a.Target.PID, image, a.Target.Image)
	}
	if status, _, _ := fn.Call(h); status != 0 {
		return fmt.Errorf("%s returned NTSTATUS 0x%08X", fn.Name, status)
	}
	return nil
}

// suspendedThreads counts a process's threads and how many are suspended.
// SuspendThread returns how often a thread was suspended before; each is
// resumed again at once, which leaves it as it was.
func suspendedThreads(pid int) (frozen, total int, err error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return 0, 0, err
	}
	defer syscall.CloseHandle(snap)
	var te threadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	for r, _, _ := procThread32First.Call(uintptr(snap), uintptr(unsafe.Pointer(&te))); r != 0; r, _, _ = procThread32Next.Call(uintptr(snap), uintptr(unsafe.Pointer(&te))) {
		if int(te.OwnerProcessID) != pid {
			continue
		}
		h, _, _ := procOpenThread.Call(threadSuspendResume, 0, uintptr(te.ThreadID))
		if h == 0 {
			continue // ended meanwhile
		}
		before, _, e := procSuspendThread.Call(h)
		if uint32(before) == ^uint32(0) {
			err = e
		} else {
			procResumeThread.Call(h)
			total++
			if before > 0 {
				frozen++
			}
		}
		syscall.CloseHandle(syscall.Handle(h))
	}
	if total == 0 && err == nil {
		err = errors.New("no threads found (it has ended)")
	}
	if total > 0 {
		err = nil
	}
	return frozen, total, err
}

type threadEntry32 struct {
	Size, Usage, ThreadID, OwnerProcessID uint32
	BasePri, DeltaPri                     int32
	Flags                                 uint32
}

func netsh(args ...string) error {
	_, err := netshOutput(args...)
	return err
}

func netshOutput(args ...string) (string, error) {
	cmd := exec.Command(platform.System32("netsh.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "elevation") || strings.Contains(strings.ToLower(msg), "administrator") {
			msg += " (run Palamedes as administrator to change the firewall)"
		}
		return string(out), fmt.Errorf("netsh %s: %v: %s", strings.Join(args[:min(3, len(args))], " "), err, msg)
	}
	return string(out), nil
}
