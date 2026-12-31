// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/live_windows_test.go
//  Description:  Suspends, checks, and resumes a real process, and moves a
//                real file into quarantine and back.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package action

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestHelperSleeps is not a test: it is the process that gets suspended.
func TestHelperSleeps(t *testing.T) {
	if os.Getenv("PALAMEDES_HELPER") == "1" {
		time.Sleep(30 * time.Second)
	}
}

func TestSuspendAndResumeForReal(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=TestHelperSleeps")
	cmd.Env = append(os.Environ(), "PALAMEDES_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(time.Second)

	l := NewLive(t.TempDir())
	a := &Action{ID: "A-1", Kind: SuspendProcess, Created: time.Now(), Target: Target{PID: cmd.Process.Pid, Image: self}}
	if ok, detail := l.Verify(a); ok {
		t.Fatalf("a running process passed as suspended: %s", detail)
	}
	if err := l.Execute(a); err != nil {
		t.Fatal(err)
	}
	if ok, detail := l.Verify(a); !ok {
		t.Fatalf("not suspended: %s", detail)
	}
	if err := l.Revert(a); err != nil {
		t.Fatal(err)
	}
	if ok, detail := l.Verify(a); ok {
		t.Fatalf("still suspended after undo: %s", detail)
	}

	old := *a
	old.Created = time.Now().Add(-time.Hour)
	if err := l.Execute(&old); err == nil {
		t.Error("suspended a process newer than the finding (a reused PID)")
	}
	vital := &Action{Kind: SuspendProcess, Created: time.Now(), Target: Target{PID: os.Getpid(), Image: `C:\Windows\System32\lsass.exe`}}
	if err := l.Execute(vital); err == nil {
		t.Error("agreed to suspend lsass.exe")
	}
}

func TestQuarantineForReal(t *testing.T) {
	src := filepath.Join(t.TempDir(), "drop.exe")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := NewLive(t.TempDir())
	a := &Action{ID: "A-2", Kind: QuarantineFile, Target: Target{Path: src}}
	if err := l.Execute(a); err != nil {
		t.Fatal(err)
	}
	if ok, detail := l.Verify(a); !ok {
		t.Fatal(detail)
	}
	if err := l.Revert(a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("undo did not put the file back")
	}
}
