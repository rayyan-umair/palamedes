// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/setup/system_other.go
//  Description:  A simulated System for non-Windows builds, so the wizard
//                can be developed and tested anywhere. It changes nothing on
//                the computer: checks report what Windows would need, and
//                actions only pause briefly and succeed. The wizard shows a
//                "simulated" banner whenever this is in use.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package setup

import (
	"context"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"sync"
	"time"
)

// Simulator pretends to be a fresh Windows 11 machine.
type Simulator struct {
	mu      sync.Mutex
	admin   bool // the administrator step has run
	task    bool
	running bool
	Delay   time.Duration
}

// NewSystem returns the simulator on this platform.
func NewSystem() System { return &Simulator{Delay: 700 * time.Millisecond} }

func (s *Simulator) Simulated() bool { return true }

func (s *Simulator) User() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "user"
}

func (s *Simulator) Computer() string { h, _ := os.Hostname(); return h }

func (s *Simulator) Checks(_ context.Context, st State) []Check {
	s.mu.Lock()
	defer s.mu.Unlock()
	admin := s.admin || !st.AdminDone.IsZero()
	cs := []Check{{ID: "windows", Title: "Windows 11", State: OK, Detail: "Simulated: Windows 11 25H2, build 26200"}}
	if admin {
		cs = append(cs,
			Check{ID: "sysmon", Title: "Sysmon sensor", State: OK, Detail: "Built-in Sysmon is running with Palamedes' configuration"},
			Check{ID: "logaccess", Title: "Permission to read the Sysmon log", State: OK, Detail: s.User() + " is in Event Log Readers"})
	} else {
		cs = append(cs,
			Check{ID: "sysmon", Title: "Sysmon sensor", State: Fail, Detail: "Built-in Sysmon is available but not turned on", Fix: FixAdmin},
			Check{ID: "logaccess", Title: "Permission to read the Sysmon log", State: Fail, Detail: s.User() + " is not in Event Log Readers", Fix: FixAdmin})
	}
	cs = append(cs,
		Check{ID: "port", Title: "Console address 127.0.0.1:7470", State: OK, Detail: "Free"},
		Check{ID: "disk", Title: "Disk space", State: OK, Detail: "More than 1 GB free for data"})
	return cs
}

func (s *Simulator) Elevate(ctx context.Context, args []string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * s.Delay):
	}
	s.mu.Lock()
	s.admin = true
	s.mu.Unlock()
	// The real elevated copy writes its report to the --out file; so does this.
	var user, out string
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--user":
			user = args[i+1]
		case "--out":
			out = args[i+1]
		}
	}
	return RunAdmin(ctx, s, user, out)
}

func (s *Simulator) AdminSteps(_ context.Context, user string) []Step {
	return []Step{
		{ID: "feature", Title: "Turned on built-in Sysmon", State: Done},
		{ID: "config", Title: "Installed Palamedes' Sysmon configuration", State: Done},
		{ID: "group", Title: "Added " + user + " to Event Log Readers", State: Done},
	}
}

func (s *Simulator) InstallDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "palamedes", "bin")
}

func (s *Simulator) Install(dir string) (string, error) {
	time.Sleep(s.Delay)
	exe, err := os.Executable()
	return exe, err // simulated: nothing is copied
}

func (s *Simulator) RegisterTask(string, string) error {
	time.Sleep(s.Delay)
	s.mu.Lock()
	s.task = true
	s.mu.Unlock()
	return nil
}

func (s *Simulator) RemoveTask() error { s.mu.Lock(); s.task = false; s.mu.Unlock(); return nil }
func (s *Simulator) HasTask() bool     { s.mu.Lock(); defer s.mu.Unlock(); return s.task }
func (s *Simulator) Running() bool     { s.mu.Lock(); defer s.mu.Unlock(); return s.running }

func (s *Simulator) Stop(context.Context, string) error {
	s.mu.Lock()
	s.running = false
	s.mu.Unlock()
	return nil
}

// Start writes the line a real start writes to the log, so the wizard's
// link discovery is exercised too.
func (s *Simulator) Start(_ string, logPath string) error {
	time.Sleep(s.Delay)
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	// The same logger and format as `palamedes run --log`, so the link is
	// found exactly as it is on Windows.
	slog.New(slog.NewTextHandler(f, nil)).Info("dashboard ready", "url", "http://127.0.0.1:7470/?token=simulated")
	return nil
}

func (s *Simulator) SignOut() error { return nil }

func (s *Simulator) Uninstall() (string, error) { return "", nil }
