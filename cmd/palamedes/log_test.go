// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         cmd/palamedes/log_test.go
//  Description:  Tests for `run --log`: the file receives log lines, and a
//                file past the size limit is rotated to <name>.1 first.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileLoggerWritesAndRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "palamedes.log")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, maxLogBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	log, done, err := fileLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("dashboard ready", "url", "http://127.0.0.1:7470/?token=x")
	done()
	if st, err := os.Stat(path + ".1"); err != nil || st.Size() != maxLogBytes+1 {
		t.Fatalf("the oversized log was not rotated: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "dashboard ready") || len(b) > 1024 {
		t.Fatalf("new log holds %d bytes: %q (%v)", len(b), b, err)
	}
}

func TestFileLoggerWithoutPath(t *testing.T) {
	log, done, err := fileLogger("")
	if err != nil || log == nil {
		t.Fatalf("no path should give the console logger: %v", err)
	}
	done()
}
