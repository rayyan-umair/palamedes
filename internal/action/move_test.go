// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/move_test.go
//  Description:  Moving a file between drives keeps it whole and never
//                overwrites another.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package action

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyAcrossDrives(t *testing.T) {
	from, to := filepath.Join(t.TempDir(), "a.exe"), filepath.Join(t.TempDir(), "a.exe")
	if err := os.WriteFile(from, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyAcross(from, to); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(to); string(got) != "content" {
		t.Fatalf("copied %q", got)
	}
	if _, err := os.Stat(from); !os.IsNotExist(err) {
		t.Fatal("the original is still there")
	}
	if err := os.WriteFile(from, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := move(from, to); err == nil {
		t.Fatal("overwrote an existing file")
	}
	if got, _ := os.ReadFile(from); string(got) != "other" {
		t.Fatal("the file was lost")
	}
}
