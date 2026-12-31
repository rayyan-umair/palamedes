// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/setup/data_test.go
//  Description:  Uninstalling deletes what Palamedes recorded and nothing
//                else; and which Windows versions carry the built-in Sysmon.
//                Runs on every platform.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package setup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeleteDataKeepsWhatIsNotOurs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data [1]")
	for _, n := range []string{"evidence.log", "evidence.log.torn-1", "baseline.json", "events/events-2026-12-30.jsonl", "checkpoints/checkpoint-000001.json"} {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mine := filepath.Join(dir, "holiday.jpg")
	if err := os.WriteFile(mine, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone, err := DeleteData(dir)
	if err != nil || gone {
		t.Fatalf("gone %v, %v", gone, err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 1 || left[0].Name() != "holiday.jpg" {
		t.Fatalf("left behind: %v", left)
	}
	if err := os.Remove(mine); err != nil {
		t.Fatal(err)
	}
	if gone, err := DeleteData(dir); err != nil || !gone {
		t.Fatalf("an empty data folder stayed: %v", err)
	}
}

func TestWindowsVersionCheck(t *testing.T) {
	for _, c := range []struct {
		build    uint32
		revision int
		want     string
	}{
		{19045, 5000, Fail}, {22631, 4000, Warn}, {26200, 6584, Warn}, {26100, 7922, OK},
		{26200, 10253, OK}, {26200, 0, OK}, {28000, 1, OK},
	} {
		if got := windowsCheck(c.build, c.revision); string(got.State) != string(c.want) {
			t.Errorf("%d.%d: %s (%s), want %s", c.build, c.revision, got.State, got.Detail, c.want)
		}
	}
	if n := revision("\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\r\n    UBR    REG_DWORD    0x280d\r\n\r\n"); n != 10253 {
		t.Errorf("revision = %d, want 10253", n)
	}
}
