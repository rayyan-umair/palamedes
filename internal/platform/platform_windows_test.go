// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/platform_windows_test.go
//  Description:  Exercises the Windows calls on the CI's Windows runner:
//                DPAPI sealing round trip, the Service Control Manager
//                (a service that always runs, one that never exists, and
//                Sysmon, absent there), and the CPU time query.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package platform

import (
	"bytes"
	"testing"
	"time"
)

func TestSealRoundTrip(t *testing.T) {
	secret := []byte("palamedes test secret")
	sealed, err := Seal(secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("sealed bytes contain the secret")
	}
	plain, err := Unseal(sealed)
	if err != nil || !bytes.Equal(plain, secret) {
		t.Fatalf("Unseal = %q, %v", plain, err)
	}
}

func TestServiceState(t *testing.T) {
	if installed, running, err := ServiceState("EventLog"); err != nil || !installed || !running {
		t.Fatalf("EventLog: installed %v, running %v, %v", installed, running, err)
	}
	if installed, _, err := ServiceState("PalamedesNoSuchService"); err != nil || installed {
		t.Fatalf("missing service: installed %v, %v", installed, err)
	}
	if name, problem := SysmonService(); name == "" && problem == "" {
		t.Fatal("SysmonService gave neither a name nor a reason")
	}
}

func TestCPUTime(t *testing.T) {
	// Windows counts CPU time in scheduler ticks (about 15.6 ms): spend a few.
	for start := time.Now(); time.Since(start) < 100*time.Millisecond; {
	}
	if CPUTime() <= 0 {
		t.Fatal("no CPU time for this process")
	}
}
