// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/secrets/secrets_test.go
//  Description:  Tests for the secret store: set, get, clear, persistence,
//                and Retain dropping secrets of removed destinations.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package secrets

import "testing"

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(AIKey, "sk-test"); err != nil {
		t.Fatal(err)
	}
	_ = s.Set(DestinationSecret("soc"), "hmac")
	_ = s.Set(DestinationSecret("gone"), "old")
	again, _ := Open(dir)
	if v, ok := again.Get(AIKey); !ok || v != "sk-test" {
		t.Fatalf("key did not persist: %q", v)
	}
	if err := again.Retain([]string{"soc"}); err != nil {
		t.Fatal(err)
	}
	if again.Has(DestinationSecret("gone")) || !again.Has(DestinationSecret("soc")) || !again.Has(AIKey) {
		t.Fatal("Retain kept or dropped the wrong secrets")
	}
	_ = again.Set(AIKey, "")
	if again.Has(AIKey) {
		t.Fatal("an empty value did not clear the secret")
	}
}
