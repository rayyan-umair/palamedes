// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/privacy/privacy_test.go
//  Description:  Tests for the privacy boundary: titles become categories and
//                salted digests; the same title hashes differently per install.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package privacy

import (
	"path/filepath"
	"testing"
)

func TestCategorize(t *testing.T) {
	cases := map[[2]string]string{
		{`C:\Program Files\Google\Chrome\Application\chrome.exe`, "Inbox (3) - Gmail"}: "browser: mail",
		{"chrome.exe", "Cisco NetAcad course"}:                                         "browser: study",
		{"chrome.exe", "Recipes"}:                                                      CatBrowser,
		{"Code.exe", "main.go"}:                                                        CatDevelopment,
		{"Git-2.47.1-64-bit.exe", "Git 2.47.1 Setup"}:                                  CatInstaller,
		{"mystery.exe", "Untitled"}:                                                    CatUnknown,
	}
	for in, want := range cases {
		if got := Categorize(in[0], in[1]); got != want {
			t.Errorf("Categorize(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestHasherIsSaltedAndStable(t *testing.T) {
	dir := t.TempDir()
	a, err := NewHasher(filepath.Join(dir, "salt"))
	if err != nil {
		t.Fatal(err)
	}
	again, _ := NewHasher(filepath.Join(dir, "salt"))
	other := EphemeralHasher()
	title := "Q3 layoffs - confidential.docx"
	if a.Sum(title) != again.Sum(title) {
		t.Fatal("the same install must hash a title the same way")
	}
	if a.Sum(title) == other.Sum(title) {
		t.Fatal("different installs must not share digests")
	}
	if len(a.Sum(title)) != 16 {
		t.Fatal("digest length changed")
	}
}
