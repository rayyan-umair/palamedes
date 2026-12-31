// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/setup/setup_test.go
//  Description:  Tests for the setup engine, on the simulated system: the
//                administrator step round trip, Apply end to end (settings,
//                sealed secrets, the console link found in the log), plans
//                that must be refused, and only one Apply at a time.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package setup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"palamedes/internal/config"
	"palamedes/internal/secrets"
)

func fast(t *testing.T) (*Wizard, string) {
	t.Helper()
	dir := t.TempDir()
	return New(&Simulator{Delay: time.Millisecond}, dir), dir
}

func wait(t *testing.T, w *Wizard) Progress {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if p := w.Progress(); p.Finished {
			return p
		}
	}
	t.Fatal("Apply did not finish")
	return Progress{}
}

func TestChecksAndAdminStep(t *testing.T) {
	w, dir := fast(t)
	if !NeedsAdmin(w.Checks(context.Background())) {
		t.Fatal("a fresh machine should need the administrator step")
	}
	steps, err := w.FixAdmin(context.Background())
	if err != nil || len(steps) != 3 {
		t.Fatalf("FixAdmin = %v, %v", steps, err)
	}
	if NeedsAdmin(w.Checks(context.Background())) {
		t.Fatal("still needs the administrator step after it ran")
	}
	if st := w.LoadState(); st.AdminDone.IsZero() || st.GroupAdded == "" {
		t.Fatalf("state not recorded: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, "setup-state.json")); err != nil {
		t.Fatal(err)
	}
}

func TestApplyEndToEnd(t *testing.T) {
	w, dir := fast(t)
	s := config.Defaults()
	s.Organization = config.Organization{Name: "Contoso", Contact: "soc@contoso.com"}
	s.AI = config.AI{Provider: config.AIOpenAI, URL: "https://ai.contoso.com/v1", Model: "gpt-4o-mini", RemoteConsent: true}
	s.Destinations = []config.Destination{{ID: "soc", Kind: config.DestWebhook, Name: "SOC", URL: "https://hooks.contoso.com/p", MinSeverity: "high", Enabled: true}}
	key, secret := "sk-test-123", "hmac-secret"
	if err := w.Apply(Plan{Settings: s, AIKey: &key, DestSecrets: map[string]*string{"soc": &secret}, Install: true, StartAtSignIn: true, StartNow: true}); err != nil {
		t.Fatal(err)
	}
	p := wait(t, w)
	if !p.OK || !strings.HasPrefix(p.URL, "http://127.0.0.1:7470/") {
		t.Fatalf("progress = %+v", p)
	}
	for _, st := range p.Steps {
		if st.State != Done && st.State != Skipped {
			t.Errorf("step %s ended %s", st.ID, st.State)
		}
	}
	got, ok := config.Load(dir)
	if !ok || got.Organization.Name != "Contoso" || got.SetupCompleted.IsZero() || len(got.Destinations) != 1 {
		t.Fatalf("settings not saved: %+v", got)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, config.FileName))
	if strings.Contains(string(raw), key) || strings.Contains(string(raw), secret) {
		t.Fatal("a secret was written to settings.json")
	}
	store, _ := secrets.Open(dir)
	if v, _ := store.Get(secrets.AIKey); v != key {
		t.Fatal("the AI key was not stored")
	}
	if v, _ := store.Get(secrets.DestinationSecret("soc")); v != secret {
		t.Fatal("the signing secret was not stored")
	}
	if !w.System().HasTask() || !w.System().Running() {
		t.Fatal("the task was not registered or Palamedes not started")
	}

	// Applying again with no new secrets keeps the saved ones.
	if err := w.Apply(Plan{Settings: got}); err != nil {
		t.Fatal(err)
	}
	wait(t, w)
	store, _ = secrets.Open(dir)
	if v, _ := store.Get(secrets.AIKey); v != key {
		t.Fatal("re-applying lost the AI key")
	}
}

func TestApplyRefusesBadPlans(t *testing.T) {
	w, _ := fast(t)
	bad := config.Defaults()
	bad.AI = config.AI{Provider: config.AIOpenAI, URL: "https://ai.example.com/v1", Model: "m"} // no consent
	if err := w.Apply(Plan{Settings: bad}); err == nil {
		t.Fatal("remote AI without consent was accepted")
	}
	bad = config.Defaults()
	bad.Mode = "rampage"
	if err := w.Apply(Plan{Settings: bad}); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if p := w.Progress(); p.Running || len(p.Steps) != 0 {
		t.Fatal("a refused plan started applying")
	}
}

func TestOneApplyAtATime(t *testing.T) {
	dir := t.TempDir()
	w := New(&Simulator{Delay: 200 * time.Millisecond}, dir)
	if err := w.Apply(Plan{Settings: config.Defaults(), StartNow: true}); err != nil {
		t.Fatal(err)
	}
	if err := w.Apply(Plan{Settings: config.Defaults()}); err != ErrBusy {
		t.Fatalf("second Apply = %v, want ErrBusy", err)
	}
	wait(t, w)
}

func TestFindURLReadsOnlyNewLines(t *testing.T) {
	log := filepath.Join(t.TempDir(), "palamedes.log")
	old := `t level=INFO msg="dashboard ready" url=http://127.0.0.1:7470/?token=old` + "\n"
	if err := os.WriteFile(log, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	mark := logSize(log)
	if u := findURL(log, mark); u != "" {
		t.Fatalf("found a stale link %q", u)
	}
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`t level=INFO msg="dashboard ready" url=http://127.0.0.1:7470/?token=new` + "\n")
	f.Close()
	if u := findURL(log, mark); u != "http://127.0.0.1:7470/?token=new" {
		t.Fatalf("findURL = %q", u)
	}
}

func TestConsoleLinkFormats(t *testing.T) {
	for line, want := range map[string]string{
		`time=2026-12-30T16:12:25.614-05:00 level=INFO msg="dashboard ready" url="http://127.0.0.1:7470/?token=5e12ab"`: "http://127.0.0.1:7470/?token=5e12ab",
		`t level=INFO msg="dashboard ready" url=http://127.0.0.1:7470/?token=ab12 extra=1`:                              "http://127.0.0.1:7470/?token=ab12",
		`t level=INFO msg="dashboard ready" url="http://evil.example/?token=1"`:                                         "",
		`t level=INFO msg="collector stopped" url="http://127.0.0.1:7470/?token=1"`:                                     "",
	} {
		if got := consoleLink(line); got != want {
			t.Errorf("consoleLink(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestFindURLAfterRotation(t *testing.T) {
	log := filepath.Join(t.TempDir(), "palamedes.log")
	line := `t level=INFO msg="dashboard ready" url=http://127.0.0.1:7470/?token=fresh` + "\n"
	if err := os.WriteFile(log, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	// A mark beyond the end means the file was rotated after it was taken.
	if u := findURL(log, 1<<20); u != "http://127.0.0.1:7470/?token=fresh" {
		t.Fatalf("after rotation findURL = %q", u)
	}
	if u := ConsoleURL(log); u != "http://127.0.0.1:7470/?token=fresh" {
		t.Fatalf("ConsoleURL = %q", u)
	}
}

func TestAdminReportNeverOverwrites(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(out, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunAdmin(context.Background(), &Simulator{}, "user", out); err == nil {
		t.Fatal("the administrator step overwrote an existing file")
	}
}
