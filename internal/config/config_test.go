// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/config/config_test.go
//  Description:  Tests for settings validation (remote AI needs https and
//                consent, a local model must be local, destinations are
//                checked), atomic save, load, and migration from 0.3.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidation(t *testing.T) {
	ok := func(f func(*Settings)) Settings { s := Defaults(); f(&s); return s }
	good := []Settings{
		Defaults(),
		ok(func(s *Settings) { s.AI = AI{Provider: AIOllama, URL: "http://127.0.0.1:11434", Model: "llama3.2"} }),
		ok(func(s *Settings) {
			s.AI = AI{Provider: AIAnthropic, URL: DefaultURL(AIAnthropic), Model: "claude-sonnet-5-5", RemoteConsent: true}
		}),
		ok(func(s *Settings) {
			s.AI = AI{Provider: AIOpenAI, URL: "http://localhost:1234/v1", Model: "local-model"}
		}),
		ok(func(s *Settings) {
			s.Destinations = []Destination{
				{ID: "soc", Kind: DestWebhook, Name: "SOC", URL: "https://soc.example.com/hook", MinSeverity: "high", Enabled: true},
				{ID: "siem", Kind: DestSyslog, Name: "SIEM", URL: "siem.example.com:6514", Protocol: "tls", MinSeverity: "medium"},
			}
		}),
	}
	for i, s := range good {
		if err := s.Validate(); err != nil {
			t.Errorf("good %d rejected: %v", i, err)
		}
	}
	bad := map[string]Settings{
		"remote ollama":     ok(func(s *Settings) { s.AI = AI{Provider: AIOllama, URL: "http://10.0.0.5:11434", Model: "m"} }),
		"remote no consent": ok(func(s *Settings) { s.AI = AI{Provider: AIOpenAI, URL: DefaultURL(AIOpenAI), Model: "gpt"} }),
		"remote over http": ok(func(s *Settings) {
			s.AI = AI{Provider: AIOpenAI, URL: "http://api.example.com/v1", Model: "m", RemoteConsent: true}
		}),
		"key in url": ok(func(s *Settings) {
			s.AI = AI{Provider: AIOpenAI, URL: "https://u:p@api.example.com", Model: "m", RemoteConsent: true}
		}),
		"no model":     ok(func(s *Settings) { s.AI = AI{Provider: AIOllama, URL: DefaultURL(AIOllama)} }),
		"bad mode":     ok(func(s *Settings) { s.Mode = "panic" }),
		"control char": ok(func(s *Settings) { s.Organization.Name = "Acme\x00" }),
		"http webhook": ok(func(s *Settings) {
			s.Destinations = []Destination{{ID: "a", Kind: DestWebhook, Name: "A", URL: "http://x.example.com", MinSeverity: "low"}}
		}),
		"syslog without port": ok(func(s *Settings) {
			s.Destinations = []Destination{{ID: "a", Kind: DestSyslog, Name: "A", URL: "siem", Protocol: "udp", MinSeverity: "low"}}
		}),
		"duplicate ids": ok(func(s *Settings) {
			d := Destination{ID: "a", Kind: DestSlack, Name: "A", URL: "https://hooks.slack.com/x", MinSeverity: "low"}
			s.Destinations = []Destination{d, d}
		}),
	}
	for name, s := range bad {
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSaveLoadAndMigrate(t *testing.T) {
	dir := t.TempDir()
	s := Defaults()
	s.Organization.Name = "Acme"
	s.AI.HasKey = true // derived: must not be written
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, FileName))
	if strings.Contains(string(raw), `"has_key": true`) {
		t.Fatal("a derived flag was saved")
	}
	got, ok := Load(dir)
	if !ok || got.Organization.Name != "Acme" {
		t.Fatalf("load: %v %+v", ok, got)
	}
	// 0.3 settings with local narration on become an Ollama provider.
	old := `{"mode":"assist","budget":3,"retention_days":30,"narration":true,"narration_url":"http://127.0.0.1:11434","narration_model":"phi3"}`
	_ = os.WriteFile(filepath.Join(dir, FileName), []byte(old), 0o600)
	got, ok = Load(dir)
	if !ok || got.AI.Provider != AIOllama || got.AI.Model != "phi3" {
		t.Fatalf("migration: %v %+v", ok, got.AI)
	}
	// A damaged file falls back to defaults instead of stopping protection.
	_ = os.WriteFile(filepath.Join(dir, FileName), []byte("{"), 0o600)
	if got, ok = Load(dir); ok || got.Mode != "assist" {
		t.Fatal("a damaged file was not replaced by defaults")
	}
}
