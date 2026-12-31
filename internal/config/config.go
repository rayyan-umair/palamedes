// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/config/config.go
//  Description:  The settings people choose, in one place for every reader:
//                the setup wizard writes them, the engine and the console
//                read and change them. Persisted as settings.json in the
//                data folder. Secrets (API keys, signing secrets) are never
//                in this file: they live in the encrypted secret store, and
//                settings only say whether one is set.
//
//                  Organization  name, device name, security contact
//                  Protection    mode, interruptions, quiet hours,
//                                notifications, retention
//                  AI            off, a local model (Ollama), an
//                                OpenAI-compatible API, or Anthropic
//                  Destinations  where alerts go: webhook, Slack, Teams,
//                                syslog (SIEM)
//
//                Anything that sends data off this computer is off until
//                someone configures it, and a remote AI provider also needs
//                explicit consent (ADR 0011).
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"palamedes/internal/platform"
)

// FileName is the settings file inside the data folder.
const FileName = "settings.json"

// Settings are everything a person can choose.
type Settings struct {
	// Protection
	Mode          string `json:"mode"`           // observe | assist | execute, used when run starts without --mode
	Budget        int    `json:"budget"`         // interrupting questions per day
	QuietStart    string `json:"quiet_start"`    // "22:00"; empty: no quiet hours
	QuietEnd      string `json:"quiet_end"`      // "07:30"
	Notifications bool   `json:"notifications"`  // Windows desktop notifications
	RetentionDays int    `json:"retention_days"` // raw event retention

	Organization Organization  `json:"organization"`
	AI           AI            `json:"ai"`
	Destinations []Destination `json:"destinations"`

	SetupCompleted time.Time `json:"setup_completed,omitempty"` // set by the setup wizard
}

// Organization identifies who runs this computer's protection.
type Organization struct {
	Name    string `json:"name"`    // shown in the console and in forwarded alerts
	Device  string `json:"device"`  // asset name; empty: the computer name
	Contact string `json:"contact"` // security team, shown with "Not you?" questions
}

// AI providers.
const (
	AIOff       = "off"
	AIOllama    = "ollama"    // local model, http://127.0.0.1:11434
	AIOpenAI    = "openai"    // any OpenAI-compatible chat completions API
	AIAnthropic = "anthropic" // Anthropic Messages API
)

// AI configures the optional plain-language summaries of findings.
type AI struct {
	Provider      string `json:"provider"`
	URL           string `json:"url"`
	Model         string `json:"model"`
	RemoteConsent bool   `json:"remote_consent"` // required when the URL is not on this computer
	HasKey        bool   `json:"has_key"`        // read-only: an API key is stored
}

// Destination kinds.
const (
	DestWebhook = "webhook" // JSON POST, optionally signed with HMAC-SHA256
	DestSlack   = "slack"   // Slack incoming webhook
	DestTeams   = "teams"   // Microsoft Teams workflow webhook (Adaptive Card)
	DestSyslog  = "syslog"  // RFC 5424 to a SIEM collector
)

// Destination is one place alerts are sent.
type Destination struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	URL         string `json:"url"`          // https URL, or host:port for syslog
	Protocol    string `json:"protocol"`     // syslog: udp | tcp | tls
	MinSeverity string `json:"min_severity"` // low | medium | high | critical
	Enabled     bool   `json:"enabled"`
	HasSecret   bool   `json:"has_secret"` // read-only: a signing secret is stored
}

// Defaults are the settings before anyone chooses.
func Defaults() Settings {
	return Settings{
		Mode: "assist", Budget: 3, Notifications: true, RetentionDays: 30,
		AI:           AI{Provider: AIOff, URL: DefaultURL(AIOllama), Model: "llama3.2"},
		Destinations: []Destination{},
	}
}

// DefaultURL is the usual endpoint of each AI provider.
func DefaultURL(provider string) string {
	switch provider {
	case AIOllama:
		return "http://127.0.0.1:11434"
	case AIOpenAI:
		return "https://api.openai.com/v1"
	case AIAnthropic:
		return "https://api.anthropic.com"
	}
	return ""
}

var (
	idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	modes     = map[string]bool{"observe": true, "assist": true, "execute": true}
	providers = map[string]bool{AIOff: true, AIOllama: true, AIOpenAI: true, AIAnthropic: true}
	kinds     = map[string]bool{DestWebhook: true, DestSlack: true, DestTeams: true, DestSyslog: true}
	levels    = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
)

// MaxDestinations bounds the alert destinations.
const MaxDestinations = 10

// Validate checks every field and says exactly what is wrong.
func (s Settings) Validate() error {
	if !modes[s.Mode] {
		return errors.New("mode must be observe, assist or execute")
	}
	if s.Budget < 0 || s.Budget > 50 {
		return errors.New("questions per day must be between 0 and 50")
	}
	if (s.QuietStart == "") != (s.QuietEnd == "") {
		return errors.New("give both a start and an end for quiet hours, or neither")
	}
	for _, t := range []string{s.QuietStart, s.QuietEnd} {
		if t == "" {
			continue
		}
		if _, err := time.Parse("15:04", t); err != nil {
			return fmt.Errorf("%q is not a time like 22:00", t)
		}
	}
	if s.RetentionDays < 1 || s.RetentionDays > 365 {
		return errors.New("event retention must be between 1 and 365 days")
	}
	o := s.Organization
	for _, f := range []struct {
		name, v string
		max     int
	}{{"organization name", o.Name, 100}, {"device name", o.Device, 64}, {"security contact", o.Contact, 200}} {
		if err := plainText(f.name, f.v, f.max); err != nil {
			return err
		}
	}
	if err := s.AI.validate(); err != nil {
		return err
	}
	if len(s.Destinations) > MaxDestinations {
		return fmt.Errorf("at most %d alert destinations", MaxDestinations)
	}
	seen := map[string]bool{}
	for i, d := range s.Destinations {
		if err := d.validate(); err != nil {
			return fmt.Errorf("destination %d (%s): %w", i+1, d.Name, err)
		}
		if seen[d.ID] {
			return fmt.Errorf("two destinations share the id %q", d.ID)
		}
		seen[d.ID] = true
	}
	return nil
}

func (a AI) validate() error {
	if !providers[a.Provider] {
		return errors.New("AI provider must be off, ollama, openai or anthropic")
	}
	if a.Provider == AIOff {
		return nil
	}
	if a.Model == "" || len(a.Model) > 100 || strings.ContainsAny(a.Model, " \t\r\n") {
		return errors.New("name the AI model, for example llama3.2")
	}
	u, local, err := Endpoint(a.URL)
	if err != nil {
		return fmt.Errorf("AI address: %w", err)
	}
	if a.Provider == AIOllama && !local {
		return errors.New("a local model must run on this computer (127.0.0.1 or localhost)")
	}
	if !local && u.Scheme != "https" {
		return errors.New("an AI provider off this computer must use https")
	}
	if !local && !a.RemoteConsent {
		return errors.New("sending finding explanations to " + u.Hostname() + " needs consent: tick the confirmation")
	}
	return nil
}

func (d Destination) validate() error {
	if !idPattern.MatchString(d.ID) {
		return errors.New("id must be 1 to 32 lower-case letters, digits or dashes")
	}
	if !kinds[d.Kind] {
		return errors.New("type must be webhook, slack, teams or syslog")
	}
	if err := plainText("name", d.Name, 60); err != nil {
		return err
	}
	if d.Name == "" {
		return errors.New("give it a name")
	}
	if !levels[d.MinSeverity] {
		return errors.New("minimum severity must be low, medium, high or critical")
	}
	if d.Kind == DestSyslog {
		host, port, err := net.SplitHostPort(d.URL)
		if err != nil || host == "" || port == "" {
			return errors.New("syslog needs host:port, for example siem.example.com:514")
		}
		if d.Protocol != "udp" && d.Protocol != "tcp" && d.Protocol != "tls" {
			return errors.New("syslog protocol must be udp, tcp or tls")
		}
		return nil
	}
	u, local, err := Endpoint(d.URL)
	if err != nil {
		return err
	}
	if !local && u.Scheme != "https" {
		return errors.New("the URL must start with https://")
	}
	return nil
}

// Endpoint parses an http(s) URL and reports whether it is on this computer.
func Endpoint(raw string) (*url.URL, bool, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, false, errors.New("enter a full address starting with https://")
	}
	if u.User != nil {
		return nil, false, errors.New("put credentials in the key field, not in the address")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return u, host == "localhost" || (ip != nil && ip.IsLoopback()), nil
}

// NoRedirect makes an HTTP client treat a redirect as the answer instead of
// following it: keys, signatures and findings go to the address the user
// entered, or nowhere.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// SameEndpoint reports whether a and b are the same provider at the same
// host, so a key stored for one may be sent to the other.
func SameEndpoint(a, b AI) bool {
	x, _, errA := Endpoint(a.URL)
	y, _, errB := Endpoint(b.URL)
	return errA == nil && errB == nil && a.Provider == b.Provider && x.Scheme == y.Scheme && strings.EqualFold(x.Host, y.Host)
}

// Remote reports whether the AI provider sends anything off this computer.
func (a AI) Remote() bool {
	if a.Provider == AIOff {
		return false
	}
	_, local, err := Endpoint(a.URL)
	return err == nil && !local
}

func plainText(name, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("%s is longer than %d characters", name, max)
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", name)
		}
	}
	return nil
}

// Quiet reports whether t falls inside quiet hours. A range that crosses
// midnight (22:00 to 07:30) works as expected.
func (s Settings) Quiet(t time.Time) bool {
	if s.QuietStart == "" {
		return false
	}
	a, _ := time.Parse("15:04", s.QuietStart)
	b, _ := time.Parse("15:04", s.QuietEnd)
	lt := t.Local()
	now := lt.Hour()*60 + lt.Minute()
	start, end := a.Hour()*60+a.Minute(), b.Hour()*60+b.Minute()
	if start <= end {
		return now >= start && now < end
	}
	return now >= start || now < end
}

// legacy holds 0.3 settings fields, migrated on load.
type legacy struct {
	Narration      bool   `json:"narration"`
	NarrationURL   string `json:"narration_url"`
	NarrationModel string `json:"narration_model"`
}

// Load reads settings.json from dir. A missing or invalid file gives the
// defaults (with ok false), so a damaged file never stops protection.
func Load(dir string) (s Settings, ok bool) {
	s = Defaults()
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return s, false
	}
	loaded := Defaults()
	if json.Unmarshal(data, &loaded) != nil {
		return s, false
	}
	var old legacy
	if json.Unmarshal(data, &old) == nil && old.Narration && loaded.AI.Provider == AIOff {
		loaded.AI = AI{Provider: AIOllama, URL: old.NarrationURL, Model: old.NarrationModel}
	}
	if loaded.Destinations == nil {
		loaded.Destinations = []Destination{}
	}
	if loaded.Validate() != nil {
		return s, false
	}
	return loaded, true
}

// Save validates s and writes it to dir atomically (write, then rename), so
// a crash mid-save never leaves a half-written file.
func Save(dir string, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	s.AI.HasKey = false // derived, never stored
	for i := range s.Destinations {
		s.Destinations[i].HasSecret = false
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return platform.WriteFile(filepath.Join(dir, FileName), data)
}
