// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/integrations_test.go
//  Description:  End to end: a finding reaches a configured webhook with its
//                stored signing secret and leaves an egress record; a
//                lower-severity destination stays quiet; secrets are write-
//                only (flags in settings, never values); remote AI needs
//                consent and its use is recorded.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/config"
	"palamedes/internal/event"
	"palamedes/internal/evidence"
	"palamedes/internal/forward"
)

func TestFindingIsForwardedAndRecorded(t *testing.T) {
	var hits, signed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Palamedes-Signature") == "sha256="+forward.Sign("hush", r.Header.Get("X-Palamedes-Timestamp"), body) {
			signed.Add(1)
		}
		hits.Add(1)
	}))
	defer srv.Close()
	e := newEngine(t, action.Assist)
	s := e.Settings()
	s.Destinations = []config.Destination{
		{ID: "soc", Kind: config.DestWebhook, Name: "SOC", URL: srv.URL, MinSeverity: "high", Enabled: true},
		{ID: "quiet", Kind: config.DestWebhook, Name: "Off", URL: srv.URL, MinSeverity: "low", Enabled: false},
	}
	hush := "hush"
	if err := e.SetSettingsWith(s, SecretUpdate{Destinations: map[string]*string{"soc": &hush}}); err != nil {
		t.Fatal(err)
	}
	got := e.Settings()
	if !got.Destinations[0].HasSecret || got.Destinations[1].HasSecret {
		t.Fatalf("secret flags: %+v", got.Destinations)
	}
	raw, _ := os.ReadFile(filepath.Join(e.DataDir(), config.FileName))
	if strings.Contains(string(raw), "hush") {
		t.Fatal("a secret was written to settings.json")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Forward.Run(ctx)
	_ = e.Ingest(event.Event{Time: time.Now(), Kind: event.ProcessStart, Source: "t", Key: "r", Image: `C:\Windows\System32\rundll32.exe`,
		CommandLine: `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 652 l.dmp full`})
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != 1 || signed.Load() != 1 {
		t.Fatalf("webhook got %d alerts (%d signed), want 1 signed", hits.Load(), signed.Load())
	}
	egress := 0
	_ = e.Chain().Each(func(r evidence.Record) {
		if r.Kind == evidence.KindEgress {
			var m map[string]any
			_ = json.Unmarshal(r.Data, &m)
			if m["destination"] == "SOC" {
				egress++
			}
		}
	})
	if egress != 1 {
		t.Fatalf("%d egress records, want 1", egress)
	}
	if eg := e.Egresses(); len(eg) != 2 || eg[0].Stat.Sent != 1 {
		t.Fatalf("egress list: %+v", eg)
	}
}

func TestRemoteAINeedsConsentAndIsRecorded(t *testing.T) {
	e := newEngine(t, action.Assist)
	s := e.Settings()
	s.AI = config.AI{Provider: config.AIAnthropic, URL: "https://api.anthropic.com", Model: "claude-sonnet-5-5"}
	if e.SetSettings(s) == nil {
		t.Fatal("remote AI was accepted without consent")
	}
	s.AI.RemoteConsent = true
	key := "sk-ant-test"
	if err := e.SetSettingsWith(s, SecretUpdate{AIKey: &key}); err != nil {
		t.Fatal(err)
	}
	if !e.Settings().AI.HasKey {
		t.Fatal("the key flag is not set")
	}
	eg := e.Egresses()
	if len(eg) != 1 || eg[0].Kind != "ai" || eg[0].Host != "api.anthropic.com" {
		t.Fatalf("egress: %+v", eg)
	}
}
