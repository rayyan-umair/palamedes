// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/forward/forward_test.go
//  Description:  Webhooks are signed verifiably; Slack, Teams and syslog
//                payloads have the documented shape; severity filtering;
//                the dispatcher retries, records, and drops the oldest when
//                full instead of blocking.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package forward

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"palamedes/internal/config"
)

var sample = Alert{Event: "new", ID: "F-00001", Title: "Word started PowerShell", Severity: "high", Score: 0.71,
	Origin: "winword.exe", Techniques: []string{"T1204.002"}, Summary: "s", Device: "PC-1", Product: "Palamedes", Version: "t"}

func TestWebhookIsSigned(t *testing.T) {
	var got atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		want := "sha256=" + Sign("s3cret", r.Header.Get("X-Palamedes-Timestamp"), body)
		if r.Header.Get("X-Palamedes-Signature") != want {
			t.Error("signature does not verify")
		}
		var m map[string]any
		if json.Unmarshal(body, &m) != nil || m["type"] != "palamedes.finding" {
			t.Errorf("payload: %s", body)
		}
		got.Store(true)
	}))
	defer srv.Close()
	d := config.Destination{ID: "w", Kind: config.DestWebhook, URL: srv.URL, MinSeverity: "low", Enabled: true}
	if err := Send(context.Background(), srv.Client(), d, "s3cret", sample); err != nil || !got.Load() {
		t.Fatalf("send: %v", err)
	}
}

func TestSlackAndTeamsShapes(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		bodies = append(bodies, m)
	}))
	defer srv.Close()
	for _, k := range []string{config.DestSlack, config.DestTeams} {
		d := config.Destination{ID: k, Kind: k, URL: srv.URL, MinSeverity: "low", Enabled: true}
		if err := Send(context.Background(), srv.Client(), d, "", sample); err != nil {
			t.Fatal(err)
		}
	}
	if txt, _ := bodies[0]["text"].(string); !strings.Contains(txt, "[High] Word started PowerShell") {
		t.Errorf("slack: %v", bodies[0])
	}
	if bodies[1]["type"] != "message" || bodies[1]["attachments"] == nil {
		t.Errorf("teams: %v", bodies[1])
	}
}

func TestSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP here")
	}
	defer pc.Close()
	d := config.Destination{ID: "s", Kind: config.DestSyslog, URL: pc.LocalAddr().String(), Protocol: "udp", MinSeverity: "low", Enabled: true}
	if err := Send(context.Background(), nil, d, "", sample); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	line := string(buf[:n])
	if !strings.HasPrefix(line, "<83>1 ") || !strings.Contains(line, " PC-1 palamedes ") || !strings.Contains(line, `"F-00001"`) {
		t.Fatalf("syslog line: %s", line)
	}
}

func TestWants(t *testing.T) {
	d := config.Destination{MinSeverity: "high", Enabled: true}
	if Wants(d, "medium") || !Wants(d, "critical") {
		t.Fatal("severity filter wrong")
	}
	d.Enabled = false
	if Wants(d, "critical") {
		t.Fatal("a disabled destination wanted an alert")
	}
}

func TestDispatcherRetriesAndNeverBlocks(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	d := NewDispatcher()
	d.backoff = []time.Duration{time.Millisecond, time.Millisecond}
	var sent atomic.Int32
	d.Sent = func(config.Destination, Alert) { sent.Add(1) }
	dest := config.Destination{ID: "w", Kind: config.DestWebhook, URL: srv.URL, MinSeverity: "low", Enabled: true}
	// Fill past capacity before the worker starts: Enqueue must not block.
	for i := 0; i < QueueSize+5; i++ {
		d.Enqueue(dest, "", sample)
	}
	if st := d.Stats()["w"]; st.Dropped != 5 {
		t.Fatalf("dropped %d, want 5", st.Dropped)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for sent.Load() < QueueSize && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := d.Stats()["w"]; st.Sent != QueueSize || st.Failed != 0 {
		t.Fatalf("stats after a retried first attempt: %+v", st)
	}
}

// TestRedirectsAreNotFollowed: a finding goes to the address that was
// configured or nowhere, and text in it cannot act as Slack markup.
func TestRedirectsAreNotFollowed(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	d := config.Destination{ID: "x", Name: "x", Kind: config.DestWebhook, URL: first.URL, Enabled: true, MinSeverity: "low"}
	if err := Send(context.Background(), NewDispatcher().Client(), d, "s", Alert{Severity: "high"}); err == nil || reached {
		t.Fatalf("followed a redirect (err %v, reached %v)", err, reached)
	}
	if got := slackText(Alert{Severity: "high", Title: "<!channel> & <https://evil.example|bank>"}); strings.Contains(got, "<") {
		t.Fatalf("markup survived: %s", got)
	}
}
