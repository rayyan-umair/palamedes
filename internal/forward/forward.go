// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/forward/forward.go
//  Description:  Sends alerts about new and escalated findings to the
//                destinations an organization configured:
//                  webhook  JSON POST; with a signing secret, every request
//                           carries X-Palamedes-Timestamp and
//                           X-Palamedes-Signature: sha256=HMAC(secret,
//                           timestamp + "." + body), so the receiver can
//                           reject forgeries and replays
//                  slack    a Slack incoming webhook message
//                  teams    a Microsoft Teams workflow webhook (Adaptive Card)
//                  syslog   one RFC 5424 line to a SIEM collector over UDP,
//                           TCP (octet-counted) or TLS
//                An alert carries the finding's summary fields only: never
//                raw events, command lines from the event stream, or
//                evidence. A single worker sends in order, retries twice
//                with back-off, and never blocks detection: when the queue
//                is full the oldest alert is dropped and counted.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package forward

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"palamedes/internal/config"
)

// Alert is everything that leaves this computer about one finding.
type Alert struct {
	Event        string    `json:"event"` // new | escalated | test
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Severity     string    `json:"severity"`
	Score        float64   `json:"score"`
	Status       string    `json:"status"`
	Origin       string    `json:"origin"`
	Techniques   []string  `json:"techniques"`
	Summary      string    `json:"summary"`
	Created      time.Time `json:"created"`
	Updated      time.Time `json:"updated"`
	Organization string    `json:"organization,omitempty"`
	Device       string    `json:"device"`
	Contact      string    `json:"contact,omitempty"`
	Product      string    `json:"product"`
	Version      string    `json:"version"`
}

var rank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// Wants reports whether d takes an alert of severity sev.
func Wants(d config.Destination, sev string) bool {
	return d.Enabled && rank[sev] >= rank[d.MinSeverity]
}

// Timeout bounds one delivery attempt.
const Timeout = 10 * time.Second

// Send delivers a to d once.
func Send(ctx context.Context, client *http.Client, d config.Destination, secret string, a Alert) error {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	switch d.Kind {
	case config.DestWebhook:
		body, _ := json.Marshal(map[string]any{"type": "palamedes.finding", "sent": time.Now().UTC(), "alert": a})
		return post(ctx, client, d.URL, body, a, secret)
	case config.DestSlack:
		body, _ := json.Marshal(map[string]string{"text": slackText(a)})
		return post(ctx, client, d.URL, body, a, "")
	case config.DestTeams:
		body, _ := json.Marshal(teamsCard(a))
		return post(ctx, client, d.URL, body, a, "")
	case config.DestSyslog:
		return syslog(ctx, d, a)
	}
	return fmt.Errorf("unknown destination type %q", d.Kind)
}

func post(ctx context.Context, client *http.Client, url string, body []byte, a Alert, secret string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", a.Product+"/"+a.Version)
	req.Header.Set("X-Palamedes-Event", a.Event)
	if secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-Palamedes-Timestamp", ts)
		req.Header.Set("X-Palamedes-Signature", "sha256="+Sign(secret, ts, body))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %s", resp.Status)
	}
	return nil
}

// Sign is the webhook signature: hex(HMAC-SHA256(secret, ts + "." + body)).
func Sign(secret, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func label(a Alert) string {
	if a.Event == "test" {
		return "Test"
	}
	return strings.ToUpper(a.Severity[:1]) + a.Severity[1:]
}

// slackEscape keeps text from a finding (program names, addresses an attacker
// chose) from acting as Slack markup: a mention of the channel, a false link.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// teamsEscape does the same for the links Adaptive Cards understand.
var teamsEscape = strings.NewReplacer("[", "\\[", "]", "\\]")

func slackText(a Alert) string {
	a.Title, a.Origin, a.Summary = slackEscape.Replace(a.Title), slackEscape.Replace(a.Origin), slackEscape.Replace(a.Summary)
	where := a.Device
	if a.Organization != "" {
		where = a.Organization + " / " + a.Device
	}
	s := fmt.Sprintf("*[%s] %s*\nScore %.2f · %s · %s · from %s", label(a), a.Title, a.Score, where, a.ID, a.Origin)
	if len(a.Techniques) > 0 {
		s += " · " + strings.Join(a.Techniques, ", ")
	}
	if a.Summary != "" {
		s += "\n" + a.Summary
	}
	return s
}

func teamsCard(a Alert) map[string]any {
	a.Title, a.Origin, a.Summary = teamsEscape.Replace(a.Title), teamsEscape.Replace(a.Origin), teamsEscape.Replace(a.Summary)
	facts := []map[string]string{
		{"title": "Severity", "value": label(a)},
		{"title": "Score", "value": fmt.Sprintf("%.2f", a.Score)},
		{"title": "Device", "value": a.Device},
		{"title": "Finding", "value": a.ID},
		{"title": "Origin", "value": a.Origin},
	}
	if len(a.Techniques) > 0 {
		facts = append(facts, map[string]string{"title": "ATT&CK", "value": strings.Join(a.Techniques, ", ")})
	}
	if a.Contact != "" {
		facts = append(facts, map[string]string{"title": "Contact", "value": a.Contact})
	}
	return map[string]any{
		"type": "message",
		"attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard", "version": "1.4",
				"body": []map[string]any{
					{"type": "TextBlock", "text": "Palamedes · " + a.Title, "weight": "Bolder", "size": "Medium", "wrap": true},
					{"type": "FactSet", "facts": facts},
					{"type": "TextBlock", "text": a.Summary, "wrap": true},
				},
			},
		}},
	}
}

// syslogSeverity maps finding severity to RFC 5424 severity.
var syslogSeverity = map[string]int{"critical": 2, "high": 3, "medium": 4, "low": 5}

// Line formats a as one RFC 5424 message (facility 10, security/authorization).
func Line(a Alert, host string) string {
	sev, ok := syslogSeverity[a.Severity]
	if !ok {
		sev = 6
	}
	msg, _ := json.Marshal(a)
	if host == "" {
		host = "-"
	}
	return fmt.Sprintf("<%d>1 %s %s palamedes %d %s - %s",
		10*8+sev, time.Now().UTC().Format(time.RFC3339), strings.ReplaceAll(host, " ", "-"), os.Getpid(), "finding", msg)
}

func syslog(ctx context.Context, d config.Destination, a Alert) error {
	host, _ := os.Hostname()
	if a.Device != "" {
		host = a.Device
	}
	line := Line(a, host)
	dl := net.Dialer{Timeout: Timeout}
	var (
		conn net.Conn
		err  error
	)
	switch d.Protocol {
	case "udp":
		conn, err = dl.DialContext(ctx, "udp", d.URL)
	case "tcp":
		conn, err = dl.DialContext(ctx, "tcp", d.URL)
	case "tls":
		h, _, _ := net.SplitHostPort(d.URL)
		td := tls.Dialer{NetDialer: &dl, Config: &tls.Config{ServerName: h, MinVersion: tls.VersionTLS12}}
		conn, err = td.DialContext(ctx, "tcp", d.URL)
	default:
		return fmt.Errorf("unknown syslog protocol %q", d.Protocol)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(Timeout))
	if d.Protocol == "udp" {
		_, err = conn.Write([]byte(line))
	} else {
		_, err = fmt.Fprintf(conn, "%d %s", len(line), line) // RFC 6587 octet counting
	}
	return err
}

// ── The dispatcher ───────────────────────────────────────────────────────────

// Stat is one destination's delivery record.
type Stat struct {
	ID        string    `json:"id"`
	Sent      int       `json:"sent"`
	Failed    int       `json:"failed"`
	Dropped   int       `json:"dropped"`
	LastSent  time.Time `json:"last_sent"`
	LastError string    `json:"last_error,omitempty"`
	LastErrAt time.Time `json:"last_error_at"`
}

type job struct {
	dest   config.Destination
	secret string
	alert  Alert
}

// QueueSize bounds alerts waiting to be sent.
const QueueSize = 256

// Dispatcher sends alerts in the background.
type Dispatcher struct {
	client  *http.Client
	q       chan job
	mu      sync.Mutex
	stats   map[string]*Stat
	backoff []time.Duration
	// Sent is called after each successful delivery (for the evidence log).
	Sent func(d config.Destination, a Alert)
}

// NewDispatcher makes a dispatcher; call Run to start it.
func NewDispatcher() *Dispatcher {
	return &Dispatcher{client: &http.Client{Timeout: Timeout, CheckRedirect: config.NoRedirect}, q: make(chan job, QueueSize), stats: map[string]*Stat{},
		backoff: []time.Duration{2 * time.Second, 8 * time.Second}}
}

// Client is the HTTP client the dispatcher uses.
func (d *Dispatcher) Client() *http.Client { return d.client }

// Enqueue queues a for dest. It never blocks: when the queue is full the
// oldest waiting alert is dropped and counted against its destination.
func (d *Dispatcher) Enqueue(dest config.Destination, secret string, a Alert) {
	j := job{dest, secret, a}
	for {
		select {
		case d.q <- j:
			return
		default:
		}
		select {
		case old := <-d.q:
			d.stat(old.dest.ID, func(s *Stat) { s.Dropped++ })
		default:
		}
	}
}

// Run sends until ctx ends.
func (d *Dispatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-d.q:
			d.deliver(ctx, j)
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, j job) {
	var err error
	for attempt := 0; ; attempt++ {
		if err = Send(ctx, d.client, j.dest, j.secret, j.alert); err == nil {
			d.stat(j.dest.ID, func(s *Stat) { s.Sent++; s.LastSent = time.Now().UTC() })
			if d.Sent != nil {
				d.Sent(j.dest, j.alert)
			}
			return
		}
		if attempt >= len(d.backoff) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.backoff[attempt]):
		}
	}
	d.stat(j.dest.ID, func(s *Stat) { s.Failed++; s.LastError = err.Error(); s.LastErrAt = time.Now().UTC() })
}

func (d *Dispatcher) stat(id string, f func(*Stat)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.stats[id]
	if s == nil {
		s = &Stat{ID: id}
		d.stats[id] = s
	}
	f(s)
}

// Stats returns a copy of every destination's record.
func (d *Dispatcher) Stats() map[string]Stat {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]Stat, len(d.stats))
	for k, v := range d.stats {
		out[k] = *v
	}
	return out
}
