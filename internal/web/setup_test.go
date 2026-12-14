// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/setup_test.go
//  Description:  Tests for the setup wizard's server: the same guard rails
//                as the console, the wizard page at "/", and secrets that go
//                in but never come out.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build !windows

package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"palamedes/internal/setup"
)

func TestSetupServer(t *testing.T) {
	wiz := setup.New(&setup.Simulator{Delay: time.Millisecond}, t.TempDir())
	s, err := NewSetup(wiz, SetupAddr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := s.srv.Handler
	const host = "127.0.0.1:7471"

	if w := do(h, "GET", "/api/setup/current", host, nil, nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", w.Code)
	}
	if w := do(h, "GET", "/", "evil.example:7471", nil, nil, ""); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("bad host: %d", w.Code)
	}
	sign := do(h, "GET", "/?token="+s.token, host, nil, nil, "")
	if sign.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", sign.Code)
	}
	cookie := sign.Result().Cookies()[0]

	page := do(h, "GET", "/", host, cookie, nil, "")
	if page.Code != 200 || !strings.Contains(page.Body.String(), "setup.js") {
		t.Fatalf("/ did not serve the wizard: %d", page.Code)
	}
	if !strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("missing CSP")
	}

	plan := `{"settings":{"mode":"assist","budget":3,"notifications":true,"retention_days":30,
		"organization":{"name":"Contoso","device":"","contact":""},
		"ai":{"provider":"anthropic","url":"https://api.anthropic.com","model":"claude-sonnet-5-5","remote_consent":true},
		"destinations":[]},"ai_key":"sk-ant-SECRET","destination_secrets":{},"install":false,"start_at_sign_in":false,"start_now":false}`
	if w := do(h, "POST", "/api/setup/apply", host, cookie, nil, plan); w.Code != http.StatusForbidden {
		t.Fatalf("write without CSRF header: %d", w.Code)
	}
	csrf := map[string]string{"X-Palamedes": "1"}
	if w := do(h, "POST", "/api/setup/apply", host, cookie, csrf, plan); w.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	for deadline := time.Now().Add(5 * time.Second); !wiz.Progress().Finished && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	cur := do(h, "GET", "/api/setup/current", host, cookie, nil, "")
	if strings.Contains(cur.Body.String(), "SECRET") {
		t.Fatal("a secret came back out")
	}
	var c setup.Current
	if err := json.Unmarshal(cur.Body.Bytes(), &c); err != nil || !c.Settings.AI.HasKey || !c.Configured {
		t.Fatalf("current = %+v, %v", c, err)
	}
	if w := do(h, "POST", "/api/setup/finish", host, cookie, csrf, ""); w.Code != 200 {
		t.Fatalf("finish: %d", w.Code)
	}
	select {
	case <-wiz.Done:
	default:
		t.Fatal("finish did not end the session")
	}
}
