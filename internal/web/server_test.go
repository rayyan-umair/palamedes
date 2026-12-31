// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/server_test.go
//  Description:  Tests for the dashboard's guard rails: the sign-in token,
//                the Host check, the CSRF header and the security headers.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package web

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/engine"
	"palamedes/internal/event"
)

func newServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := engine.New(engine.Config{DataDir: t.TempDir(), Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	s, err := New(eng, "127.0.0.1:7470", nil, log)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.routes()
}

func do(h http.Handler, method, path, host string, cookie *http.Cookie, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = host
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestOnlyLoopback(t *testing.T) {
	if _, err := New(nil, "0.0.0.0:7470", nil, nil); err == nil {
		t.Fatal("the dashboard agreed to listen on all interfaces")
	}
}

func TestSignInAndGuards(t *testing.T) {
	s, h := newServer(t)
	host := "127.0.0.1:7470"

	if w := do(h, "GET", "/api/state", host, nil, nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("API without a session: %d", w.Code)
	}
	if w := do(h, "GET", "/?token=wrong", host, nil, nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token accepted: %d", w.Code)
	}
	w := do(h, "GET", "/?token="+s.token, host, nil, nil, "")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("session cookie must be HttpOnly and SameSite=Strict")
	}

	if w := do(h, "GET", "/api/state", host, cookie, nil, ""); w.Code != http.StatusOK {
		t.Fatalf("API with a session: %d", w.Code)
	}
	if w := do(h, "GET", "/api/state", "evil.example:7470", cookie, nil, ""); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("DNS-rebinding Host accepted: %d", w.Code)
	}
	if w := do(h, "POST", "/api/mode", host, cookie, nil, `{"mode":"observe"}`); w.Code != http.StatusForbidden {
		t.Fatalf("write without the CSRF header: %d", w.Code)
	}
	ok := do(h, "POST", "/api/mode", host, cookie, map[string]string{csrfHeader: csrfExpected, "Content-Type": "application/json"}, `{"mode":"observe"}`)
	if ok.Code != http.StatusOK {
		t.Fatalf("valid write: %d %s", ok.Code, ok.Body)
	}
	if csp := ok.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("missing CSP: %q", csp)
	}
	bad := do(h, "POST", "/api/mode", host, cookie, map[string]string{csrfHeader: csrfExpected}, `{"mode":"observe","extra":1}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("unknown fields must be rejected: %d", bad.Code)
	}
}

func TestEmbeddedUIIsServed(t *testing.T) {
	s, h := newServer(t)
	w := do(h, "GET", "/?token="+s.token, "127.0.0.1:7470", nil, nil, "")
	cookie := w.Result().Cookies()[0]
	for _, p := range []string{"/", "/app.js", "/app.css", "/logo.svg"} {
		if w := do(h, "GET", p, "127.0.0.1:7470", cookie, nil, ""); w.Code != http.StatusOK {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
}

// Static files are compressed once, validated by ETag, and fonts are public
// (the sign-in page uses them before a session exists).
func TestAssetsCompressAndRevalidate(t *testing.T) {
	s, h := newServer(t)
	cookie := do(h, "GET", "/?token="+s.token, "127.0.0.1:7470", nil, nil, "").Result().Cookies()[0]
	w := do(h, "GET", "/app.js", "127.0.0.1:7470", cookie, map[string]string{"Accept-Encoding": "gzip, br"}, "")
	if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("ETag") == "" {
		t.Fatalf("app.js not gzipped with an ETag: %v", w.Header())
	}
	if w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("cache control %q", w.Header().Get("Cache-Control"))
	}
	again := do(h, "GET", "/app.js", "127.0.0.1:7470", cookie, map[string]string{"If-None-Match": w.Header().Get("ETag")}, "")
	if again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Fatalf("revalidation: %d with %d bytes", again.Code, again.Body.Len())
	}
	if f := do(h, "GET", "/fonts/plex-sans-400.woff2", "127.0.0.1:7470", nil, nil, ""); f.Code != http.StatusOK || f.Header().Get("Content-Type") != "font/woff2" {
		t.Fatalf("font without a session: %d %q", f.Code, f.Header().Get("Content-Type"))
	}
	if p := do(h, "GET", "/app.js", "127.0.0.1:7470", nil, nil, ""); p.Code != http.StatusUnauthorized {
		t.Fatalf("app.js without a session: %d", p.Code)
	}
}

// TestEveryFindingHasLists covers findings of every severity: a low one has
// no proposed actions, and the console must still get a list, not null.
func TestEveryFindingHasLists(t *testing.T) {
	s, h := newServer(t)
	host := "127.0.0.1:7470"
	cookie := do(h, "GET", "/?token="+s.token, host, nil, nil, "").Result().Cookies()[0]
	paths := []string{"/api/state", "/api/events", "/api/findings", "/api/questions", "/api/actions", "/api/tasks", "/api/evidence", "/api/privacy", "/api/rules",
		"/api/timeline?minutes=60", "/api/trends", "/api/coverage", "/api/baseline", "/api/health", "/api/search?q=zzz", "/api/allow", "/api/settings"}
	check := func(when string) {
		t.Helper()
		for _, p := range paths {
			w := do(h, "GET", p, host, cookie, nil, "")
			var v any
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
				t.Errorf("%s: GET %s = %d", when, p, w.Code)
			}
			for _, at := range nulls(v, "") {
				t.Errorf("%s: GET %s: %s is null", when, p, at)
			}
		}
	}
	check("before any event")
	now := time.Now().Add(-time.Hour)
	in := func(e event.Event) {
		now = now.Add(time.Second)
		e.Time, e.Source, e.Host, e.User = now, "sysmon", "PC", `PC\u`
		if err := s.eng.Ingest(e); err != nil {
			t.Fatal(err)
		}
	}
	const sys32 = `C:\Windows\System32\`
	s.eng.SetMode(action.Assist)
	in(event.Event{Kind: event.ProcessStart, Key: "ex", PID: 10, Image: `C:\Windows\explorer.exe`})
	in(event.Event{Kind: event.ProcessStart, Key: "a", ParentKey: "ex", PID: 11, Image: `C:\Users\u\Downloads\tool.exe`, ParentImage: `C:\Windows\explorer.exe`, CommandLine: "tool.exe"})
	in(event.Event{Kind: event.ProcessStart, Key: "b", ParentKey: "a", PID: 12, Image: sys32 + "cmd.exe", ParentImage: `C:\Users\u\Downloads\tool.exe`, CommandLine: "cmd.exe"})
	in(event.Event{Kind: event.ProcessStart, Key: "p", ParentKey: "ex", PID: 14, Image: sys32 + "schtasks.exe", ParentImage: `C:\Windows\explorer.exe`, CommandLine: "schtasks /create /tn x /tr notepad.exe /sc once /st 23:59"})
	in(event.Event{Kind: event.ProcessOpen, Key: "c", PID: 13, Image: `C:\Users\u\Downloads\x.exe`, TargetImage: sys32 + "lsass.exe", Access: "0x1010"})
	fs := s.eng.Security.Findings(false)
	without := 0
	for _, f := range fs {
		if len(f.ActionIDs) == 0 {
			without++
		}
		paths = append(paths, "/api/findings/"+f.ID)
	}
	if without == 0 {
		t.Fatalf("no finding without actions among %d: the case this test is for", len(fs))
	}
	check("with findings")
}

// nulls lists where v holds a JSON null.
func nulls(v any, at string) (out []string) {
	switch x := v.(type) {
	case nil:
		return []string{at}
	case map[string]any:
		for k, y := range x {
			if k == "data" { // an evidence record as it was signed
				continue
			}
			out = append(out, nulls(y, at+"."+k)...)
		}
	case []any:
		for i, y := range x {
			out = append(out, nulls(y, fmt.Sprintf("%s[%d]", at, i))...)
		}
	}
	return out
}
