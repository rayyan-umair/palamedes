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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"palamedes/internal/engine"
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
