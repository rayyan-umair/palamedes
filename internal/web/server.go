// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/server.go
//  Description:  The local dashboard server. It serves the embedded UI and a
//                JSON API on the loopback interface only, guarded like a
//                local admin tool should be:
//
//                  • a random per-run token, exchanged once for an HttpOnly,
//                    SameSite=Strict session cookie
//                  • a Host-header check against DNS rebinding
//                  • a custom request header on every write (CSRF)
//                  • a strict Content Security Policy: no inline script,
//                    nothing loaded from anywhere but this server
//
//                Live updates stream over Server-Sent Events.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package web serves the dashboard and its API.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"palamedes/internal/engine"
	"palamedes/internal/scenario"
)

//go:embed ui
var uiFS embed.FS

const (
	cookieName   = "palamedes_session"
	csrfHeader   = "X-Palamedes"
	csrfExpected = "1"
)

// Demo is implemented by the simulator when the dashboard runs a demo.
type Demo interface {
	Scenarios() []scenario.Info
	Inject(id string) error
}

// gate is the protection both servers share (console and setup): the
// loopback address, the per-run token and the session checks below.
type gate struct {
	token string
	addr  string
	what  string // shown on the sign-in page: "Palamedes" or "Palamedes setup"
}

func newGate(addr, what string) (gate, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return gate{}, err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return gate{}, errors.New("web: Palamedes only listens on loopback (127.0.0.1 or localhost)")
	}
	tok := make([]byte, 24)
	if _, err := rand.Read(tok); err != nil {
		return gate{}, err
	}
	return gate{token: hex.EncodeToString(tok), addr: addr, what: what}, nil
}

// cookie names the session cookie. Browsers share cookies between ports, so
// the console and the setup wizard need names of their own.
func (s gate) cookie() string {
	_, port, _ := net.SplitHostPort(s.addr)
	return cookieName + "_" + port
}

// URL is the one-time sign-in link.
func (s gate) URL() string { return "http://" + s.addr + "/?token=" + s.token }

// Server is the dashboard HTTP server.
type Server struct {
	gate
	eng  *engine.Engine
	demo Demo
	log  *slog.Logger
	srv  *http.Server
}

// New prepares a server for eng on addr (for example 127.0.0.1:7470).
// demo may be nil.
func New(eng *engine.Engine, addr string, demo Demo, log *slog.Logger) (*Server, error) {
	g, err := newGate(addr, "Palamedes")
	if err != nil {
		return nil, err
	}
	s := &Server{gate: g, eng: eng, demo: demo, log: log}
	s.srv = &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return s, nil
}

// ListenAndServe listens on the server's address and serves until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := Listen(s.addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Listen claims the dashboard address. Doing this before anything else
// starts doubles as a single-instance check: a second Palamedes fails here,
// before it touches the data directory.
func Listen(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot listen on %s (is Palamedes already running? `palamedes open` opens its console): %w", addr, err)
	}
	return ln, nil
}

// Serve serves on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error { return serveUntil(ctx, s.srv, ln) }

func serveUntil(ctx context.Context, srv *http.Server, ln net.Listener) error {
	// Requests end with ctx too: an open event stream would otherwise hold
	// the shutdown until its timeout.
	srv.BaseContext = func(net.Listener) context.Context { return ctx }
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// routes builds the handler tree.
func (s *Server) routes() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/state", s.getState)
	api.HandleFunc("GET /api/events", s.getEvents)
	api.HandleFunc("GET /api/stream", s.stream)
	api.HandleFunc("GET /api/findings", s.getFindings)
	api.HandleFunc("GET /api/findings/{id}", s.getFinding)
	api.HandleFunc("POST /api/findings/{id}/dismiss", s.dismissFinding)
	api.HandleFunc("GET /api/questions", s.getQuestions)
	api.HandleFunc("POST /api/questions/{id}/answer", s.answerQuestion)
	api.HandleFunc("GET /api/actions", s.getActions)
	api.HandleFunc("POST /api/actions/{id}/confirm", s.confirmAction)
	api.HandleFunc("POST /api/actions/{id}/reject", s.rejectAction)
	api.HandleFunc("POST /api/actions/{id}/undo", s.undoAction)
	api.HandleFunc("POST /api/mode", s.setMode)
	api.HandleFunc("GET /api/tasks", s.getTasks)
	api.HandleFunc("POST /api/task", s.setTask)
	api.HandleFunc("GET /api/evidence", s.getEvidence)
	api.HandleFunc("POST /api/evidence/verify", s.verifyEvidence)
	api.HandleFunc("POST /api/evidence/checkpoint", s.checkpoint)
	api.HandleFunc("GET /api/privacy", s.getPrivacy)
	api.HandleFunc("POST /api/privacy/delete", s.deleteData)
	api.HandleFunc("GET /api/rules", s.getRules)
	api.HandleFunc("GET /api/report", s.getReport)
	api.HandleFunc("GET /api/timeline", s.getTimeline)
	api.HandleFunc("GET /api/trends", s.getTrends)
	api.HandleFunc("GET /api/coverage", s.getCoverage)
	api.HandleFunc("GET /api/baseline", s.getBaseline)
	api.HandleFunc("GET /api/health", s.getHealth)
	api.HandleFunc("GET /api/search", s.search)
	api.HandleFunc("GET /api/allow", s.getAllow)
	api.HandleFunc("POST /api/allow", s.addAllow)
	api.HandleFunc("DELETE /api/allow/{id}", s.removeAllow)
	api.HandleFunc("POST /api/findings/{id}/notes", s.addNote)
	api.HandleFunc("GET /api/findings/{id}/case", s.getCase)
	api.HandleFunc("POST /api/findings/{id}/narrate", s.narrate)
	api.HandleFunc("GET /api/settings", s.getSettings)
	api.HandleFunc("POST /api/settings", s.setSettings)
	api.HandleFunc("POST /api/ai/test", s.testAI)
	api.HandleFunc("POST /api/destinations/test", s.testDestination)
	api.HandleFunc("GET /api/demo/scenarios", s.getScenarios)
	api.HandleFunc("POST /api/demo/inject", s.inject)

	static, _ := fs.Sub(uiFS, "ui")
	files, err := loadAssets(static)
	if err != nil { // the files are compiled in: this cannot fail at run time
		panic(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/", s.requireSession(api))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if t := r.URL.Query().Get("token"); t != "" {
			s.signIn(w, r, t)
			return
		}
		public := r.URL.Path == "/logo.svg" || r.URL.Path == "/signin.css" || strings.HasPrefix(r.URL.Path, "/fonts/")
		if !public && !s.hasSession(r) {
			s.signInPage(w)
			return
		}
		files.ServeHTTP(w, r)
	})
	return s.guard(mux)
}

// guard applies the Host check and security headers to every response.
func (s gate) guard(next http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(s.addr)
	allowed := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true, "[::1]:" + port: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[strings.ToLower(r.Host)] {
			http.Error(w, "unexpected Host header", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// requireSession rejects API calls without the session cookie, and writes
// without the CSRF header.
func (s gate) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hasSession(r) {
			writeErr(w, http.StatusUnauthorized, errors.New("sign in with the link printed by palamedes"))
			return
		}
		if r.Method != http.MethodGet && r.Header.Get(csrfHeader) != csrfExpected {
			writeErr(w, http.StatusForbidden, errors.New("missing request header"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s gate) hasSession(r *http.Request) bool {
	c, err := r.Cookie(s.cookie())
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) == 1
}

func (s gate) signIn(w http.ResponseWriter, r *http.Request, t string) {
	if subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) != 1 {
		s.signInPage(w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie(), Value: s.token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s gate) signInPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign in · Palamedes</title>
<link rel="icon" href="/logo.svg"><link rel="stylesheet" href="/signin.css"></head><body><main>
<header><img src="/logo.svg" alt="" width="28" height="28"><h1>` + s.what + `</h1></header>
<h2>Sign-in required</h2>
<p>Open the sign-in link Palamedes printed (or wrote to its log). It looks like
<code>http://` + s.addr + `/?token=…</code></p>
<p class="small">This page is available only on this computer, for this run.</p></main></body></html>`))
}
