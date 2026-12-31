// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/setup.go
//  Description:  The setup wizard's server. It runs on its own loopback
//                address (127.0.0.1:7471, so it works while Palamedes is
//                running on 7470), with the same protection as the console:
//                per-run token turned into a strict session cookie, Host
//                check, CSRF header, strict CSP. Secrets go in, never out:
//                no endpoint returns a key or a signing secret.
//
//                  GET  /api/setup/current         saved settings, machine facts
//                  GET  /api/setup/checks          the system check
//                  POST /api/setup/fix             administrator step (UAC)
//                  POST /api/setup/ai/test         try an AI provider
//                  POST /api/setup/destinations/test  send a test alert
//                  POST /api/setup/apply           carry out the plan
//                  GET  /api/setup/console         the running console's link
//                  GET  /api/setup/progress        how applying is going
//                  POST /api/setup/signout         sign out of Windows
//                  POST /api/setup/finish          close the wizard
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package web

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"palamedes/internal/config"
	"palamedes/internal/setup"
)

// SetupAddr is where the wizard listens.
const SetupAddr = "127.0.0.1:7471"

// SetupServer serves the setup wizard.
type SetupServer struct {
	gate
	wiz *setup.Wizard
	log *slog.Logger
	srv *http.Server
}

// NewSetup prepares the wizard's server on addr.
func NewSetup(wiz *setup.Wizard, addr string, log *slog.Logger) (*SetupServer, error) {
	g, err := newGate(addr, "Palamedes setup")
	if err != nil {
		return nil, err
	}
	s := &SetupServer{gate: g, wiz: wiz, log: log}
	h, err := s.routes()
	if err != nil {
		return nil, err
	}
	s.srv = &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second}
	return s, nil
}

// Serve serves on ln until ctx ends or the person finishes.
func (s *SetupServer) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-s.wiz.Done:
			time.Sleep(400 * time.Millisecond) // let the last response reach the browser
			cancel()
		case <-ctx.Done():
		}
	}()
	return serveUntil(ctx, s.srv, ln)
}

func (s *SetupServer) routes() (http.Handler, error) {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/setup/current", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.wiz.Current())
	})
	api.HandleFunc("GET /api/setup/checks", s.checks)
	api.HandleFunc("POST /api/setup/fix", s.fix)
	api.HandleFunc("POST /api/setup/ai/test", s.testAI)
	api.HandleFunc("POST /api/setup/destinations/test", s.testDestination)
	api.HandleFunc("POST /api/setup/apply", s.apply)
	api.HandleFunc("GET /api/setup/console", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"url": s.wiz.ConsoleURL()})
	})
	api.HandleFunc("GET /api/setup/progress", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.wiz.Progress())
	})
	api.HandleFunc("POST /api/setup/signout", func(w http.ResponseWriter, r *http.Request) {
		if err := s.wiz.System().SignOut(); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/setup/finish", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		s.wiz.Finish()
	})

	static, _ := fs.Sub(uiFS, "ui")
	files, err := loadAssets(static)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", s.requireSession(api))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if t := r.URL.Query().Get("token"); t != "" {
			s.signIn(w, r, t)
			return
		}
		public := r.URL.Path == "/logo.svg" || r.URL.Path == "/signin.css" || len(r.URL.Path) > 7 && r.URL.Path[:7] == "/fonts/"
		if !public && !s.hasSession(r) {
			s.signInPage(w)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			r.URL.Path = "/setup.html"
		}
		files.ServeHTTP(w, r)
	})
	return s.guard(mux), nil
}

func (s *SetupServer) checks(w http.ResponseWriter, r *http.Request) {
	cs := s.wiz.Checks(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"checks": cs, "needs_admin": setup.NeedsAdmin(cs)})
}

func (s *SetupServer) fix(w http.ResponseWriter, r *http.Request) {
	steps, err := s.wiz.FixAdmin(r.Context())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, context.Canceled) {
			status = http.StatusRequestTimeout
		}
		writeErr(w, status, err)
		return
	}
	cs := s.wiz.Checks(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"steps": steps, "checks": cs, "needs_admin": setup.NeedsAdmin(cs)})
}

func (s *SetupServer) testAI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AI  config.AI `json:"ai"`
		Key string    `json:"key"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	text, err := s.wiz.TestAI(r.Context(), body.AI, body.Key)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}

func (s *SetupServer) testDestination(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Organization config.Organization `json:"organization"`
		Destination  config.Destination  `json:"destination"`
		Secret       string              `json:"secret"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.wiz.TestDestination(r.Context(), body.Organization, body.Destination, body.Secret); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"result": "delivered"})
}

func (s *SetupServer) apply(w http.ResponseWriter, r *http.Request) {
	var plan setup.Plan
	if err := decode(w, r, &plan); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.wiz.Apply(plan); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, setup.ErrBusy) {
			status = http.StatusConflict
		}
		writeErr(w, status, err)
		return
	}
	writeJSON(w, http.StatusAccepted, s.wiz.Progress())
}
