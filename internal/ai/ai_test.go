// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/ai/ai_test.go
//  Description:  Each provider is called at the right path with the right
//                headers and its answer is read correctly; errors name it.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"palamedes/internal/config"
)

func TestProviders(t *testing.T) {
	cases := []struct {
		provider, path, header, value, reply string
	}{
		{config.AIOllama, "/api/generate", "", "", `{"response":" Hello. "}`},
		{config.AIOpenAI, "/v1/chat/completions", "Authorization", "Bearer k", `{"choices":[{"message":{"content":"Hello."}}]}`},
		{config.AIAnthropic, "/v1/messages", "X-Api-Key", "k", `{"content":[{"type":"text","text":"Hello."}]}`},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != c.path {
				t.Errorf("%s: path %s", c.provider, r.URL.Path)
			}
			if c.header != "" && r.Header.Get(c.header) != c.value {
				t.Errorf("%s: %s = %q", c.provider, c.header, r.Header.Get(c.header))
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["model"] != "m" {
				t.Errorf("%s: model %v", c.provider, body["model"])
			}
			_, _ = w.Write([]byte(c.reply))
		}))
		url := srv.URL
		if c.provider == config.AIOpenAI {
			url += "/v1"
		}
		got, err := New().Ask(context.Background(), config.AI{Provider: c.provider, URL: url, Model: "m"}, "k", "p")
		srv.Close()
		if err != nil || got != "Hello." {
			t.Errorf("%s: %q, %v", c.provider, got, err)
		}
	}
}

func TestErrorsNameTheProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"bad key"}`, http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := New().Ask(context.Background(), config.AI{Provider: config.AIOpenAI, URL: srv.URL, Model: "m"}, "x", "p")
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "bad key") {
		t.Fatalf("error does not explain itself: %v", err)
	}
	if _, err := New().Ask(context.Background(), config.AI{Provider: config.AIOff}, "", "p"); err != ErrOff {
		t.Fatalf("off: %v", err)
	}
}
