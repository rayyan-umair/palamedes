// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/ai/ai.go
//  Description:  Plain-language summaries of findings from a language
//                model the organization chooses:
//                  ollama     a local model on this computer (/api/generate)
//                  openai     any OpenAI-compatible API (/chat/completions):
//                             OpenAI, Azure OpenAI's v1 endpoint, LM Studio,
//                             vLLM, a company gateway
//                  anthropic  Anthropic's Messages API (/v1/messages)
//                The model only rephrases the explanation the deterministic
//                engine already wrote. It never sees raw events, never
//                detects, scores or acts (ADR 0005, ADR 0011). Answers are
//                capped in size and time, and errors name the provider.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"palamedes/internal/config"
)

// System is the instruction every provider receives.
const System = "You explain security findings to a non-expert in at most three short sentences. " +
	"Use only the facts given. Do not add facts, guesses or advice beyond them."

// Timeout bounds one request.
const Timeout = 45 * time.Second

// maxAnswer bounds what is read back.
const maxAnswer = 64 << 10

// Client sends prompts. HTTP is replaceable in tests.
type Client struct{ HTTP *http.Client }

// New returns a client with a sane timeout.
func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: Timeout, CheckRedirect: config.NoRedirect}}
}

// ErrOff is returned when no provider is configured.
var ErrOff = errors.New("AI summaries are off; choose a provider in Policy or in the setup wizard")

// Ask sends prompt to the configured provider and returns its answer.
func (c *Client) Ask(ctx context.Context, cfg config.AI, key, prompt string) (string, error) {
	if cfg.Provider == config.AIOff {
		return "", ErrOff
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	var (
		url  string
		body any
		hdr  = http.Header{"Content-Type": {"application/json"}}
	)
	switch cfg.Provider {
	case config.AIOllama:
		url = base + "/api/generate"
		body = map[string]any{"model": cfg.Model, "system": System, "prompt": prompt, "stream": false,
			"options": map[string]any{"temperature": 0.2}}
	case config.AIOpenAI:
		url = base + "/chat/completions"
		body = map[string]any{"model": cfg.Model, "temperature": 0.2, "max_tokens": 300,
			"messages": []map[string]string{{"role": "system", "content": System}, {"role": "user", "content": prompt}}}
		if key != "" {
			hdr.Set("Authorization", "Bearer "+key)
		}
	case config.AIAnthropic:
		url = base + "/v1/messages"
		body = map[string]any{"model": cfg.Model, "max_tokens": 300, "system": System,
			"messages": []map[string]string{{"role": "user", "content": prompt}}}
		hdr.Set("anthropic-version", "2023-06-01")
		if key != "" {
			hdr.Set("x-api-key", key)
		}
	default:
		return "", fmt.Errorf("unknown AI provider %q", cfg.Provider)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header = hdr
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s did not answer: %w", name(cfg), err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s returned %s: %s", name(cfg), resp.Status, brief(data))
	}
	text, err := parse(cfg.Provider, data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name(cfg), err)
	}
	return text, nil
}

func parse(provider string, data []byte) (string, error) {
	var text string
	switch provider {
	case config.AIOllama:
		var out struct {
			Response string `json:"response"`
		}
		if json.Unmarshal(data, &out) == nil {
			text = out.Response
		}
	case config.AIOpenAI:
		var out struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if json.Unmarshal(data, &out) == nil && len(out.Choices) > 0 {
			text = out.Choices[0].Message.Content
		}
	case config.AIAnthropic:
		var out struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if json.Unmarshal(data, &out) == nil {
			for _, c := range out.Content {
				if c.Type == "text" {
					text += c.Text
				}
			}
		}
	}
	if text = strings.TrimSpace(text); text == "" {
		return "", errors.New("the answer held no text")
	}
	return text, nil
}

// name describes the provider for messages: "the local model", "api.openai.com".
func name(cfg config.AI) string {
	if u, local, err := config.Endpoint(cfg.URL); err == nil && !local {
		return u.Hostname()
	}
	return "the local model"
}

// Describe is the note shown under a summary.
func Describe(cfg config.AI) string {
	if cfg.Remote() {
		return fmt.Sprintf("Summarised by %s on %s from the explanation above. Only that explanation was sent, never raw events. It adds nothing and decides nothing.", cfg.Model, name(cfg))
	}
	return fmt.Sprintf("Summarised by %s on this computer from the explanation above. It adds nothing and decides nothing.", cfg.Model)
}

// brief trims an error body to one readable line.
func brief(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

// Test checks a provider answers, with a prompt that contains no data.
func (c *Client) Test(ctx context.Context, cfg config.AI, key string) (string, error) {
	return c.Ask(ctx, cfg, key, "This is a connection test from Palamedes. Reply with the single word OK.")
}
