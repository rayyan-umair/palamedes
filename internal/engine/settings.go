// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/settings.go
//  Description:  The engine's view of the settings (internal/config): read
//                with the "is a secret set" flags filled in, and changed
//                together with any secrets in one validated step, recorded
//                in the evidence chain without the secret values.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"time"

	"palamedes/internal/config"
	"palamedes/internal/secrets"
)

// Settings are the user's choices (see internal/config).
type Settings = config.Settings

// DefaultSettings are used until someone chooses.
func DefaultSettings() Settings { return config.Defaults() }

// SecretUpdate changes stored secrets alongside settings. A nil pointer
// leaves a secret as it is; a pointer to "" deletes it.
type SecretUpdate struct {
	AIKey        *string            `json:"ai_key"`
	Destinations map[string]*string `json:"destination_secrets"`
}

// Settings returns the current settings with the secret flags filled in.
func (e *Engine) Settings() Settings {
	e.setMu.RLock()
	s := e.settings
	e.setMu.RUnlock()
	s.Destinations = append([]config.Destination{}, s.Destinations...)
	s.AI.HasKey = e.Secrets.Has(secrets.AIKey)
	for i := range s.Destinations {
		s.Destinations[i].HasSecret = e.Secrets.Has(secrets.DestinationSecret(s.Destinations[i].ID))
	}
	return s
}

// SetSettings validates, applies and saves new settings.
func (e *Engine) SetSettings(s Settings) error { return e.SetSettingsWith(s, SecretUpdate{}) }

// SetSettingsWith also stores or clears secrets. Nothing is applied unless
// everything is valid.
func (e *Engine) SetSettingsWith(s Settings, up SecretUpdate) error {
	if s.Destinations == nil {
		s.Destinations = []config.Destination{}
	}
	if err := s.Validate(); err != nil {
		return err
	}
	if up.AIKey == nil && s.AI.Provider != config.AIOff {
		// A key belongs to the address it was entered for.
		if old := e.Settings().AI; old.Provider != config.AIOff && !config.SameEndpoint(old, s.AI) {
			none := ""
			up.AIKey = &none
		}
	}
	if up.AIKey != nil {
		if err := e.Secrets.Set(secrets.AIKey, *up.AIKey); err != nil {
			return err
		}
	}
	ids := make([]string, 0, len(s.Destinations))
	for _, d := range s.Destinations {
		ids = append(ids, d.ID)
		if v, ok := up.Destinations[d.ID]; ok && v != nil {
			if err := e.Secrets.Set(secrets.DestinationSecret(d.ID), *v); err != nil {
				return err
			}
		}
	}
	if err := e.Secrets.Retain(ids); err != nil {
		return err
	}
	if err := config.Save(e.cfg.DataDir, s); err != nil {
		return err
	}
	e.setMu.Lock()
	if s.RetentionDays != e.settings.RetentionDays {
		e.retention.Store(int64(s.RetentionDays) * int64(24*time.Hour))
	}
	e.settings = s
	e.setMu.Unlock()
	e.Assist.SetLimit(s.Budget)
	e.record("config", "settings", e.Settings()) // flags only, never secret values
	return nil
}
