// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/secrets/secrets.go
//  Description:  The secret store: API keys and signing secrets for the AI
//                provider and alert destinations, kept apart from
//                settings.json in secrets.json. On Windows each value is
//                sealed with DPAPI for the current user, so the file is
//                useless on another account or computer; elsewhere it relies
//                on file permissions (0600). Values go in and are used, but
//                no API ever returns one: callers can only ask whether a
//                secret is set.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package secrets

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"palamedes/internal/platform"
)

// FileName is the store inside the data folder.
const FileName = "secrets.json"

// MaxLen bounds one secret (API keys are well under 1 KB).
const MaxLen = 4096

// AIKey is the name of the AI provider's API key.
const AIKey = "ai.key"

// DestinationSecret is the name of a destination's signing secret.
func DestinationSecret(id string) string { return "dest." + id + ".secret" }

// Store is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	vals map[string]string // name → base64(sealed)
}

// Open loads the store in dir (an absent file is an empty store).
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, FileName), vals: map[string]string{}}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.vals); err != nil || s.vals == nil {
		// Damaged: start empty, so the keys show as not set and can be
		// entered again, rather than keeping Palamedes from starting.
		if _, err := platform.SetAside(s.path); err != nil {
			return nil, err
		}
		s.vals = map[string]string{}
	}
	return s, nil
}

// Has reports whether name is set.
func (s *Store) Has(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.vals[name]
	return ok
}

// Get returns the plain value of name.
func (s *Store) Get(name string) (string, bool) {
	s.mu.Lock()
	enc, ok := s.vals[name]
	s.mu.Unlock()
	if !ok {
		return "", false
	}
	sealed, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	plain, err := platform.Unseal(sealed)
	if err != nil {
		return "", false
	}
	return string(plain), true
}

// Set stores value under name; an empty value deletes it.
func (s *Store) Set(name, value string) error {
	if value == "" {
		return s.Delete(name)
	}
	if len(value) > MaxLen {
		return errors.New("that secret is too long")
	}
	sealed, err := platform.Seal([]byte(value))
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vals[name] = base64.StdEncoding.EncodeToString(sealed)
	return s.saveLocked()
}

// Delete removes name.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vals[name]; !ok {
		return nil
	}
	delete(s.vals, name)
	return s.saveLocked()
}

// Retain deletes every destination secret whose destination no longer exists.
func (s *Store) Retain(destIDs []string) error {
	keep := map[string]bool{AIKey: true}
	for _, id := range destIDs {
		keep[DestinationSecret(id)] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for k := range s.vals {
		if !keep[k] {
			delete(s.vals, k)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.vals, "", "  ")
	if err != nil {
		return err
	}
	return platform.WriteFile(s.path, data)
}
