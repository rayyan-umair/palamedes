// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/scenario/scenario.go
//  Description:  Scripted scenarios for the evaluation harness and the demo.
//                A scenario is a JSON file: a label (benign or malicious), the
//                ATT&CK techniques it exercises and a list of timed steps in
//                the normalized event shape. Compile turns it into concrete
//                events on a session (fresh process keys, PIDs and parents),
//                so the same scenario can be replayed any number of times.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package scenario loads and compiles scripted benign and malicious activity.
package scenario

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"palamedes/internal/event"
	"palamedes/internal/privacy"
)

// Labels.
const (
	Benign    = "benign"
	Malicious = "malicious"
)

// Step is one timed event in a scenario. It embeds the event shape; Parent
// and Target name processes by their scenario-local keys.
type Step struct {
	At     float64 `json:"at"`               // seconds from the scenario start
	Parent string  `json:"parent,omitempty"` // scenario key of the parent process
	Title  string  `json:"title,omitempty"`  // foreground: a stand-in title for categorization
	event.Event
}

// Scenario is one scripted story.
type Scenario struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Techniques  []string `json:"techniques,omitempty"`
	Declared    string   `json:"declared_task,omitempty"`
	Steps       []Step   `json:"steps"`
}

// Info is the summary shown in the dashboard's scenario picker.
type Info struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Techniques  []string `json:"techniques,omitempty"`
}

// Info returns the scenario's summary.
func (s Scenario) Info() Info {
	return Info{ID: s.ID, Label: s.Label, Title: s.Title, Description: s.Description, Techniques: s.Techniques}
}

// Load reads every *.json scenario in fsys, sorted by ID.
func Load(fsys fs.FS, dir string) ([]Scenario, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Scenario
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var s Scenario
		if err := json.Unmarshal(data, &s); err != nil {
			return nil, fmt.Errorf("scenario %s: %w", e.Name(), err)
		}
		if err := s.validate(); err != nil {
			return nil, fmt.Errorf("scenario %s: %w", e.Name(), err)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s Scenario) validate() error {
	if s.ID == "" || (s.Label != Benign && s.Label != Malicious) || len(s.Steps) == 0 {
		return fmt.Errorf("needs an id, a label (benign|malicious) and steps")
	}
	return nil
}

// Proc is a process the session already knows about.
type Proc struct {
	Key   string
	Image string
	PID   int
}

// Session supplies the machine context a scenario runs in: the host, the
// user, long-running processes (explorer, services) and a PID allocator.
type Session struct {
	Host  string
	User  string
	Roots map[string]Proc // scenario keys every scenario may use, e.g. "explorer"

	mu   sync.Mutex
	pid  int
	runs int
}

// NewSession returns a session with the given roots.
func NewSession(host, user string, roots map[string]Proc) *Session {
	return &Session{Host: host, User: user, Roots: roots, pid: 7000}
}

// NextPID allocates a fresh process id.
func (s *Session) NextPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pid += 4 // Windows PIDs are multiples of four
	return s.pid
}

// Compile turns a scenario into concrete events starting at start.
func (s *Session) Compile(sc Scenario, start time.Time, hasher *privacy.Hasher) []event.Event {
	s.mu.Lock()
	s.runs++
	run := fmt.Sprintf("%s#%d", sc.ID, s.runs)
	s.mu.Unlock()

	procs := map[string]Proc{}
	resolve := func(k string) (Proc, bool) {
		if p, ok := procs[k]; ok {
			return p, true
		}
		p, ok := s.Roots[k]
		return p, ok
	}
	var out []event.Event
	for _, st := range sc.Steps {
		e := st.Event
		e.Time = start.Add(time.Duration(st.At * float64(time.Second)))
		e.Source = "scenario:" + sc.ID
		e.Host, e.User = s.Host, s.User

		localKey := e.Key
		switch e.Kind {
		case event.ProcessStart:
			p := Proc{Key: run + ":" + localKey, Image: e.Image, PID: e.PID}
			if p.PID == 0 {
				p.PID = s.NextPID()
			}
			procs[localKey] = p
			e.Key, e.PID = p.Key, p.PID
			if par, ok := resolve(st.Parent); ok {
				e.ParentKey, e.ParentImage, e.PPID = par.Key, par.Image, par.PID
			}
		case event.Foreground:
			if e.Category == "" {
				e.Category = privacy.Categorize(e.App, st.Title)
			}
			if st.Title != "" && hasher != nil {
				e.TitleHash = hasher.Sum(st.Title)
			}
		default:
			if p, ok := resolve(localKey); ok {
				e.Key, e.Image, e.PID = p.Key, p.Image, p.PID
			}
		}
		if e.Kind == event.ProcessOpen && e.TargetKey != "" {
			if t, ok := resolve(e.TargetKey); ok {
				e.TargetKey, e.TargetImage = t.Key, t.Image
			}
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}
