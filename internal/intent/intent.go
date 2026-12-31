// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/intent/intent.go
//  Description:  Intent Engine v1 (rule-based, milestone M3). It infers what
//                the user is trying to do from observable signals only: the
//                foreground application's category, how recently there was
//                input, the last few things the user was doing, and any task
//                the user declared. The output is an estimate with a
//                confidence value and the reasons behind it, never a
//                certainty. Deterministic: same signals, same answer.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package intent estimates what the user is trying to accomplish.
package intent

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"palamedes/internal/event"
	"palamedes/internal/privacy"
)

// Class is a coarse kind of user activity. Divergence is judged per class.
type Class string

// Activity classes.
const (
	Browse      Class = "browse"
	Documents   Class = "documents"
	Develop     Class = "develop"
	Terminal    Class = "terminal"
	Install     Class = "install"
	Admin       Class = "admin"
	Communicate Class = "communicate"
	Files       Class = "files"
	Media       Class = "media"
	Security    Class = "security"
	Idle        Class = "idle"
	Unknown     Class = "unknown"
)

// Tunables. Exported so the docs and tests can quote them.
const (
	IdleAfter     = 5 * time.Minute  // no input for this long means "away"
	RecentWindow  = 5 * time.Minute  // earlier activities that still explain behaviour
	SettleTime    = 3 * time.Second  // a terminal or tool must stay in front this long to count
	ActiveWindow  = 30 * time.Second // input this recent means "actively working"
	MaxConfidence = 0.97
)

// Tasks a user can declare from the dashboard, and the class each implies.
var Tasks = map[string]Class{
	"studying":              Browse,
	"installing software":   Install,
	"system administration": Admin,
	"software development":  Develop,
	"writing documents":     Documents,
	"security lab work":     Security,
}

// Intent is the engine's current estimate.
type Intent struct {
	Label      string    `json:"label"`              // "installing software"
	Class      Class     `json:"class"`              // install
	App        string    `json:"app,omitempty"`      // foreground executable
	Category   string    `json:"category,omitempty"` // privacy category
	Confidence float64   `json:"confidence"`         // 0 … MaxConfidence
	Reasons    []string  `json:"reasons"`            // why, in plain words
	Recent     []Class   `json:"recent,omitempty"`   // other classes still in play
	Declared   string    `json:"declared,omitempty"` // user-declared task
	Idle       bool      `json:"idle"`
	IdleFor    float64   `json:"idle_for_secs"`
	Since      time.Time `json:"since"` // when this activity began
	At         time.Time `json:"at"`    // when the estimate was made
}

// Expected returns every class the estimate considers in play, with a weight:
// the current activity and a declared task count fully, recent ones less.
func (i Intent) Expected() map[Class]float64 {
	m := map[Class]float64{i.Class: 1}
	if c, ok := Tasks[i.Declared]; ok {
		m[c] = 1
	}
	for _, c := range i.Recent {
		if _, ok := m[c]; !ok {
			m[c] = 0.7
		}
	}
	return m
}

type visit struct {
	class Class
	app   string
	cat   string
	from  time.Time
}

// Engine is safe for concurrent use.
type Engine struct {
	mu        sync.Mutex
	fg        visit
	history   []visit // previous foreground activities, newest last
	lastInput time.Time
	firstAt   time.Time // when the engine first produced an estimate
	declared  string
	declUntil time.Time
}

// New returns an engine with no observations.
func New() *Engine { return &Engine{} }

// Observe folds a foreground or input event into the engine.
func (e *Engine) Observe(ev event.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch ev.Kind {
	case event.Foreground:
		v := visit{class: classOf(ev.Category), app: ev.App, cat: ev.Category, from: ev.Time}
		if e.fg.app != "" && (e.fg.app != v.app || e.fg.cat != v.cat) {
			e.history = append(e.history, e.fg)
			if len(e.history) > 16 {
				e.history = e.history[len(e.history)-16:]
			}
		}
		if e.fg.app != v.app || e.fg.cat != v.cat {
			e.fg = v
		}
		// Switching windows is input, unless nobody has been there for a
		// while: a program can bring its own window to the front.
		if e.lastInput.IsZero() || ev.Time.Sub(e.lastInput) < IdleAfter {
			e.lastInput = later(e.lastInput, ev.Time)
		}
	case event.Input:
		if ev.ActiveSecs > 0 {
			e.lastInput = later(e.lastInput, ev.Time)
		}
	}
}

// Declare records a user-declared task for ttl. An empty task clears it.
func (e *Engine) Declare(task string, now time.Time, ttl time.Duration) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if task == "" {
		e.declared, e.declUntil = "", time.Time{}
		return nil
	}
	if _, ok := Tasks[task]; !ok {
		return fmt.Errorf("intent: unknown task %q", task)
	}
	e.declared, e.declUntil = task, now.Add(ttl)
	return nil
}

// inForce returns the activity in force at time now and those before it.
//
// Sysmon reports a program a moment after it started, when the program's
// own window may already be in front. That window must not explain the
// program that opened it, so whatever came to the front after now is left
// out, as long as there is something earlier to go by. Windows that explain
// a lot (see settles) must have been there for SettleTime as well: nobody
// opens a terminal and types a command in less, but a script does.
// Caller holds mu.
func (e *Engine) inForce(now time.Time) (visit, []visit) {
	counts := func(v visit) bool {
		if settles[v.class] {
			return !v.from.Add(SettleTime).After(now)
		}
		return !v.from.After(now)
	}
	if counts(e.fg) {
		return e.fg, e.history
	}
	for i := len(e.history) - 1; i >= 0; i-- {
		if counts(e.history[i]) {
			return e.history[i], e.history[:i]
		}
	}
	if len(e.history) > 0 {
		return e.history[0], nil
	}
	return e.fg, nil
}

// settles are the activities that explain scripts and system commands.
var settles = map[Class]bool{Terminal: true, Develop: true, Admin: true, Security: true}

// Current returns the estimate as of now, which may be a moment ago.
func (e *Engine) Current(now time.Time) Intent {
	e.mu.Lock()
	defer e.mu.Unlock()

	fg, history := e.inForce(now)
	in := Intent{At: now, App: fg.app, Category: fg.cat, Since: fg.from}
	if e.declared != "" && now.Before(e.declUntil) {
		in.Declared = e.declared
	}
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		if now.Sub(h.from) > RecentWindow+time.Minute {
			break
		}
		if h.class != fg.class && h.class != Unknown && !contains(in.Recent, h.class) {
			in.Recent = append(in.Recent, h.class)
		}
	}

	if e.firstAt.IsZero() {
		e.firstAt = now
	}
	quiet := now.Sub(e.lastInput)
	if e.lastInput.IsZero() {
		// No input observed yet: only once Palamedes has watched for
		// IdleAfter without any can it say the user is away.
		quiet = now.Sub(e.firstAt)
		if quiet < IdleAfter && fg.app == "" {
			in.Class, in.Label, in.Confidence = Unknown, "unclear activity", 0.2
			in.Reasons = append(in.Reasons, "no user activity observed yet")
			return in
		}
	}

	// Away: no input for a while outweighs whatever window is in front.
	if quiet >= IdleAfter {
		in.Class, in.Idle, in.IdleFor = Idle, true, quiet.Seconds()
		in.Label = "away from the computer"
		in.Confidence = clamp(0.6 + 0.3*min(1, quiet.Minutes()/30))
		in.Reasons = append(in.Reasons, fmt.Sprintf("no keyboard or mouse input for %s", short(quiet)))
		if in.Declared != "" {
			in.Reasons = append(in.Reasons, "declared task: "+in.Declared)
		}
		return in
	}

	in.Class = fg.class
	if in.Class == "" {
		in.Class = Unknown
	}
	in.Label = label(fg.cat)
	conf := 0.25
	if in.Class != Unknown {
		conf = 0.55
		in.Reasons = append(in.Reasons, fmt.Sprintf("%s is in front (%s)", nameOr(fg.app), fg.cat))
	} else {
		in.Reasons = append(in.Reasons, "the foreground application is not recognized")
	}
	switch {
	case quiet <= ActiveWindow:
		conf += 0.25
		in.Reasons = append(in.Reasons, "input in the last 30 seconds")
	case quiet <= 2*time.Minute:
		conf += 0.10
		in.Reasons = append(in.Reasons, fmt.Sprintf("last input %s ago", short(quiet)))
	}
	if dwell := now.Sub(fg.from); !fg.from.IsZero() && dwell >= time.Minute {
		conf += 0.05
		in.Reasons = append(in.Reasons, fmt.Sprintf("in this application for %s", short(dwell)))
	}
	if in.Declared != "" {
		if Tasks[in.Declared] == in.Class {
			conf += 0.15
			in.Reasons = append(in.Reasons, "matches the declared task: "+in.Declared)
		} else {
			in.Reasons = append(in.Reasons, "declared task also in play: "+in.Declared)
		}
	}
	if len(in.Recent) > 0 {
		names := make([]string, len(in.Recent))
		for i, c := range in.Recent {
			names[i] = string(c)
		}
		in.Reasons = append(in.Reasons, "recently also: "+strings.Join(names, ", "))
	}
	in.Confidence = clamp(conf)
	return in
}

// classOf maps a privacy category to an activity class.
func classOf(cat string) Class {
	switch cat {
	case "browser: mail":
		return Communicate
	case "browser: documents":
		return Documents
	case "browser: development":
		return Develop
	}
	switch privacy.BaseCategory(cat) {
	case privacy.CatBrowser:
		return Browse
	case privacy.CatDocuments:
		return Documents
	case privacy.CatDevelopment:
		return Develop
	case privacy.CatTerminal:
		return Terminal
	case privacy.CatInstaller:
		return Install
	case privacy.CatAdmin:
		return Admin
	case privacy.CatCommunication:
		return Communicate
	case privacy.CatFiles:
		return Files
	case privacy.CatMedia, privacy.CatGame:
		return Media
	case privacy.CatSecurity:
		return Security
	}
	return Unknown
}

// label turns a category into the phrase shown to the user.
func label(cat string) string {
	switch cat {
	case "browser: mail":
		return "reading email"
	case "browser: study":
		return "studying online"
	case "browser: development":
		return "researching code"
	case "browser: media":
		return "watching media"
	case "browser: downloading":
		return "downloading files"
	case "browser: documents":
		return "reading a document"
	}
	switch privacy.BaseCategory(cat) {
	case privacy.CatBrowser:
		return "browsing the web"
	case privacy.CatDocuments:
		return "working on documents"
	case privacy.CatDevelopment:
		return "developing software"
	case privacy.CatTerminal:
		return "working in a terminal"
	case privacy.CatInstaller:
		return "installing software"
	case privacy.CatAdmin:
		return "administering the system"
	case privacy.CatCommunication:
		return "communicating"
	case privacy.CatFiles:
		return "managing files"
	case privacy.CatMedia:
		return "watching or listening to media"
	case privacy.CatGame:
		return "gaming"
	case privacy.CatSecurity:
		return "doing security analysis"
	}
	return "unclear activity"
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func clamp(f float64) float64 {
	f = max(0, min(MaxConfidence, f))
	return float64(int(f*100+0.5)) / 100
}

func short(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%.1fh", d.Hours())
}

func nameOr(s string) string {
	if s == "" {
		return "an application"
	}
	return s
}

func contains(cs []Class, c Class) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}
