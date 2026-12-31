// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/assist/assist.go
//  Description:  The Assistance Engine's "Ask" step. When a finding is
//                ambiguous, Palamedes asks one short question instead of
//                guessing. Interruptions are a budget: a few per day by
//                default. High and critical findings always interrupt;
//                medium ones interrupt only while the budget lasts and
//                otherwise wait quietly in a digest. Answers become feedback
//                for the baseline and the finding's status.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package assist manages questions to the user and the interruption budget.
package assist

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Answers a user can give.
const (
	AnswerExpected   = "expected"   // "Yes, that was me"
	AnswerUnexpected = "unexpected" // "No, I didn't do that"
)

// DefaultBudget is the default number of interrupting questions per day.
const DefaultBudget = 3

// Option is one answer button.
type Option struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Question is one thing Palamedes asks the user.
type Question struct {
	ID        string     `json:"id"`
	FindingID string     `json:"finding_id"`
	Severity  string     `json:"severity"`
	Created   time.Time  `json:"created"`
	Text      string     `json:"text"`
	Detail    string     `json:"detail"`
	Options   []Option   `json:"options"`
	Interrupt bool       `json:"interrupt"` // false: waits in the digest
	Answered  *time.Time `json:"answered,omitempty"`
	Answer    string     `json:"answer,omitempty"`
}

// Budget reports the interruption budget for the day.
type Budget struct {
	Day    string `json:"day"`
	Used   int    `json:"used"`   // every interrupting question today
	Urgent int    `json:"urgent"` // of which high or critical (they always interrupt)
	Limit  int    `json:"limit"`
}

// Manager is safe for concurrent use.
type Manager struct {
	mu     sync.Mutex
	limit  int
	used   map[string]int
	urgent map[string]int
	qs     []*Question
	byID   map[string]*Question
	nextID int
}

// New returns a manager with the given daily interruption budget.
func New(limit int) *Manager {
	if limit < 0 {
		limit = DefaultBudget
	}
	return &Manager{limit: limit, used: map[string]int{}, urgent: map[string]int{}, byID: map[string]*Question{}}
}

// SetLimit changes the daily budget.
func (m *Manager) SetLimit(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.limit = max(0, n)
}

// Ask creates a question for a finding. urgent findings (high, critical)
// always interrupt; others interrupt only while today's budget lasts and
// never during quiet hours.
func (m *Manager) Ask(findingID, severity, title, detail string, urgent, quiet bool, now time.Time) Question {
	m.mu.Lock()
	defer m.mu.Unlock()
	day := now.Local().Format("2006-01-02")
	interrupt := urgent || (!quiet && m.used[day] < m.limit)
	if interrupt {
		m.used[day]++
		if urgent {
			m.urgent[day]++
		}
	}
	return m.addLocked(findingID, severity, title, detail, interrupt, now)
}

func (m *Manager) addLocked(findingID, severity, title, detail string, interrupt bool, now time.Time) Question {
	m.nextID++
	q := &Question{
		ID: fmt.Sprintf("Q-%05d", m.nextID), FindingID: findingID, Severity: severity, Created: now,
		Text:   "Was this you? " + title,
		Detail: detail,
		Options: []Option{
			{AnswerExpected, "Yes, that was me"},
			{AnswerUnexpected, "No, I didn't do that"},
		},
		Interrupt: interrupt,
	}
	m.qs = append(m.qs, q)
	m.byID[q.ID] = q
	m.compactLocked()
	return *q
}

// AskAgain puts back a question that was waiting when Palamedes stopped.
// It does not interrupt and does not count against today's budget.
func (m *Manager) AskAgain(findingID, severity, title, detail string, asked time.Time) Question {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addLocked(findingID, severity, title, detail, false, asked)
}

// maxQuestions bounds memory; the oldest answered questions go first.
const maxQuestions = 1000

func (m *Manager) compactLocked() {
	if len(m.qs) <= maxQuestions {
		return
	}
	drop := len(m.qs) - maxQuestions
	kept := m.qs[:0]
	for _, q := range m.qs {
		if drop > 0 && q.Answered != nil {
			delete(m.byID, q.ID)
			drop--
			continue
		}
		kept = append(kept, q)
	}
	clear(m.qs[len(kept):])
	m.qs = kept
}

// Answer records the user's answer.
func (m *Manager) Answer(id, answer string, now time.Time) (Question, error) {
	if answer != AnswerExpected && answer != AnswerUnexpected {
		return Question{}, fmt.Errorf("assist: unknown answer %q", answer)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	q, ok := m.byID[id]
	if !ok {
		return Question{}, fmt.Errorf("assist: no question %s", id)
	}
	if q.Answered != nil {
		return *q, errors.New("assist: question already answered")
	}
	t := now
	q.Answered, q.Answer = &t, answer
	return *q, nil
}

// List returns questions newest first; pendingOnly keeps unanswered ones.
func (m *Manager) List(pendingOnly bool) []Question {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Question, 0, len(m.qs))
	for i := len(m.qs) - 1; i >= 0; i-- {
		if !pendingOnly || m.qs[i].Answered == nil {
			out = append(out, *m.qs[i])
		}
	}
	return out
}

// Budget reports today's interruption budget.
func (m *Manager) Budget(now time.Time) Budget {
	m.mu.Lock()
	defer m.mu.Unlock()
	day := now.Local().Format("2006-01-02")
	return Budget{Day: day, Used: m.used[day], Urgent: m.urgent[day], Limit: m.limit}
}

// Interruptions returns how many interrupting questions were asked in total.
func (m *Manager) Interruptions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, q := range m.qs {
		if q.Interrupt {
			n++
		}
	}
	return n
}

// Reset forgets all questions ("delete my data").
func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.qs, m.byID, m.used, m.urgent = nil, map[string]*Question{}, map[string]int{}, map[string]int{}
}
