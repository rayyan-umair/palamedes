// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/engine.go
//  Description:  The orchestrator. It runs the core loop for every event:
//
//                  Observe     store it, add it to the context graph
//                  Understand  classify the behaviour, trace its lineage
//                  Predict     ask the Intent Engine what the user is doing
//                  Ask         question the user when a finding is ambiguous
//                  Assist      explain, propose responses
//                  Act         run what the permission tiers allow
//                  Verify      check every action took effect
//                  Learn       fold the event and the user's answers into
//                              the baseline
//
//                It also owns the timers: batched writes, self-monitoring,
//                baseline saves, retention and signed daily checkpoints.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package engine wires the six engines, the stores and the timers together.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/ai"
	"palamedes/internal/assist"
	"palamedes/internal/baseline"
	"palamedes/internal/bus"
	"palamedes/internal/collect"
	"palamedes/internal/config"
	"palamedes/internal/event"
	"palamedes/internal/evidence"
	"palamedes/internal/forward"
	"palamedes/internal/graph"
	"palamedes/internal/health"
	"palamedes/internal/intent"
	"palamedes/internal/platform"
	"palamedes/internal/privacy"
	"palamedes/internal/secrets"
	"palamedes/internal/security"
	"palamedes/internal/series"
	"palamedes/internal/store"
)

// Config configures an engine.
type Config struct {
	DataDir         string          // where everything is stored
	Mode            action.Mode     // observe, assist or execute
	Executor        action.Executor // live (Windows) or simulated
	Budget          int             // interrupting questions per day
	BudgetSet       bool            // Budget came from a flag and overrides settings
	Retention       time.Duration   // how long raw events are kept
	CheckpointEvery time.Duration   // signed checkpoint interval
	Demo            bool            // simulated workload (shown in the UI)
	LockWait        time.Duration   // how long to wait for a previous copy to let go of the data
	Logger          *slog.Logger
}

func (c *Config) defaults() {
	if c.Mode == "" {
		c.Mode = action.Assist
	}
	if c.Executor == nil {
		c.Executor = action.NewSimulator()
	}
	if c.Budget == 0 {
		c.Budget = assist.DefaultBudget
	}
	if c.Retention == 0 {
		c.Retention = 30 * 24 * time.Hour
	}
	if c.CheckpointEvery == 0 {
		c.CheckpointEvery = 24 * time.Hour
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
}

// Engine is the running Palamedes core.
type Engine struct {
	cfg Config
	log *slog.Logger

	Bus      *bus.Bus
	Journal  *store.Journal
	Graph    *graph.Graph
	Intent   *intent.Engine
	Security *security.Engine
	Assist   *assist.Manager
	Actions  *action.Manager
	Health   *health.Monitor
	Hasher   *privacy.Hasher
	Series   *series.Recorder

	Secrets *secrets.Store      // API keys and signing secrets, sealed at rest
	AI      *ai.Client          // optional plain-language summaries
	Forward *forward.Dispatcher // alerts to the organization's destinations

	setMu    sync.RWMutex
	settings Settings

	baseMu  sync.RWMutex
	base    *baseline.Baseline
	chainMu sync.RWMutex
	chain   *evidence.Chain
	signer  *evidence.Signer

	pipe      sync.Mutex // serializes Ingest: one event through the loop at a time
	seq       atomic.Uint64
	started   time.Time
	retention atomic.Int64 // nanoseconds raw events are kept; follows the settings
	toastAt   atomic.Int64 // unix nanos of the last desktop notification
	tickAt    time.Time    // when housekeeping last ran (Run's goroutine only)
	lastSeen  atomic.Int64 // unix nanos of the newest event (the pipeline's clock)

	statsMu    sync.Mutex
	perKind    map[event.Kind]uint64
	perSecond  [60]uint32
	secondSlot int64
	memAt      time.Time // when memVal was last read
	memVal     uint64
	latency    [1024]time.Duration // recent Ingest durations
	latN       int
	cpuAt      time.Time
	cpuLast    time.Duration
	cpuPct     float64 // % of one core over the last sample

	intentMu   sync.Mutex
	lastIntent intent.Intent
	lastCP     atomic.Int64 // unix nanos of the newest checkpoint
}

// New opens (or creates) every store under cfg.DataDir and restores state.
func New(cfg Config) (*Engine, error) {
	cfg.defaults()
	if cfg.DataDir == "" {
		return nil, errors.New("engine: DataDir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, log: cfg.Logger, Bus: bus.New(), Graph: graph.New(), Intent: intent.New(),
		Assist: assist.New(cfg.Budget), Health: health.New(), started: time.Now(),
		perKind: map[event.Kind]uint64{}}

	// The evidence chain comes first: holding it means no other Palamedes
	// is using this data folder.
	var err error
	if e.chain, err = evidence.OpenWait(cfg.DataDir, cfg.LockWait); err != nil {
		return nil, err
	}
	opened := false
	defer func() {
		if !opened {
			if e.Journal != nil {
				_ = e.Journal.Close()
			}
			_ = e.chain.Close()
		}
	}()
	if e.Journal, err = store.Open(filepath.Join(cfg.DataDir, "events"), 5000); err != nil {
		return nil, err
	}
	if e.signer, err = evidence.LoadSigner(cfg.DataDir); err != nil {
		return nil, err
	}
	if e.Hasher, err = privacy.NewHasher(filepath.Join(cfg.DataDir, "privacy.salt")); err != nil {
		return nil, err
	}
	if e.base, err = baseline.Load(e.baselinePath()); err != nil {
		// Learning again costs a week; not starting costs all protection.
		aside, serr := platform.SetAside(e.baselinePath())
		if serr != nil {
			return nil, err
		}
		e.log.Error("the baseline was damaged; learning starts again", "err", err, "kept", aside)
		e.base = baseline.New()
	}
	e.retention.Store(int64(cfg.Retention))
	e.Security = security.New(e.Graph, e.base)
	e.Actions = action.New(cfg.Mode, cfg.Executor, e.onAction)
	e.Actions.SetClock(e.now)
	e.Series = series.Load(e.trendsPath())
	e.settings, _ = config.Load(cfg.DataDir)
	if cfg.Budget > 0 && cfg.BudgetSet {
		e.settings.Budget = cfg.Budget
	}
	e.Assist.SetLimit(e.settings.Budget)
	if e.Secrets, err = secrets.Open(cfg.DataDir); err != nil {
		return nil, err
	}
	e.AI = ai.New()
	e.Forward = forward.NewDispatcher()
	e.Forward.Sent = e.onForwarded
	e.loadAllows()

	e.restore()
	opened = true
	return e, nil
}

func (e *Engine) baselinePath() string { return filepath.Join(e.cfg.DataDir, "baseline.json") }
func (e *Engine) trendsPath() string   { return filepath.Join(e.cfg.DataDir, "trends.json") }

// now is the pipeline clock: the newest event time, or the wall clock before
// any event. Replayed scenarios therefore run on their own timeline.
func (e *Engine) now() time.Time {
	wall := time.Now()
	if n := e.lastSeen.Load(); n != 0 {
		// An event from the future means the computer's clock was set back:
		// waiting for it to catch up would freeze every estimate until then.
		if t := time.Unix(0, n); t.Before(wall.Add(time.Minute)) {
			return t
		}
	}
	return wall
}

// restore rebuilds the graph from recent events and findings/actions from
// the evidence log.
func (e *Engine) restore() {
	since := time.Now().Add(-24 * time.Hour)
	n := 0
	_ = e.Journal.Replay(since, func(ev event.Event) error {
		if ev.Time.Before(since) {
			return nil // files hold whole days
		}
		e.Graph.Add(ev)
		e.Journal.Remember(ev) // the Activity page and search start where they were
		if ev.Seq > e.seq.Load() {
			e.seq.Store(ev.Seq)
		}
		n++
		return nil
	})
	findings := map[string]*security.Finding{}
	actions := map[string]action.Action{}
	e.chainMu.RLock()
	_ = e.chain.Each(func(r evidence.Record) {
		switch r.Kind {
		case evidence.KindFinding:
			var f security.Finding
			if json.Unmarshal(r.Data, &f) == nil {
				// The snapshot was taken before it had a record number.
				if old, ok := findings[f.ID]; ok {
					f.EvidenceSeq = old.EvidenceSeq
				}
				f.EvidenceSeq = append(f.EvidenceSeq, r.Seq)
				f.QuestionID = "" // questions are asked again below
				findings[f.ID] = &f
			}
		case evidence.KindAction:
			var a action.Action
			if json.Unmarshal(r.Data, &a) == nil {
				actions[a.ID] = a
			}
		case evidence.KindCheckpoint:
			e.lastCP.Store(r.Time.UnixNano())
		case evidence.KindConfig:
			if r.Ref == "privacy" { // the user deleted what came before
				clear(findings)
				clear(actions)
			}
		case evidence.KindFeedback:
			// The user's answer outlives the finding snapshot it followed.
			var fb struct {
				Finding string `json:"finding"`
				Answer  string `json:"answer"`
				Status  string `json:"status"`
			}
			if json.Unmarshal(r.Data, &fb) == nil {
				if f, ok := findings[fb.Finding]; ok && fb.Status != "" {
					f.Status = fb.Status
					if fb.Answer != "" {
						f.Verdict = fb.Answer
					}
				}
			}
		case evidence.KindNote:
			var n security.Note
			if f, ok := findings[r.Ref]; ok && json.Unmarshal(r.Data, &n) == nil {
				f.Notes = append(f.Notes, n)
			}
		}
	})
	e.chainMu.RUnlock()
	fs := make([]*security.Finding, 0, len(findings))
	for _, f := range findings {
		fs = append(fs, f)
	}
	e.Security.Restore(fs)
	as := make([]action.Action, 0, len(actions))
	for _, a := range actions {
		as = append(as, a)
	}
	e.Actions.Restore(as)
	// Questions live in memory. One that was still waiting waits again,
	// without interrupting anybody a second time.
	for _, f := range e.Security.Findings(true) {
		if f.Status == security.StatusOpen && security.Rank(f.Severity) >= security.Rank(security.Medium) {
			q := e.Assist.AskAgain(f.ID, f.Severity, f.Title, f.Summary, f.Created)
			_, _ = e.Security.Mutate(f.ID, func(x *security.Finding) { x.QuestionID = q.ID })
		}
	}
	if n > 0 || len(fs) > 0 {
		e.log.Info("state restored", "events", n, "findings", len(fs), "actions", len(as))
	}
}

// Baseline returns the live baseline.
func (e *Engine) Baseline() *baseline.Baseline {
	e.baseMu.RLock()
	defer e.baseMu.RUnlock()
	return e.base
}

// SetBaseline replaces the baseline (the evaluation harness pre-trains one).
func (e *Engine) SetBaseline(b *baseline.Baseline) {
	e.baseMu.Lock()
	e.base = b
	e.baseMu.Unlock()
	e.Security.SetBaseline(b)
}

// Chain returns the evidence log.
func (e *Engine) Chain() *evidence.Chain {
	e.chainMu.RLock()
	defer e.chainMu.RUnlock()
	return e.chain
}

// Signer returns this install's checkpoint signer.
func (e *Engine) Signer() *evidence.Signer { return e.signer }

// DataDir returns the engine's data directory.
func (e *Engine) DataDir() string { return e.cfg.DataDir }

// Demo reports whether the engine runs a simulated workload.
func (e *Engine) Demo() bool { return e.cfg.Demo }

// Ingest runs one event through the core loop. It is safe for concurrent
// use; events are processed one at a time, in arrival order.
func (e *Engine) Ingest(ev event.Event) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	e.pipe.Lock()
	defer e.pipe.Unlock()
	start := time.Now()
	defer func() { e.noteLatency(time.Since(start)) }()

	ev.Seq = e.seq.Add(1)
	if ev.Time.UnixNano() > e.lastSeen.Load() {
		e.lastSeen.Store(ev.Time.UnixNano())
	}
	e.count(ev)

	// Observe.
	if ev.Kind == event.Health {
		if ch := e.Health.Beat(ev.Source, ev.Time, ev.Detail); ch != nil {
			e.onHealth(*ch, ev.Time)
		}
		return nil // heartbeats are not stored: they carry no user data
	}
	if err := e.Journal.Append(ev); err != nil {
		e.log.Error("journal append failed", "err", err)
	}
	e.Graph.Add(ev)
	e.Intent.Observe(ev)
	e.Series.Event(ev.Time, laneOf(ev.Kind))
	e.Bus.Publish("event", ev)

	// Predict, then Understand.
	in := e.Intent.Current(ev.Time)
	e.publishIntent(in)
	a, up := e.Security.Analyze(ev, in)
	if a.Behaviour.Class != "" && a.AllowedBy == "" {
		e.Series.Signal(ev.Time, a.Score, a.Divergence.Score)
	}

	// Learn: the baseline sees the event only after it was scored.
	e.Baseline().Learn(ev)

	if up != nil {
		e.onFinding(*up)
	}
	return nil
}

// onFinding records evidence, asks and proposes, as the mode allows.
func (e *Engine) onFinding(up security.Update) {
	f := up.Finding
	if up.New {
		e.Series.Finding(f.Created, f.Severity)
	}
	if up.New || up.Escalated {
		f = e.recordFinding(f)
		if security.Rank(f.Severity) >= security.Rank(security.High) && f.Active() && e.Settings().Notifications {
			e.notify(fmt.Sprintf("%s finding: %s", strings.ToUpper(f.Severity[:1])+f.Severity[1:], f.Title), f.Summary)
		}
		if f.Active() {
			e.forward(f, map[bool]string{true: "new", false: "escalated"}[up.New])
		}
	}
	// The finding is published once, after the question (if any) is attached,
	// so the dashboard shows one prompt rather than a toast and then a prompt.
	defer func() { e.Bus.Publish("finding", f) }()

	mode := e.Actions.Mode()
	if mode == action.Observe {
		return
	}
	// Ask when an unanswered finding becomes worth a human's attention.
	if f.Status == security.StatusOpen && security.Rank(f.Severity) >= security.Rank(security.Medium) && f.QuestionID == "" {
		urgent := security.Rank(f.Severity) >= security.Rank(security.High)
		q := e.Assist.Ask(f.ID, f.Severity, f.Title, f.Summary, urgent, e.Settings().Quiet(e.now()), e.now())
		f, _ = e.Security.Mutate(f.ID, func(x *security.Finding) { x.QuestionID = q.ID })
		e.Bus.Publish("question", q)
	}
	// Propose containment for high and critical findings that the user has
	// not claimed. Re-planned on every update, because new evidence (a
	// connection, a dropped file) brings new targets; the action manager
	// ignores proposals it already holds.
	active := f.Status == security.StatusOpen || f.Status == security.StatusConfirmed
	if active && security.Rank(f.Severity) >= security.Rank(security.High) {
		e.Actions.Submit(f.ID, plan(f))
	}
}

// notify shows a desktop notification, at most one every five seconds: each
// is a short-lived process, and a flood of findings must not become one of
// processes. The console shows every finding either way.
func (e *Engine) notify(title, body string) {
	now, last := time.Now().UnixNano(), e.toastAt.Load()
	if now-last < int64(5*time.Second) || !e.toastAt.CompareAndSwap(last, now) {
		return
	}
	_ = platform.Notify(title, body)
}

// recordFinding appends a finding snapshot to the evidence log.
func (e *Engine) recordFinding(f security.Finding) security.Finding {
	e.chainMu.RLock()
	r, err := e.chain.Append(evidence.KindFinding, f.ID, f)
	e.chainMu.RUnlock()
	if err != nil {
		e.log.Error("evidence append failed", "finding", f.ID, "err", err)
		return f
	}
	out, _ := e.Security.Mutate(f.ID, func(x *security.Finding) { x.EvidenceSeq = append(x.EvidenceSeq, r.Seq) })
	e.Bus.Publish("evidence", r)
	return out
}

// onAction is the action manager's change callback.
func (e *Engine) onAction(a action.Action) {
	e.chainMu.RLock()
	r, err := e.chain.Append(evidence.KindAction, a.ID, a)
	e.chainMu.RUnlock()
	if err == nil {
		e.Bus.Publish("evidence", r)
	}
	f, err := e.Security.Mutate(a.FindingID, func(x *security.Finding) {
		if !contains(x.ActionIDs, a.ID) {
			x.ActionIDs = append(x.ActionIDs, a.ID)
		}
		if a.Status == action.StatusVerified && x.Status == security.StatusConfirmed &&
			(a.Kind == action.SuspendProcess || a.Kind == action.IsolateHost) {
			x.Status = security.StatusResolved
		}
	})
	if err == nil {
		e.Bus.Publish("finding", f)
	}
	e.Bus.Publish("action", a)
}

// onHealth turns a sensor state change into a finding (fail closed).
func (e *Engine) onHealth(ch health.Change, at time.Time) {
	e.Bus.Publish("health", ch.Sensor)
	if ch.Sensor.State == health.StateOK {
		e.log.Info("sensor recovered", "sensor", ch.Sensor.Name)
		return
	}
	e.log.Warn("sensor unhealthy", "sensor", ch.Sensor.Name, "state", ch.Sensor.State, "detail", ch.Sensor.Detail)
	up := e.Security.RaiseIntegrity(ch.Sensor.Name, ch.Sensor.State, ch.Sensor.Detail, at, e.Intent.Current(at))
	e.onFinding(up)
}

// publishIntent publishes the intent estimate when it changes meaningfully.
func (e *Engine) publishIntent(in intent.Intent) {
	e.intentMu.Lock()
	prev := e.lastIntent
	if d := prev.At.Sub(in.At); d > 0 && d < time.Minute { // for an event reported late
		e.intentMu.Unlock()
		return
	}
	changed := prev.Label != in.Label || prev.Idle != in.Idle || prev.Declared != in.Declared ||
		math.Abs(prev.Confidence-in.Confidence) >= 0.05
	if changed {
		e.lastIntent = in
	}
	e.intentMu.Unlock()
	if changed {
		e.Series.Intent(series.Intent{T: in.At, Label: in.Label, Class: string(in.Class),
			Confidence: in.Confidence, Idle: in.Idle, Declared: in.Declared})
		e.Bus.Publish("intent", in)
	}
}

// Answer applies the user's answer to a question: the Learn step for people.
func (e *Engine) Answer(questionID, answer string) (assist.Question, error) {
	q, err := e.Assist.Answer(questionID, answer, e.now())
	if err != nil {
		return q, err
	}
	status := security.StatusConfirmed
	if answer == assist.AnswerExpected {
		status = security.StatusExpected
	}
	f, err := e.Security.Mutate(q.FindingID, func(x *security.Finding) {
		x.Status, x.Verdict = status, answer
	})
	if err != nil {
		return q, err
	}
	if answer == assist.AnswerExpected {
		base := e.Baseline()
		for _, ev := range f.Events {
			base.MarkExpected(ev)
		}
		e.Actions.RejectForFinding(f.ID)
	} else if security.Rank(f.Severity) < security.Rank(security.High) {
		// The user disowned it: offer containment even below "high".
		e.Actions.Submit(f.ID, plan(f))
	}
	e.chainMu.RLock()
	r, err := e.chain.Append(evidence.KindFeedback, f.ID, map[string]any{
		"question": q.ID, "finding": f.ID, "answer": answer, "status": status,
	})
	e.chainMu.RUnlock()
	if err == nil {
		e.Bus.Publish("evidence", r)
	}
	f, _ = e.Security.Finding(f.ID)
	e.Bus.Publish("question", q)
	e.Bus.Publish("finding", f)
	return q, nil
}

// Dismiss closes a finding without a verdict.
func (e *Engine) Dismiss(id string) (security.Finding, error) {
	f, err := e.Security.Mutate(id, func(x *security.Finding) { x.Status = security.StatusDismissed })
	if err == nil {
		e.Actions.RejectForFinding(id)
		e.record(evidence.KindFeedback, id, map[string]any{"finding": id, "status": f.Status})
		e.Bus.Publish("finding", f)
	}
	return f, err
}

// SetMode switches the operating mode and records it as evidence.
func (e *Engine) SetMode(m action.Mode) {
	e.Actions.SetMode(m)
	e.chainMu.RLock()
	r, err := e.chain.Append(evidence.KindConfig, "mode", map[string]string{"mode": string(m)})
	e.chainMu.RUnlock()
	if err == nil {
		e.Bus.Publish("evidence", r)
	}
	e.Bus.Publish("state", e.State())
}

// Declare records a user-declared task for the next few hours.
func (e *Engine) Declare(task string) error {
	if err := e.Intent.Declare(task, e.now(), 4*time.Hour); err != nil {
		return err
	}
	e.publishIntent(e.Intent.Current(e.now()))
	return nil
}

// DeclareAt records a declared task on a replayed timeline (the evaluation
// harness), where "now" is the scenario's clock rather than the wall clock.
func (e *Engine) DeclareAt(task string, at time.Time) error {
	return e.Intent.Declare(task, at, 4*time.Hour)
}

// Checkpoint signs the chain head now.
func (e *Engine) Checkpoint() (evidence.Checkpoint, error) {
	e.chainMu.RLock()
	cp, err := e.chain.Checkpoint(e.signer, e.cfg.DataDir)
	e.chainMu.RUnlock()
	if err == nil {
		e.lastCP.Store(cp.Time.UnixNano())
		e.Bus.Publish("checkpoint", cp)
	}
	return cp, err
}

// Verify checks the chain against every locally kept checkpoint.
func (e *Engine) Verify() evidence.Report {
	cps, _ := evidence.ReadCheckpoints(filepath.Join(e.cfg.DataDir, "checkpoints"))
	return e.Chain().VerifyAnchored(cps, e.signer.PublicKey())
}

// DeleteData removes what Palamedes recorded about the user. With
// includeEvidence the evidence chain is deleted too and a new chain starts
// with a record saying so; otherwise the audit trail is kept.
func (e *Engine) DeleteData(includeEvidence bool) error {
	e.pipe.Lock()
	defer e.pipe.Unlock()
	if err := e.Journal.DeleteAll(); err != nil {
		return err
	}
	e.Graph.Reset()
	fresh := baseline.New()
	e.baseMu.Lock()
	e.base = fresh
	e.baseMu.Unlock()
	e.Security.SetBaseline(fresh)
	e.Security.Reset()
	_ = os.Remove(e.baselinePath())
	e.Assist.Reset()
	e.Actions.Reset()
	e.Series.Reset()
	_ = os.Remove(e.trendsPath())

	if includeEvidence {
		e.chainMu.Lock()
		_ = e.chain.Close()
		if err := os.Remove(e.chain.Path()); err != nil {
			e.log.Error("the evidence log could not be deleted", "err", err)
		}
		if torn, _ := filepath.Glob(e.chain.Path() + ".torn-*"); len(torn) > 0 {
			for _, p := range torn {
				_ = os.Remove(p)
			}
		}
		_ = os.RemoveAll(filepath.Join(e.cfg.DataDir, "checkpoints"))
		c, err := evidence.Open(e.cfg.DataDir)
		if err == nil {
			e.chain = c
			_, _ = c.Append(evidence.KindConfig, "privacy", map[string]string{
				"note": "the previous evidence chain and checkpoints were deleted at the user's request",
			})
		}
		e.chainMu.Unlock()
		if err != nil {
			return err
		}
	} else {
		e.chainMu.RLock()
		_, _ = e.chain.Append(evidence.KindConfig, "privacy", map[string]string{
			"note": "telemetry, baseline, findings view and questions deleted at the user's request; evidence kept",
		})
		e.chainMu.RUnlock()
	}
	e.log.Info("user data deleted", "evidence", includeEvidence)
	e.Bus.Publish("state", e.State())
	return nil
}

// supervise runs one collector until ctx ends. A collector that stops with
// an error (Sysmon not started yet at sign-in, the event log service
// restarting) is reported, so its silence is a finding and data is marked
// untrusted, and then started again: after 5 s, doubling to at most a
// minute, and back to 5 s once it has run for a minute.
func (e *Engine) supervise(ctx context.Context, c collect.Collector, events chan<- event.Event) {
	const first, most = 5 * time.Second, time.Minute
	wait := first
	for {
		began := time.Now()
		err := c.Run(ctx, events)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("stopped without an error")
		}
		e.log.Error("collector stopped; restarting", "collector", c.Name(), "err", err, "in", wait)
		_ = e.Ingest(collect.Beat(c.Name(), time.Now(), err.Error()))
		if time.Since(began) > most {
			wait = first
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, most)
	}
}

// Run starts the collectors and the timers and blocks until ctx ends.
func (e *Engine) Run(ctx context.Context, collectors ...collect.Collector) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan event.Event, 4096)

	var wg sync.WaitGroup
	for _, c := range collectors {
		e.Health.Register(c.Name(), 3*c.Heartbeat(), time.Now())
		wg.Add(1)
		go func(c collect.Collector) {
			defer wg.Done()
			e.supervise(ctx, c, events)
		}(c)
	}

	go e.Forward.Run(ctx) // alerts to the organization's destinations

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var n uint64
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return e.shutdown()
		case ev := <-events:
			if err := e.Ingest(ev); err != nil {
				e.log.Debug("event rejected", "err", err)
			}
		case now := <-tick.C:
			n++
			e.housekeeping(now, n)
		}
	}
}

// housekeeping runs once a second from Run.
func (e *Engine) housekeeping(now time.Time, n uint64) {
	_ = e.Journal.Flush()
	// After sleep every sensor is overdue at once. That is the computer
	// waking up, not a sensor gone silent: each gets its full time again.
	if !e.tickAt.IsZero() && now.Round(0).Sub(e.tickAt.Round(0)) > 10*time.Second {
		e.log.Info("resumed after a pause", "for", now.Round(0).Sub(e.tickAt.Round(0)).Round(time.Second))
		e.Health.Resume(now)
	}
	e.tickAt = now
	for _, ch := range e.Health.Check(now) {
		e.pipe.Lock()
		e.onHealth(ch, now)
		e.pipe.Unlock()
	}
	e.publishIntent(e.Intent.Current(e.now())) // idleness changes without events
	if n%2 == 0 {
		e.Bus.Publish("state", e.State())
	}
	if n%10 == 0 {
		e.Series.Posture(e.now(), e.Security.Posture())
		e.sampleCPU(now)
	}
	if n%300 == 0 {
		if err := e.Baseline().Save(e.baselinePath()); err != nil {
			e.log.Error("baseline save failed", "err", err)
		}
		if err := e.Series.Save(e.trendsPath()); err != nil {
			e.log.Error("trends save failed", "err", err)
		}
	}
	if n%3600 == 60 { // also on computers that never run for an hour
		if removed, err := e.Journal.Prune(now, time.Duration(e.retention.Load())); err == nil && removed > 0 {
			e.log.Info("retention applied", "files_removed", removed)
		}
		e.Graph.Prune(now.Add(-24 * time.Hour))
	}
	if now.Sub(time.Unix(0, e.lastCP.Load())) >= e.cfg.CheckpointEvery {
		if _, err := e.Checkpoint(); err != nil {
			e.log.Error("checkpoint failed", "err", err)
		}
	}
}

// shutdown saves state, writes a final checkpoint and closes the stores.
func (e *Engine) shutdown() error {
	_, cpErr := e.Checkpoint()
	return errors.Join(
		e.Baseline().Save(e.baselinePath()),
		e.Series.Save(e.trendsPath()),
		cpErr,
		e.Journal.Close(),
		e.Chain().Close(),
	)
}

// Close releases the stores without the final checkpoint (tests, eval).
func (e *Engine) Close() error {
	return errors.Join(e.Journal.Close(), e.Chain().Close())
}

// count updates the per-kind counters and the per-second rate ring.
func (e *Engine) count(ev event.Event) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	e.perKind[ev.Kind]++
	sec := time.Now().Unix()
	if sec != e.secondSlot {
		for s := e.secondSlot + 1; s <= sec && s-e.secondSlot <= 60; s++ {
			e.perSecond[s%60] = 0
		}
		if sec-e.secondSlot > 60 {
			e.perSecond = [60]uint32{}
		}
		e.secondSlot = sec
	}
	e.perSecond[sec%60]++
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// String helps log lines.
func (e *Engine) String() string { return fmt.Sprintf("engine(%s)", e.cfg.DataDir) }

// laneOf files an event kind under one of the timeline's swimlanes.
func laneOf(k event.Kind) int {
	switch k {
	case event.ProcessStart, event.ProcessEnd:
		return series.LaneProcess
	case event.Network, event.DNS:
		return series.LaneNetwork
	case event.FileCreate, event.FileRead:
		return series.LaneFile
	case event.Registry:
		return series.LaneRegistry
	case event.ProcessOpen, event.Auth:
		return series.LaneAccess
	case event.Foreground, event.Input:
		return series.LaneUser
	}
	return series.NoLane
}
