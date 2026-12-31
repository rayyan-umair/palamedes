// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/engine/engine_test.go
//  Description:  End-to-end tests of the core loop: a document app starting
//                hidden PowerShell becomes a critical finding with evidence,
//                a question and gated actions; the user's answer is learned.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/assist"
	"palamedes/internal/event"
	"palamedes/internal/security"
)

func newEngine(t *testing.T, mode action.Mode) *Engine {
	t.Helper()
	e, err := New(Config{DataDir: t.TempDir(), Mode: mode, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// pdfDropper is the classic: a PDF reader in front starts encoded PowerShell
// that calls out to a public address.
func pdfDropper(t0 time.Time) []event.Event {
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	acro := `C:\Program Files\Adobe\Acrobat DC\Acrobat\AcroRd32.exe`
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	return []event.Event{
		{Time: at(0), Kind: event.ProcessStart, Source: "t", Key: "explorer", Image: `C:\Windows\explorer.exe`},
		{Time: at(1), Kind: event.ProcessStart, Source: "t", Key: "acro", ParentKey: "explorer", ParentImage: `C:\Windows\explorer.exe`, Image: acro, PID: 100},
		{Time: at(1), Kind: event.Foreground, Source: "t", App: "acrord32.exe", Category: "documents"},
		{Time: at(2), Kind: event.Input, Source: "t", ActiveSecs: 6},
		{Time: at(5), Kind: event.ProcessStart, Source: "t", Key: "ps", ParentKey: "acro", ParentImage: acro, Image: ps, PID: 200,
			CommandLine: "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
		{Time: at(6), Kind: event.Network, Source: "t", Key: "ps", Image: ps, PID: 200, DestIP: "203.0.113.45", DestHost: "c2.example", DestPort: 443},
	}
}

func TestDocumentAppScriptHostIsCritical(t *testing.T) {
	e := newEngine(t, action.Execute)
	for _, ev := range pdfDropper(time.Now()) {
		if err := e.Ingest(ev); err != nil {
			t.Fatal(err)
		}
	}
	var fs []security.Finding
	for _, f := range e.Security.Findings(true) {
		if security.Rank(f.Severity) >= security.Rank(security.Medium) {
			fs = append(fs, f)
		}
	}
	if len(fs) != 1 {
		t.Fatalf("want one correlated medium+ finding, got %d", len(fs))
	}
	f := fs[0]
	if f.Severity != security.Critical {
		t.Fatalf("want critical, got %s (%.2f)", f.Severity, f.Score)
	}
	if len(f.EvidenceSeq) == 0 {
		t.Fatal("finding was not written to the evidence log")
	}
	if f.QuestionID == "" {
		t.Fatal("a critical finding should ask the user")
	}

	// Execute mode: the T1 block ran and verified; the T2 suspend waits.
	var t1, t2 bool
	for _, a := range e.Actions.List() {
		switch {
		case a.Kind == action.BlockDestination && a.Status == action.StatusVerified:
			t1 = true
		case a.Kind == action.SuspendProcess && a.Status == action.StatusAwaiting:
			t2 = true
		}
	}
	if !t1 || !t2 {
		t.Fatalf("want T1 verified and T2 awaiting, got %+v", e.Actions.List())
	}
	if rep := e.Verify(); !rep.OK {
		t.Fatalf("evidence does not verify: %+v", rep)
	}
}

func TestAssistModeProposesButNeverActs(t *testing.T) {
	e := newEngine(t, action.Assist)
	for _, ev := range pdfDropper(time.Now()) {
		_ = e.Ingest(ev)
	}
	as := e.Actions.List()
	if len(as) == 0 {
		t.Fatal("assist mode should propose actions")
	}
	for _, a := range as {
		if a.Status != action.StatusProposed {
			t.Fatalf("assist mode executed or queued %s: %s", a.ID, a.Status)
		}
	}
}

func TestObserveModeIsSilent(t *testing.T) {
	e := newEngine(t, action.Observe)
	for _, ev := range pdfDropper(time.Now()) {
		_ = e.Ingest(ev)
	}
	if len(e.Security.Findings(false)) == 0 {
		t.Fatal("observe mode still records findings")
	}
	if len(e.Assist.List(false)) != 0 || len(e.Actions.List()) != 0 {
		t.Fatal("observe mode must not ask or act")
	}
}

func TestAnsweringExpectedTeachesTheBaseline(t *testing.T) {
	e := newEngine(t, action.Assist)
	evs := pdfDropper(time.Now())
	for _, ev := range evs {
		_ = e.Ingest(ev)
	}
	q := e.Assist.List(true)[0]
	before := e.Baseline().Score(evs[4]).Score
	if _, err := e.Answer(q.ID, assist.AnswerExpected); err != nil {
		t.Fatal(err)
	}
	f, _ := e.Security.Finding(q.FindingID)
	if f.Status != security.StatusExpected {
		t.Fatalf("finding status %s, want expected", f.Status)
	}
	if after := e.Baseline().Score(evs[4]).Score; after >= before {
		t.Fatalf("novelty did not drop after feedback: %.2f → %.2f", before, after)
	}
	for _, a := range e.Actions.List() {
		if a.Status != action.StatusRejected {
			t.Fatalf("pending action %s survived an 'expected' answer", a.ID)
		}
	}
}

func TestDeleteDataKeepsEvidenceByDefault(t *testing.T) {
	e := newEngine(t, action.Assist)
	for _, ev := range pdfDropper(time.Now()) {
		_ = e.Ingest(ev)
	}
	seq, _ := e.Chain().Head()
	if err := e.DeleteData(false); err != nil {
		t.Fatal(err)
	}
	if len(e.Security.Findings(false)) != 0 || len(e.Journal.Recent(10)) != 0 {
		t.Fatal("data survived deletion")
	}
	if after, _ := e.Chain().Head(); after <= seq {
		t.Fatal("evidence should be kept and the deletion recorded")
	}
	if err := e.DeleteData(true); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.Chain().Head(); n != 2 { // genesis + the deletion note
		t.Fatalf("new chain should hold 2 records, has %d", n)
	}
}

func TestSilentSensorRaisesIntegrityFinding(t *testing.T) {
	e := newEngine(t, action.Assist)
	start := time.Now()
	e.Health.Register("sysmon", 15*time.Second, start)
	e.housekeeping(start.Add(30*time.Second), 1)
	found := false
	for _, f := range e.Security.Findings(true) {
		if f.OriginKey == "sensor:sysmon" && f.Severity == security.High {
			found = true
		}
	}
	if !found {
		t.Fatal("a silent sensor did not raise a high-severity finding")
	}
	if e.Health.Trusted() {
		t.Fatal("data from a silent sensor must not be trusted")
	}
}

func TestAnsweredFindingAbsorbsFollowUps(t *testing.T) {
	e := newEngine(t, action.Assist)
	t0 := time.Now()
	for _, ev := range pdfDropper(t0) {
		_ = e.Ingest(ev)
	}
	q := e.Assist.List(true)[0]
	if _, err := e.Answer(q.ID, assist.AnswerExpected); err != nil {
		t.Fatal(err)
	}
	// More activity from the same program, a minute later.
	_ = e.Ingest(event.Event{Time: t0.Add(time.Minute), Kind: event.Network, Source: "t", Key: "ps",
		Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, PID: 200, DestIP: "203.0.113.46", DestPort: 443})
	if n := len(e.Assist.List(true)); n != 0 {
		t.Fatalf("the user already answered for this program; %d new question(s) asked", n)
	}
	f, _ := e.Security.Finding(q.FindingID)
	if f.Status != security.StatusExpected || len(f.Signals) < 2 {
		t.Fatalf("follow-up should fold into the answered finding: status %s, %d signals", f.Status, len(f.Signals))
	}
}

// flaky fails its first run, then runs until cancelled.
type flaky struct{ runs atomic.Int32 }

func (f *flaky) Name() string             { return "flaky" }
func (f *flaky) Heartbeat() time.Duration { return time.Second }
func (f *flaky) Run(ctx context.Context, _ chan<- event.Event) error {
	if f.runs.Add(1) == 1 {
		return errors.New("sysmon not ready")
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestCollectorIsRestartedAfterAnError(t *testing.T) {
	e := newEngine(t, action.Assist)
	f := &flaky{}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	done := make(chan struct{})
	go func() { _ = e.Run(ctx, f); close(done) }()
	for f.runs.Load() < 2 && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
	}
	restarted := f.runs.Load() >= 2
	cancel()
	<-done // let Run finish writing before the temporary folder is removed
	if !restarted {
		t.Fatal("the collector was not restarted after it failed")
	}
}
