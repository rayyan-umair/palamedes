// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/web/api.go
//  Description:  The dashboard's JSON API handlers and the live event stream.
//                Handlers are thin: they decode, call the engine, encode.
//                Every request body is size-limited and strictly decoded.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"palamedes/internal/action"
	"palamedes/internal/bus"
	"palamedes/internal/config"
	"palamedes/internal/detect"
	"palamedes/internal/engine"
	"palamedes/internal/event"
	"palamedes/internal/evidence"
	"palamedes/internal/graph"
	"palamedes/internal/intent"
	"palamedes/internal/platform"
	"palamedes/internal/security"
	"palamedes/internal/series"
)

// ── helpers ──────────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// decode reads a small JSON body into v, rejecting unknown fields.
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad request body: %w", err)
	}
	return nil
}

// ── state, events, stream ────────────────────────────────────────────────────

func (s *Server) getState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.State())
}

func (s *Server) getEvents(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 1000 {
		n = 200
	}
	var kinds []event.Kind
	if k := r.URL.Query().Get("kind"); k != "" {
		kinds = append(kinds, event.Kind(k))
	}
	writeJSON(w, http.StatusOK, s.eng.Journal.Recent(n, kinds...))
}

// stream sends bus messages as Server-Sent Events until the client leaves.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, errors.New("streaming unsupported"))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, cancel := s.eng.Bus.Subscribe(512)
	defer cancel()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()

	fmt.Fprint(w, "retry: 2000\n\n")
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": keep-alive\n\n")
			fl.Flush()
		case m, ok := <-ch:
			if !ok {
				return
			}
			// Write this message and whatever else is already queued, then
			// flush once: a burst of events costs one write, not one each.
			writeSSE(w, m)
			for n := 0; n < 256; n++ {
				select {
				case more, ok := <-ch:
					if !ok {
						fl.Flush()
						return
					}
					writeSSE(w, more)
					continue
				default:
				}
				break
			}
			fl.Flush()
		}
	}
}

// writeSSE writes one bus message as a Server-Sent Event (unflushed).
func writeSSE(w http.ResponseWriter, m bus.Message) {
	data, err := json.Marshal(m.Data)
	if err != nil {
		return
	}
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", m.Type, data)
}

// ── findings ─────────────────────────────────────────────────────────────────

// findingSummary is the list view of a finding (the full one is heavy).
type findingSummary struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Severity   string    `json:"severity"`
	Score      float64   `json:"score"`
	Status     string    `json:"status"`
	Origin     string    `json:"origin"`
	Intent     string    `json:"intent"`
	Divergence float64   `json:"divergence"`
	Techniques []string  `json:"techniques"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
	Signals    int       `json:"signals"`
	RiskLevel  string    `json:"risk_level"`
}

func summarize(f security.Finding) findingSummary {
	return findingSummary{ID: f.ID, Title: f.Title, Severity: f.Severity, Score: f.Score, Status: f.Status,
		Origin: f.Origin, Intent: f.Intent.Label, Divergence: f.Divergence, Techniques: f.Techniques,
		Created: f.Created, Updated: f.Updated, Signals: len(f.Signals), RiskLevel: f.Risk.Level}
}

func (s *Server) getFindings(w http.ResponseWriter, r *http.Request) {
	fs := s.eng.Security.Findings(r.URL.Query().Get("open") == "1")
	out := make([]findingSummary, len(fs))
	for i, f := range fs {
		out[i] = summarize(f)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	f, ok := s.eng.Security.Finding(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, errors.New("no such finding"))
		return
	}
	trace := graph.Trace{Ancestry: []graph.Node{}, Children: []graph.Node{}, Effects: []graph.Hop{}}
	if f.ProcessKey != "" {
		trace = s.eng.Graph.Trace(f.ProcessKey, 3)
	}
	// Lists are never null in the API: the console counts and loops over them.
	actions := []action.Action{}
	for _, a := range s.eng.Actions.List() {
		if a.FindingID == f.ID {
			actions = append(actions, a)
		}
	}
	records := []evidence.Record{}
	for _, seq := range f.EvidenceSeq {
		if rec, ok := s.eng.Chain().Find(seq); ok {
			records = append(records, rec)
		}
	}
	// What the user was doing around the finding, for its story timeline.
	_, intents := s.eng.Series.Window(f.Created.Add(-2 * time.Minute))
	writeJSON(w, http.StatusOK, map[string]any{
		"finding": f, "trace": trace, "actions": actions, "evidence": records, "intents": intents,
	})
}

func (s *Server) dismissFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.eng.Dismiss(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, summarize(f))
}

// ── questions ────────────────────────────────────────────────────────────────

func (s *Server) getQuestions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Assist.List(r.URL.Query().Get("pending") == "1"))
}

func (s *Server) answerQuestion(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Answer string `json:"answer"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	q, err := s.eng.Answer(r.PathValue("id"), body.Answer)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, q)
}

// ── actions ──────────────────────────────────────────────────────────────────

func (s *Server) getActions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Actions.List())
}

func (s *Server) confirmAction(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Phrase string `json:"phrase"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	a, err := s.eng.Actions.Confirm(r.PathValue("id"), body.Phrase)
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) rejectAction(w http.ResponseWriter, r *http.Request) {
	a, err := s.eng.Actions.Reject(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) undoAction(w http.ResponseWriter, r *http.Request) {
	a, err := s.eng.Actions.Undo(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// ── mode and declared task ───────────────────────────────────────────────────

func (s *Server) setMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	m, err := action.ParseMode(body.Mode)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.eng.SetMode(m)
	writeJSON(w, http.StatusOK, map[string]string{"mode": string(m)})
}

func (s *Server) getTasks(w http.ResponseWriter, _ *http.Request) {
	tasks := make([]string, 0, len(intent.Tasks))
	for t := range intent.Tasks {
		tasks = append(tasks, t)
	}
	sort.Strings(tasks)
	writeJSON(w, http.StatusOK, tasks)
}

func (s *Server) setTask(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Task string `json:"task"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.eng.Declare(body.Task); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"task": body.Task})
}

// ── evidence ─────────────────────────────────────────────────────────────────

func (s *Server) getEvidence(w http.ResponseWriter, _ *http.Request) {
	cps, _ := evidence.ReadCheckpoints(filepath.Join(s.eng.DataDir(), "checkpoints"))
	if cps == nil {
		cps = []evidence.Checkpoint{}
	}
	seq, head := s.eng.Chain().Head()
	writeJSON(w, http.StatusOK, map[string]any{
		"records": s.eng.Chain().Tail(150), "seq": seq, "head": head, "checkpoints": cps,
		"public_key": s.eng.Signer().PublicKey(), "path": s.eng.Chain().Path(),
		"sealed_at_rest": platform.SealedAtRest(),
	})
}

func (s *Server) verifyEvidence(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Verify())
}

func (s *Server) checkpoint(w http.ResponseWriter, _ *http.Request) {
	cp, err := s.eng.Checkpoint()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, cp)
}

// ── privacy ──────────────────────────────────────────────────────────────────

func (s *Server) getPrivacy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"data_dir": s.eng.DataDir(),
		"storage":  s.eng.Journal.Stats(),
		"baseline": s.eng.Baseline().Status(),
		"stored": []string{
			"Process starts and exits: program path, command line, parent, user, integrity level",
			"Network connections: program, destination address, host name and port",
			"File creations and sensitive file reads: program and path",
			"Registry changes: program, key and a truncated value",
			"Foreground application: program name and activity category",
			"Input activity: seconds with keyboard or mouse input, per ten seconds",
		},
		"never": []string{
			"Keystrokes or any typed text",
			"Document, email or web page contents",
			"Raw window titles (reduced to a category and a salted hash)",
			"Screenshots, audio or camera",
			"Raw events, command lines or evidence sent off this computer",
		},
		"egress":         s.eng.Egresses(),
		"retention_days": s.eng.Settings().RetentionDays,
		"sealed_at_rest": platform.SealedAtRest(),
	})
}

func (s *Server) deleteData(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm         string `json:"confirm"`
		IncludeEvidence bool   `json:"include_evidence"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if body.Confirm != "DELETE" {
		writeErr(w, http.StatusBadRequest, errors.New(`type DELETE to confirm`))
		return
	}
	if err := s.eng.DeleteData(body.IncludeEvidence); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// ── coverage, report, demo ───────────────────────────────────────────────────

func (s *Server) getRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, detect.Rules)
}

func (s *Server) getReport(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="palamedes-report-%s.md"`, time.Now().Format("20060102-1504")))
	_, _ = w.Write([]byte(s.eng.Report()))
}

func (s *Server) getScenarios(w http.ResponseWriter, _ *http.Request) {
	if s.demo == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.demo.Scenarios())
}

func (s *Server) inject(w http.ResponseWriter, r *http.Request) {
	if s.demo == nil {
		writeErr(w, http.StatusNotFound, errors.New("scenarios can only be injected in demo mode"))
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.demo.Inject(body.ID); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"injected": body.ID})
}

// ── Charts, coverage, baseline, health, search ──────────────────────────────

func (s *Server) getTimeline(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("minutes"))
	if n <= 0 || n > series.MaxMinutes {
		n = 60
	}
	now := time.Now()
	mins, intents := s.eng.Series.Window(now.Add(-time.Duration(n) * time.Minute))
	writeJSON(w, http.StatusOK, map[string]any{"minutes": mins, "intents": intents, "now": now, "span": n})
}

func (s *Server) getTrends(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"hours": s.eng.Series.HoursSince(time.Now().Add(-7 * 24 * time.Hour))})
}

func (s *Server) getCoverage(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Coverage())
}

func (s *Server) getBaseline(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Baseline().Explore())
}

func (s *Server) getHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.SelfHealth())
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if len(q) > 200 {
		q = q[:200]
	}
	writeJSON(w, http.StatusOK, s.eng.Search(q, 25))
}

// ── Allow rules, notes, case files, narration ───────────────────────────────

func (s *Server) getAllow(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Security.Allows())
}

func (s *Server) addAllow(w http.ResponseWriter, r *http.Request) {
	var body engine.AllowRequest
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	rule, err := s.eng.Allow(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) removeAllow(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.RemoveAllow(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

func (s *Server) addNote(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	f, err := s.eng.AddNote(r.PathValue("id"), body.Text)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, f.Notes)
}

func (s *Server) getCase(w http.ResponseWriter, r *http.Request) {
	md, err := s.eng.CaseFile(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="palamedes-case-%s.md"`, r.PathValue("id")))
	_, _ = w.Write([]byte(md))
}

func (s *Server) narrate(w http.ResponseWriter, r *http.Request) {
	text, note, err := s.eng.Narrate(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text, "note": note})
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Settings())
}

func (s *Server) setSettings(w http.ResponseWriter, r *http.Request) {
	// Secrets ride beside the settings and are write-only: they are stored
	// sealed, and no response ever contains one.
	var body struct {
		engine.Settings
		engine.SecretUpdate
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.eng.SetSettingsWith(body.Settings, body.SecretUpdate); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.eng.Bus.Publish("settings", s.eng.Settings())
	writeJSON(w, http.StatusOK, s.eng.Settings())
}

// testAI checks an AI provider answers, before or after saving it.
func (s *Server) testAI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AI  config.AI `json:"ai"`
		Key string    `json:"key"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	text, err := s.eng.TestAI(r.Context(), body.AI, body.Key)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}

// testDestination sends a test alert to a destination now.
func (s *Server) testDestination(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Destination config.Destination `json:"destination"`
		Secret      string             `json:"secret"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.eng.TestDestination(r.Context(), body.Destination, body.Secret); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"result": "delivered"})
}
