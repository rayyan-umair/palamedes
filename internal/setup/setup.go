// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/setup/setup.go
//  Description:  The setup wizard's engine, independent of any screen:
//                  Checks    what this computer has and lacks, each with the
//                            fix that applies (administrator approval, or
//                            signing out once)
//                  FixAdmin  the one step that needs an administrator: turn
//                            on built-in Sysmon with Palamedes' configuration
//                            and let this user read its log. Run in a copy of
//                            palamedes.exe that Windows elevates after a UAC
//                            prompt; everything else stays unprivileged
//                  Apply     save settings and secrets, install for this
//                            user, register start at sign-in, restart
//                            Palamedes, in order, reporting each step
//                The operating system work sits behind System, so the same
//                wizard runs (simulated) on other systems for development.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package setup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"palamedes/internal/ai"
	"palamedes/internal/config"
	"palamedes/internal/forward"
	"palamedes/internal/secrets"
	"palamedes/internal/version"
)

// StopFile, created in the data folder, asks a running Palamedes to stop
// cleanly (it checks every two seconds and writes its checkpoint on the way out).
const StopFile = "stop.request"

// Check states and fixes.
const (
	OK, Warn, Fail, Info = "ok", "warn", "fail", "info"
	FixAdmin, FixSignOut = "admin", "signout"
)

// Check is one line of the system check.
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Step states.
const (
	Pending, Running, Waiting, Done, Failed, Skipped = "pending", "running", "waiting", "done", "failed", "skipped"
)

// Step is one action, reported as it runs.
type Step struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// State is what setup remembers between runs (setup-state.json).
type State struct {
	AdminDone   time.Time `json:"admin_done"`
	GroupAdded  string    `json:"group_added"` // user added to Event Log Readers
	InstalledAt string    `json:"installed_at"`
}

// System is the operating system work. Windows does it for real; other
// systems simulate it.
type System interface {
	Simulated() bool
	User() string
	Computer() string
	Checks(ctx context.Context, st State) []Check
	// Elevate runs this executable with args as administrator (one UAC
	// prompt) and waits for it.
	Elevate(ctx context.Context, args []string) error
	// AdminSteps is what the elevated copy does.
	AdminSteps(ctx context.Context, user string) []Step
	InstallDir() string
	Install(dir string) (exe string, err error)
	RegisterTask(exe, logPath string) error
	RemoveTask() error
	HasTask() bool
	Running() bool
	Stop(ctx context.Context, dataDir string) error
	Start(exe, logPath string) error
	SignOut() error
}

// Plan is what the person chose in the wizard.
type Plan struct {
	Settings      config.Settings    `json:"settings"`
	AIKey         *string            `json:"ai_key"`
	DestSecrets   map[string]*string `json:"destination_secrets"`
	Install       bool               `json:"install"`
	StartAtSignIn bool               `json:"start_at_sign_in"`
	StartNow      bool               `json:"start_now"`
}

// Progress is Apply's report.
type Progress struct {
	Steps    []Step `json:"steps"`
	Running  bool   `json:"running"`
	Finished bool   `json:"finished"`
	OK       bool   `json:"ok"`
	URL      string `json:"url,omitempty"` // console link once Palamedes is up
	SignOut  bool   `json:"sign_out"`      // sign out once to finish
	Message  string `json:"message,omitempty"`
}

// Wizard holds one setup session.
type Wizard struct {
	sys     System
	dataDir string
	AI      *ai.Client
	Forward *forward.Dispatcher

	mu       sync.Mutex
	progress Progress
	// Done closes when the person finishes; the setup server then exits.
	Done chan struct{}
	once sync.Once
}

// New prepares a wizard for dataDir.
func New(sys System, dataDir string) *Wizard {
	return &Wizard{sys: sys, dataDir: dataDir, AI: ai.New(), Forward: forward.NewDispatcher(), Done: make(chan struct{})}
}

// Finish ends the session.
func (w *Wizard) Finish() { w.once.Do(func() { close(w.Done) }) }

// System returns the operating system adapter.
func (w *Wizard) System() System { return w.sys }

func (w *Wizard) statePath() string { return filepath.Join(w.dataDir, "setup-state.json") }

// LoadState reads setup-state.json (empty when absent).
func (w *Wizard) LoadState() State {
	var st State
	if b, err := os.ReadFile(w.statePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func (w *Wizard) saveState(st State) error {
	if err := os.MkdirAll(w.dataDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(w.statePath(), b, 0o600)
}

// Current is what the wizard starts from: saved settings (or defaults with
// this computer's name), secret flags, and facts about this machine.
type Current struct {
	Settings      config.Settings   `json:"settings"`
	Configured    bool              `json:"configured"` // settings.json existed
	User          string            `json:"user"`
	Computer      string            `json:"computer"`
	Version       string            `json:"version"`
	Simulated     bool              `json:"simulated"`
	InstallDir    string            `json:"install_dir"`
	DataDir       string            `json:"data_dir"`
	HasTask       bool              `json:"has_task"`
	Running       bool              `json:"running"`
	DefaultAIURLs map[string]string `json:"default_ai_urls"`
}

// Current reads the starting point.
func (w *Wizard) Current() Current {
	s, ok := config.Load(w.dataDir)
	store, _ := secrets.Open(w.dataDir)
	if store != nil {
		s.AI.HasKey = store.Has(secrets.AIKey)
		for i := range s.Destinations {
			s.Destinations[i].HasSecret = store.Has(secrets.DestinationSecret(s.Destinations[i].ID))
		}
	}
	return Current{Settings: s, Configured: ok, User: w.sys.User(), Computer: w.sys.Computer(), Version: version.Version,
		Simulated: w.sys.Simulated(), InstallDir: w.sys.InstallDir(), DataDir: w.dataDir, HasTask: w.sys.HasTask(), Running: w.sys.Running(),
		DefaultAIURLs: map[string]string{config.AIOllama: config.DefaultURL(config.AIOllama), config.AIOpenAI: config.DefaultURL(config.AIOpenAI),
			config.AIAnthropic: config.DefaultURL(config.AIAnthropic)}}
}

// Checks runs the system check.
func (w *Wizard) Checks(ctx context.Context) []Check { return w.sys.Checks(ctx, w.LoadState()) }

// NeedsAdmin reports whether any check is fixed by the administrator step.
func NeedsAdmin(cs []Check) bool {
	for _, c := range cs {
		if c.Fix == FixAdmin && c.State != OK {
			return true
		}
	}
	return false
}

// AdminArgs are the arguments the elevated copy is started with.
func AdminArgs(user, out string) []string {
	return []string{"setup-admin", "--user", user, "--out", out}
}

// FixAdmin runs the administrator step in an elevated copy (one UAC
// prompt) and returns what it did.
func (w *Wizard) FixAdmin(ctx context.Context) ([]Step, error) {
	out := filepath.Join(os.TempDir(), "palamedes-setup-admin-"+time.Now().Format("150405.000")+".json")
	defer os.Remove(out)
	if err := w.sys.Elevate(ctx, AdminArgs(w.sys.User(), out)); err != nil {
		return nil, err
	}
	var steps []Step
	b, err := os.ReadFile(out)
	if err != nil || json.Unmarshal(b, &steps) != nil {
		return nil, errors.New("the administrator step did not report back; run setup again")
	}
	failed := false
	for _, s := range steps {
		if s.State == Failed {
			failed = true
		}
	}
	if !failed {
		st := w.LoadState()
		st.AdminDone = time.Now().UTC()
		st.GroupAdded = w.sys.User()
		_ = w.saveState(st)
	}
	return steps, nil
}

// RunAdmin is the body of `palamedes setup-admin`: do the administrator
// steps for user and write the report to out.
func RunAdmin(ctx context.Context, sys System, user, out string) error {
	steps := sys.AdminSteps(ctx, user)
	b, _ := json.MarshalIndent(steps, "", "  ")
	return os.WriteFile(out, b, 0o600)
}

// ── Apply ────────────────────────────────────────────────────────────────────

// Progress returns a copy of the current report.
func (w *Wizard) Progress() Progress {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.progress
	p.Steps = append([]Step(nil), p.Steps...)
	return p
}

func (w *Wizard) set(id, state, detail string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.progress.Steps {
		if w.progress.Steps[i].ID == id {
			w.progress.Steps[i].State, w.progress.Steps[i].Detail = state, detail
		}
	}
}

// ErrBusy is returned when Apply is already running.
var ErrBusy = errors.New("setup is already applying changes")

// Apply validates plan, then carries it out in the background. Watch it
// with Progress.
func (w *Wizard) Apply(plan Plan) error {
	if plan.Settings.Destinations == nil {
		plan.Settings.Destinations = []config.Destination{}
	}
	if err := plan.Settings.Validate(); err != nil {
		return err
	}
	w.mu.Lock()
	if w.progress.Running {
		w.mu.Unlock()
		return ErrBusy
	}
	steps := []Step{
		{ID: "settings", Title: "Save settings and keys"},
		{ID: "admin", Title: "Turn on Sysmon and log access (administrator approval)"},
		{ID: "stop", Title: "Stop the running copy"},
		{ID: "install", Title: "Install for " + w.sys.User()},
		{ID: "task", Title: "Start at sign-in"},
		{ID: "start", Title: "Start Palamedes"},
	}
	for i := range steps {
		steps[i].State = Pending
	}
	w.progress = Progress{Steps: steps, Running: true}
	w.mu.Unlock()
	go w.apply(plan)
	return nil
}

func (w *Wizard) apply(plan Plan) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	fail := func(id string, err error) {
		w.set(id, Failed, err.Error())
		w.mu.Lock()
		w.progress.Running, w.progress.Finished, w.progress.Message = false, true, err.Error()
		w.mu.Unlock()
	}

	// 1. Settings and secrets.
	w.set("settings", Running, "")
	plan.Settings.SetupCompleted = time.Now().UTC()
	if err := saveSettings(w.dataDir, plan); err != nil {
		fail("settings", err)
		return
	}
	w.set("settings", Done, "Saved to "+filepath.Join(w.dataDir, config.FileName)+"; keys sealed for this Windows user")

	// 2. Administrator step, only if a check still needs it.
	checks := w.Checks(ctx)
	if NeedsAdmin(checks) {
		w.set("admin", Waiting, "Approve the Windows prompt to continue")
		steps, err := w.FixAdmin(ctx)
		if err != nil {
			fail("admin", err)
			return
		}
		for _, s := range steps {
			if s.State == Failed {
				fail("admin", errors.New(s.Title+": "+s.Detail))
				return
			}
		}
		w.set("admin", Done, summarize(steps))
		checks = w.Checks(ctx)
	} else {
		w.set("admin", Skipped, "Already done")
	}
	signOut := false
	for _, c := range checks {
		if c.Fix == FixSignOut && c.State != OK {
			signOut = true
		}
	}

	// 3. Install.
	exe, err := os.Executable()
	if err != nil {
		fail("install", err)
		return
	}
	running := w.sys.Running()
	if running {
		w.set("stop", Running, "")
		if err := w.sys.Stop(ctx, w.dataDir); err != nil {
			fail("stop", err)
			return
		}
		w.set("stop", Done, "Stopped cleanly")
	} else {
		w.set("stop", Skipped, "Not running")
	}
	if plan.Install {
		w.set("install", Running, "")
		if exe, err = w.sys.Install(w.sys.InstallDir()); err != nil {
			fail("install", err)
			return
		}
		st := w.LoadState()
		st.InstalledAt = exe
		_ = w.saveState(st)
		w.set("install", Done, exe)
	} else {
		w.set("install", Skipped, "Runs from "+exe)
	}

	// 4. Start at sign-in.
	logPath := filepath.Join(w.dataDir, "palamedes.log")
	if plan.StartAtSignIn {
		w.set("task", Running, "")
		if err := w.sys.RegisterTask(exe, logPath); err != nil {
			fail("task", err)
			return
		}
		w.set("task", Done, "Starts hidden each time "+w.sys.User()+" signs in")
	} else {
		_ = w.sys.RemoveTask()
		w.set("task", Skipped, "Not chosen")
	}

	// 5. Start now (needs log access in this sign-in session).
	url := ""
	switch {
	case !plan.StartNow:
		w.set("start", Skipped, "Not chosen")
	case signOut:
		w.set("start", Skipped, "Starts after you sign out and back in (the new log permission applies then)")
	default:
		w.set("start", Running, "")
		mark := logSize(logPath)
		if err := w.sys.Start(exe, logPath); err != nil {
			fail("start", err)
			return
		}
		url = waitForURL(ctx, logPath, mark, 20*time.Second)
		if url == "" {
			fail("start", errors.New("Palamedes started but did not report its console link within 20 seconds; see "+logPath))
			return
		}
		w.set("start", Done, "Running")
	}
	w.mu.Lock()
	w.progress.Running, w.progress.Finished, w.progress.OK, w.progress.URL, w.progress.SignOut = false, true, true, url, signOut
	w.mu.Unlock()
}

func saveSettings(dir string, plan Plan) error {
	store, err := secrets.Open(dir)
	if err != nil {
		return err
	}
	if plan.AIKey != nil {
		if err := store.Set(secrets.AIKey, *plan.AIKey); err != nil {
			return err
		}
	}
	ids := []string{}
	for _, d := range plan.Settings.Destinations {
		ids = append(ids, d.ID)
		if v, ok := plan.DestSecrets[d.ID]; ok && v != nil {
			if err := store.Set(secrets.DestinationSecret(d.ID), *v); err != nil {
				return err
			}
		}
	}
	if err := store.Retain(ids); err != nil {
		return err
	}
	return config.Save(dir, plan.Settings)
}

func summarize(steps []Step) string {
	parts := []string{}
	for _, s := range steps {
		parts = append(parts, s.Title)
	}
	return strings.Join(parts, "; ")
}

func logSize(path string) int64 {
	if st, err := os.Stat(path); err == nil {
		return st.Size()
	}
	return 0
}

// waitForURL watches the log, past offset mark, for the console link.
func waitForURL(ctx context.Context, path string, mark int64, limit time.Duration) string {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if u := findURL(path, mark); u != "" {
			return u
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(300 * time.Millisecond):
		}
	}
	return ""
}

func findURL(path string, mark int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Seek(mark, 0); err != nil {
		return ""
	}
	url := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "url=http://127.0.0.1:"); i >= 0 && strings.Contains(line, "dashboard ready") {
			url = strings.Fields(line[i+4:])[0]
		}
	}
	return url
}

// ── Tests from the wizard ────────────────────────────────────────────────────

// TestAI asks the configured provider for a one-word reply. An empty key
// uses the saved one.
func (w *Wizard) TestAI(ctx context.Context, cfg config.AI, key string) (string, error) {
	probe := config.Defaults()
	probe.AI = cfg
	if err := probe.Validate(); err != nil {
		return "", err
	}
	if key == "" {
		if store, err := secrets.Open(w.dataDir); err == nil {
			key, _ = store.Get(secrets.AIKey)
		}
	}
	return w.AI.Test(ctx, cfg, key)
}

// TestDestination sends a test alert. An empty secret uses the saved one.
func (w *Wizard) TestDestination(ctx context.Context, org config.Organization, d config.Destination, secret string) error {
	d.Enabled = true
	probe := config.Defaults()
	probe.Destinations = []config.Destination{d}
	if err := probe.Validate(); err != nil {
		return err
	}
	if secret == "" {
		if store, err := secrets.Open(w.dataDir); err == nil {
			secret, _ = store.Get(secrets.DestinationSecret(d.ID))
		}
	}
	dev := org.Device
	if dev == "" {
		dev = w.sys.Computer()
	}
	now := time.Now().UTC()
	a := forward.Alert{Event: "test", ID: "TEST", Title: "Test alert from Palamedes setup", Severity: "low", Status: "test",
		Origin: "palamedes", Summary: "This is a test sent by the setup wizard. No finding was raised.", Created: now, Updated: now,
		Organization: org.Name, Device: dev, Contact: org.Contact, Product: version.Product, Version: version.Version}
	return forward.Send(ctx, w.Forward.Client(), d, secret, a)
}
