// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         cmd/palamedes/main.go
//  Description:  The command-line entry point. One static binary, several
//                commands:
//
//                  setup       the setup wizard, in the browser (also what a
//                              double-click on palamedes.exe opens)
//                  open        open the running console (the Start menu's
//                              "Palamedes" shortcut), starting it if needed
//                  stop        stop the copy that runs in the background
//                  uninstall   remove Palamedes from this account
//                  run         watch this Windows machine (Sysmon + foreground)
//                  demo        the full product on a simulated user, any OS
//                  eval        replay the scripted scenarios and score them
//                  verify      check the evidence chain against checkpoints
//                  checkpoint  sign the chain head and write it to a file
//                  report      write the posture and evidence report
//                  version     print the build identity
//                  setup-admin the wizard's administrator step (internal:
//                              started elevated by setup, after a UAC prompt)
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Command palamedes runs the Palamedes endpoint layer.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"palamedes/eval"
	"palamedes/internal/action"
	"palamedes/internal/baseline"
	"palamedes/internal/collect"
	"palamedes/internal/config"
	"palamedes/internal/engine"
	ev "palamedes/internal/eval"
	"palamedes/internal/event"
	"palamedes/internal/evidence"
	"palamedes/internal/platform"
	"palamedes/internal/privacy"
	"palamedes/internal/scenario"
	"palamedes/internal/setup"
	"palamedes/internal/version"
	"palamedes/internal/web"
)

const defaultAddr = "127.0.0.1:7470"

func main() {
	if len(os.Args) < 2 {
		// Double-clicked in Explorer: open the setup wizard, the way in for
		// people who never use a terminal.
		if platform.StartedByDoubleClick() {
			if err := cmdSetup(nil); err != nil {
				fmt.Fprintln(os.Stderr, "palamedes:", err)
				fmt.Fprintln(os.Stderr, "\nPress Enter to close.")
				_, _ = fmt.Scanln()
				os.Exit(1)
			}
			return
		}
		usage(os.Stderr)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "setup":
		err = cmdSetup(args)
	case "setup-admin":
		err = cmdSetupAdmin(args)
	case "open":
		err = cmdOpen(args)
	case "stop":
		err = cmdStop(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "run":
		err = cmdRun(args)
	case "demo":
		err = cmdDemo(args)
	case "eval":
		err = cmdEval(args)
	case "verify":
		err = cmdVerify(args)
	case "checkpoint":
		err = cmdCheckpoint(args)
	case "report":
		err = cmdReport(args)
	case "version", "--version", "-v":
		fmt.Println(version.String())
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "palamedes: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "palamedes:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `%s · %s
Intent-Behaviour Divergence for the endpoint · by %s

Usage:
  palamedes <command> [flags]

Commands:
  setup       Set Palamedes up in a guided wizard (opens in your browser)
  open        Open the console of the running Palamedes (starting it if needed)
  stop        Stop the Palamedes that runs in the background
  uninstall   Remove Palamedes from this account (asks first)
  run         Watch this Windows 11 machine (built-in Sysmon + foreground/input)
  demo        Run the full product on a simulated user, with scripted attacks
  eval        Replay the scripted scenarios and publish detection metrics
  verify      Verify the evidence chain against its signed checkpoints
  checkpoint  Sign the evidence chain head and write it to a file
  report      Write the posture and evidence report (Markdown)
  version     Print the version

Run "palamedes <command> -h" for a command's flags.
`, version.String(), version.Codename, version.Author)
}

// ── run ──────────────────────────────────────────────────────────────────────

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default: per-user application data)")
	addr := fs.String("addr", defaultAddr, "dashboard address (loopback only)")
	mode := fs.String("mode", "assist", "operating mode: observe, assist or execute (default: as set in setup)")
	budget := fs.Int("budget", 3, "interrupting questions per day (default: as set in setup)")
	retain := fs.Int("retention", 30, "days of raw events to keep (default: as set in setup)")
	noOpen := fs.Bool("no-open", false, "do not open the dashboard in a browser")
	logPath := fs.String("log", "", "write the log, with the dashboard sign-in link, to this file (default: palamedes.log in the data directory; rotated at 10 MB)")
	background := fs.Bool("background", false, "run with no window (used by the sign-in task); implies --no-open")
	_ = fs.Parse(args)
	if *background {
		*noOpen = true
		platform.DetachConsole()
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })

	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	// Saved settings (from the setup wizard or the console) decide unless a
	// flag was given explicitly.
	saved, _ := config.Load(dir)
	if !given["mode"] {
		*mode = saved.Mode
	}
	if !given["retention"] {
		*retain = saved.RetentionDays
	}
	m, err := action.ParseMode(*mode)
	if err != nil {
		return err
	}
	if *retain < 1 {
		return errors.New("--retention must be at least 1 day")
	}
	ln, err := web.Listen(*addr) // fail fast if another Palamedes is running
	if err != nil {
		return err
	}
	if *logPath == "" {
		// Always in the same place: `palamedes open`, the test script and
		// the diagnostics find the running copy through this file.
		*logPath = filepath.Join(dir, "palamedes.log")
	}
	log, closeLog, err := fileLogger(*logPath)
	if err != nil {
		ln.Close()
		return err
	}
	defer closeLog()
	eng, err := engine.New(engine.Config{DataDir: dir, Mode: m, Budget: *budget, BudgetSet: given["budget"],
		Retention: time.Duration(*retain) * 24 * time.Hour, LockWait: 15 * time.Second,
		Executor: action.NewLive(filepath.Join(dir, "quarantine")), Logger: log})
	if err != nil {
		ln.Close()
		return err
	}
	sensors, err := collect.Live(eng.Hasher)
	if err != nil {
		ln.Close()
		_ = eng.Close()
		return err
	}
	return serve(eng, sensors, nil, ln, !*noOpen, log, filepath.Join(dir, setup.StopFile))
}

// ── setup ────────────────────────────────────────────────────────────────────

func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default: per-user application data)")
	addr := fs.String("addr", web.SetupAddr, "wizard address (loopback only)")
	noOpen := fs.Bool("no-open", false, "do not open the wizard in a browser")
	_ = fs.Parse(args)
	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s (is setup already open in your browser?): %w", *addr, err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	wiz := setup.New(setup.NewSystem(), dir)
	if f, err := os.OpenFile(filepath.Join(dir, "setup.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		defer f.Close()
		wiz.Log = slog.New(slog.NewTextHandler(f, nil))
		wiz.Log.Info("setup started", "version", version.Version, "user", wiz.System().User(), "simulated", wiz.System().Simulated())
	}
	srv, err := web.NewSetup(wiz, *addr, log)
	if err != nil {
		ln.Close()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go wiz.Forward.Run(ctx) // test alerts use its HTTP client only; harmless otherwise

	fmt.Printf("\n  %s setup\n\n  The setup wizard opens in your browser. If it does not, open this link:\n\n    %s\n\n", version.String(), srv.URL())
	if wiz.System().Simulated() {
		fmt.Println("  This is not Windows: system changes are simulated, settings are real.")
	}
	fmt.Println("  Keep this window open until setup is finished.")
	if !*noOpen {
		_ = platform.OpenBrowser(srv.URL())
	}
	err = srv.Serve(ctx, ln)
	fmt.Println("\n  Setup closed.")
	return err
}

// cmdOpen opens the console of the Palamedes that runs in the background.
// The sign-in link changes at every start and is written to the log; this
// reads the newest one, so nobody has to dig through the log by hand. When
// Palamedes is not running it is started (through the sign-in task when
// there is one) and the new link is awaited.
func cmdOpen(args []string) error {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default: per-user application data)")
	print := fs.Bool("print", false, "print the link instead of opening it")
	_ = fs.Parse(args)
	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	logPath := filepath.Join(dir, "palamedes.log")
	sys := setup.NewSystem()
	url := ""
	if sys.Running() {
		url = setup.ConsoleURL(logPath)
	} else {
		fmt.Println("Palamedes is not running; starting it…")
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		mark := setup.LogSize(logPath)
		if err := sys.Start(exe, logPath); err != nil {
			return fmt.Errorf("could not start Palamedes: %w (run `palamedes setup`)", err)
		}
		url = setup.WaitForConsole(context.Background(), logPath, mark, 30*time.Second)
	}
	if url == "" {
		return fmt.Errorf("no console link found in %s: run `palamedes setup`, or start Palamedes with `palamedes run`", logPath)
	}
	if *print {
		fmt.Println(url)
		return nil
	}
	fmt.Println("Opening", url)
	return platform.OpenBrowser(url)
}

// cmdStop stops the Palamedes that runs hidden in the background. It starts
// again at the next sign-in, or with `palamedes open`.
func cmdStop(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default: per-user application data)")
	_ = fs.Parse(args)
	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	sys := setup.NewSystem()
	if !sys.Running() {
		fmt.Println("Palamedes is not running.")
		return nil
	}
	fmt.Println("Stopping Palamedes…")
	if err := sys.Stop(context.Background(), dir); err != nil {
		return err
	}
	fmt.Println("Stopped. It starts again at the next sign-in, or with `palamedes open`.")
	return nil
}

// cmdUninstall undoes what setup did for this user: it stops Palamedes and
// removes the start at sign-in, the shortcuts, the installed copy and,
// unless asked to keep it, the data.
func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default: per-user application data)")
	keep := fs.Bool("keep-data", false, "keep settings, learned behaviour, findings and evidence")
	yes := fs.Bool("yes", false, "do not ask")
	_ = fs.Parse(args)
	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	sys := setup.NewSystem()
	fmt.Println("This stops Palamedes and removes its start at sign-in, its Start menu entries and\n" + sys.InstallDir())
	if *keep {
		fmt.Println("Your data stays in " + dir)
	} else {
		fmt.Println("and deletes its settings, keys, findings and evidence in\n" + dir)
	}
	if !*yes {
		fmt.Print("\nType yes to continue: ")
		var answer string
		if _, _ = fmt.Scanln(&answer); !strings.EqualFold(strings.TrimSpace(answer), "yes") {
			fmt.Println("Nothing was changed.")
			return nil
		}
	}
	if sys.Running() {
		if err := sys.Stop(context.Background(), dir); err != nil {
			return err
		}
	}
	// Go on when one part fails, and say so at the end: the rest should
	// still be removed.
	problems := sys.RemoveTask()
	left, err := sys.Uninstall()
	problems = errors.Join(problems, err)
	if !*keep {
		gone, err := setup.DeleteData(dir)
		problems = errors.Join(problems, err)
		if !gone {
			fmt.Println("Kept: files in " + dir + " that Palamedes did not create, or that it holds in quarantine.")
		}
	}
	if problems != nil {
		return problems
	}
	fmt.Println("\nPalamedes is removed from this account.")
	if left != "" {
		fmt.Println("You can delete the last file: " + left)
	}
	fmt.Println("If you approved a firewall block and did not undo it, remove it in Terminal (Admin):\n  Remove-NetFirewallRule -DisplayName 'Palamedes-*'")
	fmt.Println("Sysmon is part of Windows and stays on. To turn it off, in Terminal (Admin):\n  sysmon -u\n  Disable-WindowsOptionalFeature -Online -FeatureName Sysmon")
	return nil
}

// cmdSetupAdmin is the elevated half of setup. It is started by setup with
// a UAC prompt, does the administrator steps, writes its report and exits.
func cmdSetupAdmin(args []string) error {
	fs := flag.NewFlagSet("setup-admin", flag.ExitOnError)
	user := fs.String("user", "", "the account to allow to read the Sysmon log (DOMAIN\\name)")
	out := fs.String("out", "", "where to write the report (JSON)")
	_ = fs.Parse(args)
	if *user == "" || *out == "" {
		return errors.New("setup-admin is started by `palamedes setup`; run that instead")
	}
	return setup.RunAdmin(context.Background(), setup.NewSystem(), *user, *out)
}

// ── demo ─────────────────────────────────────────────────────────────────────

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default: a temporary one, removed on exit)")
	addr := fs.String("addr", defaultAddr, "dashboard address (loopback only)")
	mode := fs.String("mode", "execute", "operating mode: observe, assist or execute")
	every := fs.Duration("every", 150*time.Second, "inject a random scenario this often (0 disables)")
	seed := fs.Int64("seed", time.Now().UnixNano(), "simulation seed")
	noOpen := fs.Bool("no-open", false, "do not open the dashboard in a browser")
	_ = fs.Parse(args)

	m, err := action.ParseMode(*mode)
	if err != nil {
		return err
	}
	ln, err := web.Listen(*addr)
	if err != nil {
		return err
	}
	dir := *data
	if dir == "" {
		if dir, err = os.MkdirTemp("", "palamedes-demo-"); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}
	scs, err := scenario.Load(eval.FS, eval.Dir)
	if err != nil {
		return err
	}
	log := logger()
	eng, err := engine.New(engine.Config{DataDir: dir, Mode: m, Executor: action.NewSimulator(), Demo: true, Logger: log})
	if err != nil {
		return err
	}

	// A fresh demo starts with a learned week so novelty means something.
	if eng.Baseline().Status().Observed == 0 {
		trainer := collect.NewSimulator(*seed+1, nil, privacy.EphemeralHasher())
		b := baseline.New()
		for _, e := range trainer.TrainingWeek(time.Now().Add(-7*24*time.Hour - 2*time.Hour)) {
			if e.Kind != event.Health {
				b.Learn(e)
			}
		}
		eng.SetBaseline(b)
		log.Info("demo baseline trained on a simulated week", "behaviours", b.Status().Features)
	}

	sim := collect.NewSimulator(*seed, scs, eng.Hasher)
	for _, e := range sim.Boot(time.Now().Add(-time.Hour)) {
		eng.Graph.Add(e) // the simulated machine has been up for an hour
	}
	sim.AutoInject = *every
	sim.OnDeclare = func(task string) { _ = eng.Declare(task) }
	return serve(eng, []collect.Collector{sim}, sim, ln, !*noOpen, log, "")
}

// serve runs the engine and the dashboard until interrupted.
// serve runs until interrupted, or until stopFile appears (how setup asks a
// hidden copy to stop cleanly; "" for none).
func serve(eng *engine.Engine, sensors []collect.Collector, demo web.Demo, ln net.Listener, open bool, log *slog.Logger, stopFile string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if stopFile != "" {
		_ = os.Remove(stopFile) // a stale request must not stop this run
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if _, err := os.Stat(stopFile); err == nil {
						log.Info("stop requested by setup")
						_ = os.Remove(stopFile)
						stop()
						return
					}
				}
			}
		}()
	}

	srv, err := web.New(eng, ln.Addr().String(), demo, log)
	if err != nil {
		ln.Close()
		return err
	}
	errs := make(chan error, 2)
	go func() { errs <- srv.Serve(ctx, ln) }()
	go func() { errs <- eng.Run(ctx, sensors...) }()

	banner(eng, srv.URL())
	// Started hidden (at sign-in), the banner reaches no one: the log line
	// is how the person finds the link. The log file is in their profile.
	log.Info("dashboard ready", "url", srv.URL())
	if open {
		_ = platform.OpenBrowser(srv.URL())
	}

	first := <-errs
	stop()
	second := <-errs
	if errors.Is(first, context.Canceled) {
		first = nil
	}
	if errors.Is(second, context.Canceled) {
		second = nil
	}
	fmt.Println("\n  Palamedes stopped. Evidence checkpoint written.")
	return errors.Join(first, second)
}

func banner(eng *engine.Engine, url string) {
	st := eng.State()
	kind := "live"
	if st.Demo {
		kind = "demo (simulated user)"
	}
	const width = 61
	line := func(text string) string {
		return "  │  " + text + strings.Repeat(" ", max(0, width-len([]rune(text)))) + "│\n"
	}
	rule := strings.Repeat("─", width+2)
	fmt.Print("\n  ╭" + rule + "╮\n" +
		line("Palamedes "+version.Version+" · intent-aware endpoint layer") +
		line("by "+version.Author) +
		"  ╰" + rule + "╯\n")
	fmt.Printf("    mode       %s\n    running    %s\n    data       %s\n    dashboard  %s\n\n  Press Ctrl+C to stop.\n\n",
		st.Mode, kind, eng.DataDir(), url)
}

// ── eval ─────────────────────────────────────────────────────────────────────

func cmdEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	out := fs.String("out", "eval/results", "directory for results.json and RESULTS.md")
	seed := fs.Int64("seed", 7, "simulation seed for the baseline week")
	_ = fs.Parse(args)

	scs, err := scenario.Load(eval.FS, eval.Dir)
	if err != nil {
		return err
	}
	rep, err := ev.Run(scs, *seed)
	if err != nil {
		return err
	}
	md := rep.Markdown()
	fmt.Println(md)
	if *out != "" {
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
		js, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(filepath.Join(*out, "results.json"), append(js, '\n'), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, "RESULTS.md"), []byte(md), 0o644); err != nil {
			return err
		}
		fmt.Printf("Results written to %s\n", *out)
	}
	for _, r := range rep.Results {
		if !r.Correct {
			return fmt.Errorf("%d scenario(s) were not handled correctly", count(rep.Results))
		}
	}
	return nil
}

func count(rs []ev.Result) int {
	n := 0
	for _, r := range rs {
		if !r.Correct {
			n++
		}
	}
	return n
}

// ── verify, checkpoint, report ───────────────────────────────────────────────

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	data := fs.String("data", "", "data directory")
	cpDir := fs.String("checkpoints", "", "directory of checkpoint-*.json files (default: <data>/checkpoints)")
	pin := fs.String("pubkey", "", "expected base64 Ed25519 public key (optional)")
	_ = fs.Parse(args)

	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	chain, err := evidence.OpenRead(dir) // reads only, so it works while Palamedes runs
	if err != nil {
		return err
	}
	if *cpDir == "" {
		*cpDir = filepath.Join(dir, "checkpoints")
	}
	cps, err := evidence.ReadCheckpoints(*cpDir)
	if err != nil {
		return err
	}
	rep := chain.VerifyAnchored(cps, *pin)
	for i := 0; i < 5 && !rep.OK && rep.Incomplete(); i++ {
		time.Sleep(200 * time.Millisecond) // caught a record while it was being written
		rep = chain.VerifyAnchored(cps, *pin)
	}
	if !rep.OK {
		return fmt.Errorf("evidence chain FAILED at record %d: %s", rep.BrokenAt, rep.Reason)
	}
	fmt.Printf("Evidence chain verified: %d records, %d checkpoint(s) anchored.\nHead %s\n", rep.Records, rep.Anchored, rep.Head)
	return nil
}

func cmdCheckpoint(args []string) error {
	fs := flag.NewFlagSet("checkpoint", flag.ExitOnError)
	data := fs.String("data", "", "data directory")
	out := fs.String("out", "", "write the signed checkpoint here too (for example a USB drive)")
	_ = fs.Parse(args)

	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	chain, err := evidence.Open(dir)
	if errors.Is(err, evidence.ErrInUse) {
		return errors.New("the running Palamedes holds the evidence log: sign a checkpoint on the console's Evidence page, or run `palamedes stop` first")
	}
	if err != nil {
		return err
	}
	defer chain.Close()
	signer, err := evidence.LoadSigner(dir)
	if err != nil {
		return err
	}
	cp, err := chain.Checkpoint(signer, dir)
	if err != nil {
		return err
	}
	if *out != "" {
		name := *out
		if fi, err := os.Stat(name); err == nil && fi.IsDir() {
			name = filepath.Join(name, fmt.Sprintf("checkpoint-%06d.json", cp.Seq))
		}
		if err := evidence.WriteCheckpoint(name, cp); err != nil {
			return err
		}
		fmt.Println("Checkpoint written to", name)
	}
	fmt.Printf("Signed chain head at record %d: %s\nPublic key %s\n", cp.Seq, cp.Head, cp.PublicKey)
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	data := fs.String("data", "", "data directory")
	out := fs.String("out", "", "output file (default: print)")
	_ = fs.Parse(args)

	dir, err := dataDir(*data)
	if err != nil {
		return err
	}
	eng, err := engine.New(engine.Config{DataDir: dir, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if errors.Is(err, evidence.ErrInUse) {
		return errors.New("the running Palamedes holds its data: download the report from the console, or run `palamedes stop` first")
	}
	if err != nil {
		return err
	}
	defer eng.Close()
	md := eng.Report()
	if *out == "" {
		fmt.Print(md)
		return nil
	}
	return os.WriteFile(*out, []byte(md), 0o644)
}

// ── helpers ──────────────────────────────────────────────────────────────────

func dataDir(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, os.MkdirAll(flagValue, 0o700)
	}
	return platform.DataDir()
}

func logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel()}))
}

func logLevel() slog.Level {
	if strings.EqualFold(os.Getenv("PALAMEDES_LOG"), "debug") {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

// maxLogBytes is where --log rotates: the file becomes <name>.1 (one
// generation kept), so a machine that runs for months stays bounded.
const maxLogBytes = 10 << 20

// quietly passes writes on and ignores their failure. Started hidden,
// Palamedes has no stderr to write to; that must not cost the log file.
type quietly struct{ w io.Writer }

func (q quietly) Write(p []byte) (int, error) {
	_, _ = q.w.Write(p)
	return len(p), nil
}

// fileLogger logs to stderr and, when path is set, appends to that file too.
func fileLogger(path string) (*slog.Logger, func(), error) {
	if path == "" {
		return logger(), func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("--log: %w", err)
	}
	h := slog.NewTextHandler(io.MultiWriter(f, quietly{os.Stderr}), &slog.HandlerOptions{Level: logLevel()})
	return slog.New(h), func() { _ = f.Close() }, nil
}
