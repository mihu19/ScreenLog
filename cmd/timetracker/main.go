package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"timetracker/internal/auth"
	"timetracker/internal/config"
	"timetracker/internal/gui"
	"timetracker/internal/ipc"
	"timetracker/internal/platform"
	"timetracker/internal/storage"
	"timetracker/internal/tracker"
	"timetracker/internal/watchdog"
)

const appVersion = "1.0.0"

func main() {
	if len(os.Args) < 2 && platform.IsWindowsService() {
		if err := runMainService(config.ServiceDataDir()); err != nil {
			os.Exit(1)
		}
		return
	}

	if len(os.Args) < 2 {
		if _, err := config.Load(config.DefaultDataDir()); errors.Is(err, config.ErrNotConfigured) {
			fmt.Println("TimeTracker is not configured yet. Starting first-time Master Password setup...")
			if err := cmdSetup(nil); err != nil {
				fmt.Fprintf(os.Stderr, "Setup failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
		printUsage()
		return
	}

	sub := os.Args[1]
	args := os.Args[2:]
	var err error

	switch sub {
	case "setup":
		err = cmdSetup(args)
	case "start":
		err = cmdStart(args)
	case "daemon":
		err = cmdDaemon(args)
	case "agent":
		err = cmdAgent(args)
	case "watchdog":
		err = cmdWatchdog(args)
	case "service":
		err = cmdService(args)
	case "status":
		err = cmdStatus(args)
	case "gui":
		err = cmdGUI(args)
	case "report":
		err = cmdReport(args)
	case "export":
		err = cmdExport(args)
	case "pause":
		err = cmdControl("pause", args)
	case "resume":
		err = cmdControl("resume", args)
	case "stop":
		err = cmdStop(args)
	case "passwd":
		err = cmdPasswd(args)
	case "verify-password":
		err = cmdVerifyPassword(args)
	case "install-service":
		err = cmdInstallService(args)
	case "uninstall-service":
		err = cmdUninstallService(args)
	case "version", "--version", "-v":
		fmt.Printf("timetracker %s\n", appVersion)
		return
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`TimeTracker v%s — Standalone Tamper-Resistant Activity & Browser Tracker (No Extensions)

Usage:
  timetracker <command> [flags]

Setup & Lifecycle:
  setup               First-launch Master Password setup & database initialization
  start               Start tracker + paired watchdog in the background
  stop                Stop tracker + watchdog (Master Password required)
  pause / resume      Pause or resume tracking (Master Password required)
  passwd              Rotate the Master Password
  install-service     Register LocalSystem Windows Services + NTFS ACL hardening (Admin)
  uninstall-service   Stop & remove Windows Services (Master Password + Admin required)

Inspection & Export:
  gui                 Open the local Windows Explorer-style desktop GUI
  status              Show live daemon, watchdog, native browser UIA, and DB status
  report              Print daily summary, app usage, browser history, or tamper log
  export              Export logs as CSV or JSON (activity, browser, tamper, all)

Internal / Background Modes:
  daemon              Run core tracker daemon (direct or Windows Service)
  agent               Run interactive user-session hook & Windows UIA helper
  watchdog            Run paired self-healing watchdog
  verify-password     Verify Master Password (exit 0 if valid; used by uninstaller)

Desktop App:
  Open ScreenLog directly from the pinned Desktop shortcut (no browser UI)
`, appVersion)
}

func promptPassword(prompt string) (string, error) {
	if pw := os.Getenv("TIMETRACKER_MASTER_PASSWORD"); pw != "" {
		return pw, nil
	}
	return promptPasswordInteractive(prompt)
}

func promptPasswordInteractive(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func requireMasterPassword(cfgMgr *config.Manager) (string, error) {
	cfg := cfgMgr.Get()
	st, dbErr := storage.Open(cfg.DBPath)
	if dbErr == nil {
		defer st.Close()
	}
	var limiter *auth.RateLimiter
	if dbErr == nil {
		limiter = auth.NewPersistentRateLimiter(st)
	} else {
		limiter = auth.NewRateLimiter()
	}
	if err := limiter.Check(); err != nil {
		return "", err
	}

	pw, err := promptPassword("Enter Master Password: ")
	if err != nil {
		return "", err
	}
	ok, err := limiter.Verify(func() (bool, error) {
		return auth.VerifyPassword(pw, cfgMgr.Get().MasterPasswordHash)
	})
	if err != nil {
		return "", err
	}
	if !ok {
		if dbErr == nil {
			_ = st.LogTamperEvent("AUTH_FAILURE", "warning", "Failed master password attempt via CLI")
		}
		return "", errors.New("incorrect master password")
	}
	return pw, nil
}

func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Directory for protected config and SQLite database")
	bindAddr := fs.String("bind", config.DefaultBindAddr, "Loopback address for local IPC and dashboard")
	idleSec := fs.Int("idle-seconds", config.DefaultIdleThresholdSec, "Idle detection threshold in seconds")
	force := fs.Bool("force", false, "Overwrite existing configuration (requires current password if present)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if existing, err := config.Load(*dataDir); err == nil {
		if !*force {
			return fmt.Errorf("already configured at %s (use --force to reconfigure)", config.ConfigPath(*dataDir))
		}
		if _, err := requireMasterPassword(existing); err != nil {
			return err
		}
	}

	pw1, err := promptPassword("Create Master Password (min 8 chars): ")
	if err != nil {
		return err
	}
	if len(pw1) < auth.MinPasswordLength {
		return auth.ErrPasswordTooShort
	}
	if os.Getenv("TIMETRACKER_MASTER_PASSWORD") == "" {
		pw2, err := promptPassword("Confirm Master Password: ")
		if err != nil {
			return err
		}
		if pw1 != pw2 {
			return errors.New("passwords do not match")
		}
	}

	if err := config.ValidateLoopbackBindAddr(*bindAddr); err != nil {
		return err
	}

	hash, err := auth.HashPassword(pw1)
	if err != nil {
		return err
	}
	intSec, err := auth.GenerateRandomHex(32)
	if err != nil {
		return err
	}
	shutKey, err := auth.GenerateRandomHex(32)
	if err != nil {
		return err
	}

	cfg := config.DefaultConfig(*dataDir)
	cfg.MasterPasswordHash = hash
	cfg.InternalSecret = intSec
	cfg.ShutdownSigningKey = shutKey
	cfg.BindAddr = *bindAddr
	cfg.IdleThresholdSeconds = *idleSec

	if _, err := config.SaveNew(cfg); err != nil {
		return err
	}

	st, err := storage.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("initialize database: %w", err)
	}
	_ = st.LogTamperEvent("SETUP_COMPLETE", "info", "TimeTracker initialized with Argon2id master password (standalone native mode)")
	_ = st.Close()

	fmt.Printf("Setup complete!\n")
	fmt.Printf("  Config:    %s\n", config.ConfigPath(cfg.DataDir))
	fmt.Printf("  Database:  %s\n", cfg.DBPath)
	fmt.Printf("  Local IPC: %s (desktop GUI only)\n", cfg.BindAddr)
	return nil
}

func cmdStart(args []string) error {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	cfg := cfgMgr.Get()
	watchdog.ClearShutdownAuth(cfg.DataDir)

	if cfg.ServiceMode {
		if err := platform.StartWindowsService(config.MainServiceName); err != nil {
			return fmt.Errorf("start %s: %w", config.MainServiceName, err)
		}
		_ = platform.StartWindowsService(config.WatchdogServiceName)
		fmt.Printf("Started Windows services (%s & %s). Open the ScreenLog shortcut on your Desktop.\n",
			config.MainServiceName, config.WatchdogServiceName)
		return nil
	}

	client := ipc.NewClient(cfg.BindAddr, cfg.InternalSecret)
	if client.Healthy() {
		fmt.Println("ScreenLog daemon is already running. Open the ScreenLog shortcut on your Desktop.")
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	pid, err := platform.SpawnHiddenDetached(exe, "daemon", "--data-dir", cfg.DataDir)
	if err != nil {
		return fmt.Errorf("spawn daemon: %w", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if client.Healthy() {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	fmt.Printf("ScreenLog started (daemon pid=%d, paired watchdog active).\nOpen the ScreenLog shortcut on your Desktop.\n", pid)
	return nil
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	fromWatchdog := fs.Bool("from-watchdog", false, "Indicates daemon was respawned by watchdog")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if platform.IsWindowsService() {
		return runMainService(*dataDir)
	}
	platform.HideOwnConsoleWindow()
	return runDaemonCore(context.Background(), *dataDir, false, *fromWatchdog, nil)
}

func cmdService(args []string) error {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.ServiceDataDir(), "Data directory")
	role := fs.String("role", "main", "Service role: main or watchdog")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *role == "watchdog" {
		return runWatchdogService(*dataDir)
	}
	return runMainService(*dataDir)
}

func runMainService(dataDir string) error {
	cfgMgr, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	canStop := func() bool {
		c := cfgMgr.Get()
		return watchdog.HasValidShutdownAuth(c.DataDir, c.EffectiveShutdownKey())
	}
	powerCh := make(chan platform.PowerEvent, 16)
	onPower := func(ev platform.PowerEvent) {
		select {
		case powerCh <- ev:
		default:
		}
	}
	return platform.RunAsWindowsServiceWithEvents(config.MainServiceName, func(ctx context.Context) error {
		return runDaemonCore(ctx, dataDir, true, false, powerCh)
	}, canStop, onPower)
}

func runWatchdogService(dataDir string) error {
	cfgMgr, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	canStop := func() bool {
		c := cfgMgr.Get()
		return watchdog.HasValidShutdownAuth(c.DataDir, c.EffectiveShutdownKey())
	}
	return platform.RunAsWindowsService(config.WatchdogServiceName, func(ctx context.Context) error {
		_ = platform.HardenCurrentProcessDACL()
		return watchdog.RunServiceWatchdog(ctx, cfgMgr)
	}, canStop)
}

func runDaemonCore(parentCtx context.Context, dataDir string, asService bool, fromWatchdog bool, scmPowerCh <-chan platform.PowerEvent) error {
	cfgMgr, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	// Ensure upgraded configs automatically get a dedicated ShutdownSigningKey separate from agent InternalSecret.
	if cfgMgr.Get().ShutdownSigningKey == "" {
		if shutKey, kErr := auth.GenerateRandomHex(32); kErr == nil {
			_ = cfgMgr.Update(func(c *config.Config) error {
				if c.ShutdownSigningKey == "" {
					c.ShutdownSigningKey = shutKey
				}
				return nil
			})
		}
	}
	cfg := cfgMgr.Get()

	if !fromWatchdog {
		watchdog.ClearShutdownAuth(cfg.DataDir)
	}
	_ = platform.HardenCurrentProcessDACL()

	store, err := storage.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer store.Close()

	_, _ = store.RecoverUnclosedSessions()

	var browserUIA platform.BrowserTabExtractor
	if !asService {
		browserUIA = platform.NewBrowserTabExtractor()
		defer browserUIA.Close()
	}

	engine := tracker.NewEngine(store, cfgMgr, browserUIA)
	defer engine.Shutdown()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	if scmPowerCh != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-scmPowerCh:
					engine.HandlePowerEvent(ev)
				}
			}
		}()
	}

	go engine.StartRetentionLoop(ctx)

	srv := ipc.NewServer(cfgMgr, store, engine, cancel)
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.Start(ctx)
	}()

	exe, _ := os.Executable()
	if exe != "" {
		// Write non-sensitive read-only agent.json alongside timetracker.exe (never includes ShutdownSigningKey).
		_ = config.WriteAgentConfig(filepath.Dir(exe), cfg)
	}
	go startShortcutGuard(ctx, cfgMgr, store, exe, asService)

	if asService {
		go watchdog.SupervisePeerServiceAndAgent(ctx, cfgMgr, store, exe, engine.LastAgentHeartbeat)
	} else {
		go watchdog.SuperviseWatchdogFromDaemon(ctx, cfgMgr, store, exe)

		monitor := platform.NewActivityMonitor(time.Duration(cfg.PollIntervalMs) * time.Millisecond)
		go func() {
			_ = monitor.Start(ctx, func(win platform.WindowSnapshot) {
				idleDur, _ := monitor.IdleDuration()
				engine.HandleSnapshot(tracker.AgentSnapshot{
					Window:      win,
					IdleSeconds: int64(idleDur.Seconds()),
				})
			}, func(pev platform.PowerEvent) {
				engine.HandlePowerEvent(pev)
			})
		}()

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			for range sigCh {
				c := cfgMgr.Get()
				if watchdog.HasValidShutdownAuth(c.DataDir, c.EffectiveShutdownKey()) {
					cancel()
					return
				}
				_ = store.LogTamperEvent("UNAUTHORIZED_STOP_ATTEMPT", "warning",
					"Daemon received termination signal without master password authorization; ignoring")
			}
		}()
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-srvErrCh:
		return err
	}
}

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	bindFlag := fs.String("bind", "", "Loopback daemon address")
	pollFlag := fs.Int("poll-ms", 0, "Polling interval in milliseconds")
	managed := fs.Bool("managed", false, "Launched & single-instance managed directly by TimeTrackerSvc")
	if err := fs.Parse(args); err != nil {
		return err
	}
	platform.HideOwnConsoleWindow()

	// Unmanaged logon-task fallback uses a single-instance mutex; service-managed agents
	// are tracked directly by process handle inside TimeTrackerSvc (immune to mutex squatting).
	if !*managed {
		releaseMutex, ok := platform.AcquireSingleInstanceMutex(`Local\ScreenLogSessionAgent`)
		if !ok {
			return nil
		}
		if releaseMutex != nil {
			defer releaseMutex()
		}
	}

	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	agentCfg, err := config.LoadAgentConfig(exeDir, *dataDir)
	if err != nil {
		return err
	}
	if *bindFlag != "" && config.ValidateLoopbackBindAddr(*bindFlag) == nil {
		agentCfg.BindAddr = *bindFlag
	}
	if *pollFlag >= 500 && *pollFlag <= 5000 {
		agentCfg.PollIntervalMs = *pollFlag
	}
	if config.ValidateLoopbackBindAddr(agentCfg.BindAddr) != nil {
		agentCfg.BindAddr = config.DefaultBindAddr
	}
	if agentCfg.PollIntervalMs < 500 {
		agentCfg.PollIntervalMs = config.DefaultPollIntervalMs
	}

	_ = platform.HardenCurrentProcessDACL()

	client := ipc.NewClient(agentCfg.BindAddr, agentCfg.InternalSecret)
	monitor := platform.NewActivityMonitor(time.Duration(agentCfg.PollIntervalMs) * time.Millisecond)
	uia := platform.NewBrowserTabExtractor()
	defer uia.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Only stop when the daemon itself reports an authorized shutdown via /api/v1/health
	// (never inspect user-writable TIMETRACKER_DATA_DIR for .shutdown_auth).
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if client.IsStopping() {
					cancel()
					return
				}
			}
		}
	}()

	var lastUIA time.Time
	var lastUIAHwnd uintptr
	var lastUIATitle string
	var cachedURL, cachedTitle string

	return monitor.Start(ctx, func(win platform.WindowSnapshot) {
		idleDur, _ := monitor.IdleDuration()
		snap := tracker.AgentSnapshot{
			Window:      win,
			IdleSeconds: int64(idleDur.Seconds()),
		}
		// Extract browser URL & title natively via Windows UI Automation inside the active desktop session.
		if win.IsBrowser && win.WindowHandle != 0 {
			if win.WindowHandle != lastUIAHwnd || win.WindowTitle != lastUIATitle || time.Since(lastUIA) >= 2*time.Second {
				if info, err := uia.Extract(win.WindowHandle, win.ProcessName, win.WindowTitle); err == nil {
					cachedURL = info.URL
					cachedTitle = info.PageTitle
					snap.Window.IsIncognito = snap.Window.IsIncognito || info.IsIncognito
				}
				lastUIA = time.Now()
				lastUIAHwnd = win.WindowHandle
				lastUIATitle = win.WindowTitle
			}
			snap.BrowserURL = cachedURL
			snap.BrowserTitle = cachedTitle
		}
		_ = client.SendAgentSnapshot(snap)
	}, func(pev platform.PowerEvent) {
		_ = client.SendAgentPower(pev)
	})
}

func cmdWatchdog(args []string) error {
	fs := flag.NewFlagSet("watchdog", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if platform.IsWindowsService() {
		return runWatchdogService(*dataDir)
	}
	platform.HideOwnConsoleWindow()

	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	_ = platform.HardenCurrentProcessDACL()
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		for range sigCh {
			c := cfgMgr.Get()
			if watchdog.HasValidShutdownAuth(c.DataDir, c.EffectiveShutdownKey()) {
				cancel()
				return
			}
		}
	}()

	return watchdog.RunStandaloneWatchdog(ctx, cfgMgr, exe)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	pw, err := requireMasterPassword(cfgMgr)
	if err != nil {
		return err
	}
	cfg := cfgMgr.Get()
	client := ipc.NewClient(cfg.BindAddr, cfg.InternalSecret)
	st, err := client.GetStatus(pw)
	if err != nil {
		fmt.Printf("Daemon is NOT reachable at http://%s (%v)\n", cfg.BindAddr, err)
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(st)
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	days := fs.Int("days", 7, "Number of days to summarize (1-30)")
	view := fs.String("view", "summary", "Report view: summary, apps, browser, tamper")
	search := fs.String("search", "", "Optional search filter for browser history")
	limit := fs.Int("limit", 50, "Max rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	if _, err := requireMasterPassword(cfgMgr); err != nil {
		return err
	}

	st, err := storage.Open(cfgMgr.Get().DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	now := time.Now().UTC()
	from := now.AddDate(0, 0, -*days)
	tzLabel := storage.DisplayZoneLabel(time.Now())

	switch *view {
	case "summary":
		rows, err := st.GetDailySummaries(*days)
		if err != nil {
			return err
		}
		fmt.Printf("%-16s %-10s %-10s %-22s %-8s %-6s\n", "DATE ("+tzLabel+")", "ACTIVE", "IDLE", "TOP APP", "TABS", "ALERTS")
		fmt.Println(strings.Repeat("-", 78))
		for _, r := range rows {
			fmt.Printf("%-16s %-10s %-10s %-22s %-8d %-6d\n",
				r.Date, fmtDur(r.ActiveSeconds), fmtDur(r.IdleSeconds), trunc(r.TopProcess, 20), r.BrowserEvents, r.TamperEventCnt)
		}
	case "apps":
		rows, err := st.GetAppUsageTotals(from, now.Add(time.Minute), *limit)
		if err != nil {
			return err
		}
		fmt.Printf("%-24s %-10s %-8s %-6s %-22s %s\n", "APPLICATION", "ACTIVE", "SHARE", "SESS", "LAST USED ("+tzLabel+")", "RECENT WINDOW")
		fmt.Println(strings.Repeat("-", 107))
		for _, r := range rows {
			name := r.AppName
			if name == "" {
				name = r.ProcessName
			}
			fmt.Printf("%-24s %-10s %6.1f%%  %-6d %-22s %s\n",
				trunc(name, 23), fmtDur(r.TotalSeconds), r.Percentage, r.SessionCount, storage.FormatDisplayTime(r.LastUsed), trunc(r.LastWindowTitle, 36))
		}
	case "browser":
		rows, err := st.GetBrowserHistory(from, now.Add(time.Minute), *search, "", *limit, 0)
		if err != nil {
			return err
		}
		fmt.Printf("%-19s %-8s %-11s %-28s %s\n", "TIME ("+tzLabel+")", "BROWSER", "SOURCE", "TITLE", "URL")
		fmt.Println(strings.Repeat("-", 102))
		for _, r := range rows {
			fmt.Printf("%-19s %-8s %-11s %-28s %s\n",
				storage.FormatDisplayTime(r.Timestamp), r.Browser, r.Source, trunc(r.PageTitle, 26), trunc(r.URL, 48))
		}
	case "tamper":
		rows, err := st.GetTamperEvents(*limit)
		if err != nil {
			return err
		}
		fmt.Printf("%-19s %-9s %-24s %s\n", "TIME ("+tzLabel+")", "SEVERITY", "EVENT", "DETAILS")
		fmt.Println(strings.Repeat("-", 96))
		for _, r := range rows {
			fmt.Printf("%-19s %-9s %-24s %s\n", storage.FormatDisplayTime(r.Timestamp), r.Severity, r.EventType, r.Details)
		}
	default:
		return fmt.Errorf("unknown view %q (use summary, apps, browser, tamper)", *view)
	}
	return nil
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	format := fs.String("format", "csv", "Export format: csv or json")
	kind := fs.String("kind", "activity", "Dataset: activity, browser, tamper, or all (json only)")
	days := fs.Int("days", 30, "Number of days to export (1-30)")
	outPath := fs.String("out", "", "Output file path (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	if _, err := requireMasterPassword(cfgMgr); err != nil {
		return err
	}

	st, err := storage.Open(cfgMgr.Get().DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	w := os.Stdout
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	now := time.Now().UTC()
	from := now.AddDate(0, 0, -*days)

	if strings.EqualFold(*format, "json") {
		return st.ExportJSON(w, *kind, from, now.Add(time.Minute))
	}
	return st.ExportCSV(w, *kind, from, now.Add(time.Minute))
}

func cmdControl(action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	pw, err := requireMasterPassword(cfgMgr)
	if err != nil {
		return err
	}
	cfg := cfgMgr.Get()
	client := ipc.NewClient(cfg.BindAddr, cfg.InternalSecret)
	if err := client.ControlAction(action, pw); err != nil {
		return err
	}
	fmt.Printf("Action %q succeeded.\n", action)
	return nil
}

func cmdStop(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	pw, err := requireMasterPassword(cfgMgr)
	if err != nil {
		return err
	}
	cfg := cfgMgr.Get()

	if err := watchdog.WriteShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey(), "cli_stop"); err != nil {
		return err
	}

	client := ipc.NewClient(cfg.BindAddr, cfg.InternalSecret)
	_ = client.ControlAction("stop", pw)

	fmt.Println("Authorized shutdown signal delivered. Tracker and watchdog are stopping cleanly.")
	return nil
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	curPW, err := requireMasterPassword(cfgMgr)
	if err != nil {
		return err
	}
	newPW1, err := promptPasswordInteractive("Enter NEW Master Password (min 8 chars): ")
	if err != nil {
		return err
	}
	newPW2, err := promptPasswordInteractive("Confirm NEW Master Password: ")
	if err != nil {
		return err
	}
	if newPW1 != newPW2 {
		return errors.New("passwords do not match")
	}

	// If the daemon is running, rotate via IPC so its in-memory config updates immediately.
	cfg := cfgMgr.Get()
	client := ipc.NewClient(cfg.BindAddr, cfg.InternalSecret)
	if client.Healthy() {
		if err := client.RotatePassword(curPW, newPW1); err == nil {
			fmt.Println("Master password updated successfully.")
			return nil
		}
	}

	newHash, err := auth.HashPassword(newPW1)
	if err != nil {
		return err
	}
	if err := cfgMgr.Update(func(c *config.Config) error {
		c.MasterPasswordHash = newHash
		return nil
	}); err != nil {
		return err
	}
	if st, err := storage.Open(cfgMgr.Get().DBPath); err == nil {
		_ = st.LogTamperEvent("PASSWORD_CHANGED", "info", "Master password rotated via CLI")
		_ = st.Close()
	}
	fmt.Println("Master password updated successfully.")
	return nil
}

func cmdVerifyPassword(args []string) error {
	fs := flag.NewFlagSet("verify-password", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	if _, err := requireMasterPassword(cfgMgr); err != nil {
		return err
	}
	fmt.Println("OK")
	return nil
}

func cmdInstallService(args []string) error {
	fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.ServiceDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !platform.IsElevated() {
		return errors.New("Administrator privileges are required to install Windows Services")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.Abs(exe)

	// Verify the binary resides in an admin-only Program Files directory (blocks LocalSystem LPE).
	if err := platform.VerifyAdminOnlyInstallDir(exe); err != nil {
		return fmt.Errorf("install directory security check failed: %w", err)
	}

	// Harden DataDir ownership & ACLs BEFORE modifying config.json and fail closed on error.
	if err := platform.LockDataDirACLs(*dataDir); err != nil {
		return fmt.Errorf("failed to harden data directory ACLs: %w", err)
	}

	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}

	if err := cfgMgr.Update(func(c *config.Config) error {
		c.ServiceMode = true
		if c.ShutdownSigningKey == "" {
			if k, kErr := auth.GenerateRandomHex(32); kErr == nil {
				c.ShutdownSigningKey = k
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if err := platform.InstallWindowsService(
		config.MainServiceName,
		"TimeTracker Activity Service",
		"Tamper-resistant local computer activity and native browser tab tracker.",
		exe, "service", "--role", "main", "--data-dir", *dataDir,
	); err != nil {
		return err
	}

	if err := platform.InstallWindowsService(
		config.WatchdogServiceName,
		"TimeTracker Watchdog Service",
		"Paired self-healing watchdog protecting TimeTrackerSvc.",
		exe, "service", "--role", "watchdog", "--data-dir", *dataDir,
	); err != nil {
		return err
	}

	watchdog.ClearShutdownAuth(*dataDir)
	if err := platform.StartWindowsService(config.MainServiceName); err != nil {
		return fmt.Errorf("start main service: %w", err)
	}
	if err := platform.StartWindowsService(config.WatchdogServiceName); err != nil {
		return fmt.Errorf("start watchdog service: %w", err)
	}

	fmt.Printf("Installed and started %s and %s (LocalSystem, Automatic).\n",
		config.MainServiceName, config.WatchdogServiceName)
	return nil
}

func cmdUninstallService(args []string) error {
	fs := flag.NewFlagSet("uninstall-service", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !platform.IsElevated() {
		return errors.New("Administrator privileges are required to remove Windows Services")
	}
	cfgMgr, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	if _, err := requireMasterPassword(cfgMgr); err != nil {
		return err
	}
	cfg := cfgMgr.Get()

	if err := watchdog.WriteShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey(), "uninstall"); err != nil {
		return err
	}
	if err := platform.StopAndRemoveWindowsService(config.WatchdogServiceName); err != nil {
		fmt.Fprintf(os.Stderr, "Warning removing watchdog service: %v\n", err)
	}
	if err := platform.StopAndRemoveWindowsService(config.MainServiceName); err != nil {
		fmt.Fprintf(os.Stderr, "Warning removing main service: %v\n", err)
	}
	_ = platform.RemoveProtectedDesktopShortcut(platform.DesktopShortcutPath(true))
	fmt.Println("Windows services stopped and removed.")
	return nil
}

func cmdGUI(args []string) error {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "Data directory")
	bindOverride := fs.String("bind", "", "Override loopback bind address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bindAddr := *bindOverride
	if bindAddr == "" {
		if cfgMgr, err := config.Load(*dataDir); err == nil {
			bindAddr = cfgMgr.Get().BindAddr
		} else {
			bindAddr = config.DefaultBindAddr
		}
	}
	if exe, err := os.Executable(); err == nil {
		guiExe := filepath.Join(filepath.Dir(exe), "screenlog-gui.exe")
		if _, err := os.Stat(guiExe); err == nil {
			_, err := platform.SpawnHiddenDetached(guiExe, "--bind", bindAddr)
			return err
		}
	}
	return gui.Run(bindAddr)
}

func startShortcutGuard(ctx context.Context, cfgMgr *config.Manager, store *storage.Store, exe string, serviceMode bool) {
	shortcutPath := platform.DesktopShortcutPath(serviceMode)
	if shortcutPath == "" || exe == "" {
		return
	}

	resolveTarget := func() (string, string) {
		cfg := cfgMgr.Get()
		bind := cfg.BindAddr
		if bind == "" {
			bind = config.DefaultBindAddr
		}
		guiExe := filepath.Join(filepath.Dir(exe), "screenlog-gui.exe")
		if _, err := os.Stat(guiExe); err == nil {
			return guiExe, fmt.Sprintf("--bind %s", bind)
		}
		return exe, fmt.Sprintf("gui --bind %s", bind)
	}

	// Ensure shortcut exists immediately on startup (initial creation is not a tamper alert).
	target, targetArgs := resolveTarget()
	_, _ = platform.EnsureProtectedDesktopShortcut(
		shortcutPath, target, targetArgs, "ScreenLog - Local Activity Monitor", serviceMode,
	)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c := cfgMgr.Get()
			if watchdog.HasValidShutdownAuth(c.DataDir, c.EffectiveShutdownKey()) {
				return
			}
			target, targetArgs = resolveTarget()
			restored, err := platform.EnsureProtectedDesktopShortcut(
				shortcutPath, target, targetArgs, "ScreenLog - Local Activity Monitor", serviceMode,
			)
			if err == nil && restored {
				_ = store.LogTamperEvent(
					"SHORTCUT_RESTORED",
					"warning",
					fmt.Sprintf("Protected Desktop shortcut (%s) was removed or altered and automatically restored", shortcutPath),
				)
			}
		}
	}
}

func fmtDur(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}
