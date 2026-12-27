package main

import (
	"flag"
	"os"
	"path/filepath"

	"timetracker/internal/config"
	"timetracker/internal/gui"
	"timetracker/internal/platform"
)

func main() {
	bindDefault := config.DefaultBindAddr
	if mgr, err := config.Load(config.DefaultDataDir()); err == nil {
		if b := mgr.Get().BindAddr; b != "" {
			bindDefault = b
		}
	}

	bindAddr := flag.String("bind", bindDefault, "Loopback address of the ScreenLog daemon")
	runAgent := flag.Bool("agent", false, "Silently spawn the background desktop session agent with no console window")
	runStart := flag.Bool("start", false, "Silently start the background portable daemon with no console window")
	dataDir := flag.String("data-dir", "", "Data directory forwarded to timetracker.exe")
	flag.Parse()

	// Silent launcher modes: because screenlog-gui.exe uses the Windows GUI subsystem (-H=windowsgui),
	// launching logon tasks through it guarantees zero black terminal window or flash on boot/restart.
	if *runAgent || *runStart {
		exe, err := os.Executable()
		if err != nil {
			os.Exit(1)
		}
		trackerExe := filepath.Join(filepath.Dir(exe), "timetracker.exe")
		sub := "agent"
		if *runStart {
			sub = "start"
		}
		args := []string{sub}
		if *dataDir != "" {
			args = append(args, "--data-dir", *dataDir)
		}
		if _, err := platform.SpawnHiddenDetached(trackerExe, args...); err != nil {
			os.Exit(1)
		}
		return
	}

	if err := gui.Run(*bindAddr); err != nil {
		os.Exit(1)
	}
}
