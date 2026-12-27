package main

import (
	"flag"
	"os"

	"timetracker/internal/config"
	"timetracker/internal/gui"
)

func main() {
	bindDefault := config.DefaultBindAddr
	if mgr, err := config.Load(config.DefaultDataDir()); err == nil {
		if b := mgr.Get().BindAddr; b != "" {
			bindDefault = b
		}
	}

	bindAddr := flag.String("bind", bindDefault, "Loopback address of the ScreenLog daemon")
	flag.Parse()

	if err := gui.Run(*bindAddr); err != nil {
		os.Exit(1)
	}
}
