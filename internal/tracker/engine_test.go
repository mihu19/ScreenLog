package tracker

import (
	"path/filepath"
	"testing"
	"time"

	"timetracker/internal/auth"
	"timetracker/internal/config"
	"timetracker/internal/platform"
	"timetracker/internal/storage"
)

type mockBrowserUIA struct {
	res platform.BrowserTabInfo
}

func (m *mockBrowserUIA) Extract(_ uintptr, _, _ string) (platform.BrowserTabInfo, error) {
	return m.res, nil
}
func (m *mockBrowserUIA) Close() {}

func TestEngineConsolidationIdleAndNativeBrowserUIA(t *testing.T) {
	dir := t.TempDir()
	hash, _ := auth.HashPassword("StrongPass123!")
	cfg := config.DefaultConfig(dir)
	cfg.MasterPasswordHash = hash
	cfg.IdleThresholdSeconds = 180
	cfgMgr, err := config.SaveNew(cfg)
	if err != nil {
		t.Fatalf("SaveNew failed: %v", err)
	}

	st, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer st.Close()

	uia := &mockBrowserUIA{
		res: platform.BrowserTabInfo{
			URL:       "https://docs.example.com/guide",
			PageTitle: "Guide",
			Browser:   "chrome",
		},
	}
	eng := NewEngine(st, cfgMgr, uia)

	t0 := time.Now().UTC().Add(-10 * time.Minute)

	// 1. Multiple identical foreground polls consolidate into ONE session row.
	for i := 0; i < 5; i++ {
		eng.HandleSnapshot(AgentSnapshot{
			Window: platform.WindowSnapshot{
				Timestamp:   t0.Add(time.Duration(i*2) * time.Second),
				ProcessName: "Code.exe",
				WindowTitle: "main.go - TimeTracker",
				Source:      "win_poll",
			},
			IdleSeconds: 0,
		})
	}

	// 2. Switch to Chrome -> native Windows UIA extracts URL & page title automatically.
	t1 := t0.Add(30 * time.Second)
	eng.HandleSnapshot(AgentSnapshot{
		Window: platform.WindowSnapshot{
			Timestamp:     t1,
			WindowHandle:  12345,
			ProcessName:   "chrome.exe",
			WindowTitle:   "Guide - Google Chrome",
			IsBrowser:     true,
			BrowserFamily: "chrome",
			Source:        "win_hook",
		},
		IdleSeconds: 0,
	})

	// 3. Go IDLE for 190 seconds -> closes Chrome session and opens IDLE session.
	t2 := t1.Add(220 * time.Second)
	eng.HandleSnapshot(AgentSnapshot{
		Window: platform.WindowSnapshot{
			Timestamp:   t2,
			ProcessName: "chrome.exe",
			WindowTitle: "Guide - Google Chrome",
			IsBrowser:   true,
		},
		IdleSeconds: 190,
	})
	eng.Shutdown()

	sessions, err := st.GetActivitySessions(t0.Add(-time.Hour), time.Now().UTC().Add(time.Hour), 50)
	if err != nil {
		t.Fatalf("GetActivitySessions: %v", err)
	}
	if len(sessions) != 3 {
		t.Fatalf("expected 3 consolidated sessions (Code.exe, chrome.exe, IDLE), got %d: %+v", len(sessions), sessions)
	}

	bEvents, err := st.GetBrowserHistory(t0.Add(-time.Hour), time.Now().UTC().Add(time.Hour), "", "", 20, 0)
	if err != nil || len(bEvents) != 1 {
		t.Fatalf("expected 1 native UIA browser event, got %d err=%v", len(bEvents), err)
	}
	if bEvents[0].Source != "uia_native" || bEvents[0].URL != "https://docs.example.com/guide" || bEvents[0].Domain != "docs.example.com" {
		t.Fatalf("unexpected native browser event: %+v", bEvents[0])
	}
}

func TestConfigPathResolution(t *testing.T) {
	p := config.ConfigPath(filepath.Join("C:", "ProgramData", "TimeTracker"))
	if filepath.Base(p) != "config.json" {
		t.Fatalf("unexpected config path: %s", p)
	}
}

func TestSelfGUIPathExclusionAndSuspendAutoRecovery(t *testing.T) {
	dir := t.TempDir()
	hash, _ := auth.HashPassword("StrongPass123!")
	cfg := config.DefaultConfig(dir)
	cfg.MasterPasswordHash = hash
	cfgMgr, err := config.SaveNew(cfg)
	if err != nil {
		t.Fatalf("SaveNew: %v", err)
	}
	st, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	realGUI := `C:\Program Files\TimeTracker\screenlog-gui.exe`
	st.SetSelfGUIPath(realGUI)
	eng := NewEngine(st, cfgMgr, nil)
	eng.SetSelfGUIPath(realGUI)

	now := time.Now().UTC()

	// 1. Genuine installed screenlog-gui.exe must be excluded.
	eng.HandleSnapshot(AgentSnapshot{
		Window: platform.WindowSnapshot{
			Timestamp:      now.Add(-20 * time.Second),
			ProcessName:    "screenlog-gui.exe",
			ExecutablePath: realGUI,
			WindowTitle:    "ScreenLog",
		},
		IdleSeconds: 0,
	})

	// 2. Spoofed binary renamed to screenlog-gui.exe in Downloads MUST be tracked.
	eng.HandleSnapshot(AgentSnapshot{
		Window: platform.WindowSnapshot{
			Timestamp:      now.Add(-10 * time.Second),
			ProcessName:    "screenlog-gui.exe",
			ExecutablePath: `C:\Users\Alex\Downloads\screenlog-gui.exe`,
			WindowTitle:    "Secret Game",
		},
		IdleSeconds: 0,
	})

	// 3. Spoofed PowerSuspend must auto-clear on active user input (IdleSeconds < 5).
	eng.HandlePowerEvent(platform.PowerEvent{Timestamp: now.Add(-5 * time.Second), Type: platform.PowerSuspend})
	eng.HandleSnapshot(AgentSnapshot{
		Window: platform.WindowSnapshot{
			Timestamp:      now,
			ProcessName:    "Code.exe",
			ExecutablePath: `C:\Program Files\VSCode\Code.exe`,
			WindowTitle:    "main.go",
		},
		IdleSeconds: 1,
	})
	eng.Shutdown()

	sessions, err := st.GetActivitySessions(now.Add(-time.Hour), now.Add(time.Hour), 50)
	if err != nil {
		t.Fatalf("GetActivitySessions: %v", err)
	}
	foundSpoofed := false
	foundCode := false
	for _, s := range sessions {
		if s.ExecutablePath == realGUI {
			t.Fatalf("genuine screenlog-gui.exe should not be recorded: %+v", s)
		}
		if s.ExecutablePath == `C:\Users\Alex\Downloads\screenlog-gui.exe` {
			foundSpoofed = true
		}
		if s.ProcessName == "Code.exe" {
			foundCode = true
		}
	}
	if !foundSpoofed {
		t.Fatalf("expected renamed rogue screenlog-gui.exe to be tracked, got %+v", sessions)
	}
	if !foundCode {
		t.Fatalf("expected active input to auto-clear spoofed suspension and record Code.exe")
	}
}
