package tracker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"timetracker/internal/config"
	"timetracker/internal/platform"
	"timetracker/internal/storage"
)

// AgentSnapshot is reported by the interactive user-session agent (or generated locally in standalone mode).
type AgentSnapshot struct {
	Window       platform.WindowSnapshot `json:"window"`
	IdleSeconds  int64                   `json:"idle_seconds"`
	BrowserURL   string                  `json:"browser_url,omitempty"`
	BrowserTitle string                  `json:"browser_title,omitempty"`
}

type activeSessionState struct {
	id             int64
	startTime      time.Time
	lastSeen       time.Time
	lastCheckpoint time.Time
	processName    string
	appName        string
	execPath       string
	windowTitle    string
	url            string
	domain         string
	isIdle         bool
	isIncognito    bool
	source         string
	monitorID      string
}

type EngineStatus struct {
	StartedAt          string `json:"started_at"`
	UptimeSeconds      int64  `json:"uptime_seconds"`
	Paused             bool   `json:"paused"`
	Suspended          bool   `json:"suspended"`
	CurrentProcess     string `json:"current_process"`
	CurrentApp         string `json:"current_app,omitempty"`
	CurrentTitle       string `json:"current_title"`
	CurrentURL         string `json:"current_url"`
	IsIdle             bool   `json:"is_idle"`
	LastAgentHeartbeat string `json:"last_agent_heartbeat"`
	BrowserTracking    string `json:"browser_tracking"`
}

// Engine consolidates foreground windows, idle periods, power transitions, and native UIA browser tabs into SQLite.
type Engine struct {
	mu          sync.Mutex
	store       *storage.Store
	cfgMgr      *config.Manager
	browserUIA  platform.BrowserTabExtractor
	selfGUIPath string

	startedAt      time.Time
	paused         bool
	suspended      bool
	current        *activeSessionState
	lastBrowserLog map[string]string // browser -> last logged "url|title" dedup key
	lastAgentSeen  time.Time

	// Short cache to avoid running UIA COM traversal on identical polls every 1.5s.
	uiaMu        sync.Mutex
	lastUIAHwnd  uintptr
	lastUIATitle string
	lastUIAAt    time.Time
	cachedURL    string
	cachedTitle  string
}

func NewEngine(store *storage.Store, cfgMgr *config.Manager, browserUIA platform.BrowserTabExtractor) *Engine {
	guiPath := ""
	if exe, err := os.Executable(); err == nil {
		if abs, err2 := filepath.Abs(exe); err2 == nil {
			exe = abs
		}
		guiPath = filepath.Clean(filepath.Join(filepath.Dir(exe), "screenlog-gui.exe"))
	}
	return &Engine{
		store:          store,
		cfgMgr:         cfgMgr,
		browserUIA:     browserUIA,
		selfGUIPath:    guiPath,
		startedAt:      time.Now().UTC(),
		lastBrowserLog: make(map[string]string),
	}
}

// SetSelfGUIPath overrides the canonical installed path of screenlog-gui.exe (primarily for tests).
func (e *Engine) SetSelfGUIPath(path string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if path != "" {
		e.selfGUIPath = filepath.Clean(path)
	}
}

// StartRetentionLoop runs the 30-day data retention cleanup immediately and every 24 hours.
func (e *Engine) StartRetentionLoop(ctx context.Context) {
	runOnce := func() {
		cfg := e.cfgMgr.Get()
		res, err := e.store.PurgeOldRecords(ctx, cfg.RetentionDays)
		if err == nil && (res.DeletedSessions > 0 || res.DeletedBrowser > 0 || res.DeletedTamper > 0) {
			_ = e.store.LogTamperEvent(
				"RETENTION_PURGE",
				"info",
				fmt.Sprintf("Purged %d sessions, %d browser events, %d audit events (>%d days old); vacuumed=%v",
					res.DeletedSessions, res.DeletedBrowser, res.DeletedTamper, cfg.RetentionDays, res.Vacuumed),
			)
		}
	}

	runOnce()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func (e *Engine) Pause() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.paused {
		return
	}
	e.paused = true
	e.closeCurrentLocked(time.Now().UTC())
	_ = e.store.LogTamperEvent("TRACKING_PAUSED", "info", "Tracking paused via authenticated master password")
}

func (e *Engine) Resume() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.paused {
		return
	}
	e.paused = false
	_ = e.store.LogTamperEvent("TRACKING_RESUMED", "info", "Tracking resumed")
}

func (e *Engine) IsPaused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

func (e *Engine) LastAgentHeartbeat() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastAgentSeen
}

func (e *Engine) Shutdown() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closeCurrentLocked(time.Now().UTC())
}

// HandlePowerEvent processes sleep/hibernate/lid/lock-screen transitions gracefully.
func (e *Engine) HandlePowerEvent(ev platform.PowerEvent) {
	now := time.Now().UTC()
	if ev.Timestamp.IsZero() || ev.Timestamp.Sub(now) > 10*time.Second || now.Sub(ev.Timestamp) > 30*time.Second {
		ev.Timestamp = now
	}
	ev.Details = cleanString(ev.Details, 256)

	e.mu.Lock()
	defer e.mu.Unlock()

	switch ev.Type {
	case platform.PowerSuspend, platform.PowerLidClose, platform.PowerSessionLock, platform.PowerSessionLogoff:
		e.closeCurrentLocked(ev.Timestamp)
		e.suspended = true
		_ = e.store.LogTamperEvent(string(ev.Type), "info", ev.Details)
	case platform.PowerResume, platform.PowerLidOpen, platform.PowerSessionUnlock:
		if e.current != nil && ev.Timestamp.Sub(e.current.lastSeen) > 15*time.Second {
			e.closeCurrentLocked(e.current.lastSeen)
		}
		e.suspended = false
		_ = e.store.LogTamperEvent(string(ev.Type), "info", ev.Details)
	case platform.PowerDisplayOff:
		_ = e.store.LogTamperEvent(string(ev.Type), "info", ev.Details)
	case platform.PowerDisplayOn:
		e.suspended = false
		_ = e.store.LogTamperEvent(string(ev.Type), "info", ev.Details)
	}
}

func cleanString(s string, maxRunes int) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\x00", "")
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes])
	}
	return s
}

func (e *Engine) isSelfGUI(win platform.WindowSnapshot) bool {
	if !strings.EqualFold(win.ProcessName, "screenlog-gui.exe") {
		return false
	}
	if win.ExecutablePath == "" || e.selfGUIPath == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(win.ExecutablePath), e.selfGUIPath)
}

// HandleSnapshot ingests a foreground window + idle observation and extracts browser URLs natively via UIA.
func (e *Engine) HandleSnapshot(snap AgentSnapshot) {
	serverNow := time.Now().UTC()
	now := snap.Window.Timestamp
	// Keep historical test timestamps working only if no future/absurd skew, otherwise clamp to server clock.
	if now.IsZero() || now.Sub(serverNow) > 10*time.Second {
		now = serverNow
	}

	if snap.IdleSeconds < 0 {
		snap.IdleSeconds = 0
	}
	if snap.IdleSeconds > 86400 {
		snap.IdleSeconds = 86400
	}

	// Sanitize string fields & enforce bounds before acquiring locks.
	win := snap.Window
	win.ProcessName = cleanString(strings.TrimSpace(win.ProcessName), 260)
	win.AppName = cleanString(strings.TrimSpace(win.AppName), 128)
	win.ExecutablePath = cleanString(strings.TrimSpace(win.ExecutablePath), 1024)
	win.WindowTitle = cleanString(win.WindowTitle, 512)
	win.MonitorID = cleanString(win.MonitorID, 64)
	win.Source = cleanString(win.Source, 32)
	snap.BrowserURL = storage.SanitizeURL(cleanString(snap.BrowserURL, 2048))
	snap.BrowserTitle = cleanString(snap.BrowserTitle, 512)

	// Strictly validate browser family against known browser allowlist (prevents unbounded map growth).
	fam, isBrowser := platform.DetectBrowserFamily(win.ProcessName)
	win.IsBrowser = isBrowser
	win.BrowserFamily = fam

	// Run UIA extraction & friendly app name resolution OUTSIDE Engine.mu so COM/PE I/O never stalls the engine.
	bURL := snap.BrowserURL
	bTitle := snap.BrowserTitle
	isIncognito := win.IsIncognito
	if win.IsBrowser && bURL == "" && e.browserUIA != nil && win.WindowHandle != 0 {
		e.uiaMu.Lock()
		if win.WindowHandle != e.lastUIAHwnd {
			e.cachedURL = ""
			e.cachedTitle = ""
		}
		if win.WindowHandle != e.lastUIAHwnd || win.WindowTitle != e.lastUIATitle || now.Sub(e.lastUIAAt) >= 2*time.Second {
			if info, err := e.browserUIA.Extract(win.WindowHandle, win.ProcessName, win.WindowTitle); err == nil {
				e.cachedURL = storage.SanitizeURL(cleanString(info.URL, 2048))
				e.cachedTitle = cleanString(info.PageTitle, 512)
				isIncognito = isIncognito || info.IsIncognito
			}
			e.lastUIAHwnd = win.WindowHandle
			e.lastUIATitle = win.WindowTitle
			e.lastUIAAt = now
		}
		bURL = e.cachedURL
		bTitle = e.cachedTitle
		e.uiaMu.Unlock()
	}

	resolvedTitle := win.WindowTitle
	if win.IsBrowser {
		if bTitle == "" {
			bTitle = platform.CleanBrowserTitle(win.WindowTitle)
		}
		resolvedTitle = bTitle
	}
	resolvedAppName := win.AppName
	if resolvedAppName == "" && win.ProcessName != "" {
		resolvedAppName = platform.ResolveAppName(win.ProcessName, win.ExecutablePath, resolvedTitle)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.lastAgentSeen = serverNow

	if e.paused {
		return
	}

	// Self-heal from spoofed/missed-resume suspension: if live user input is clearly active
	// (IdleSeconds < 5s) with a foreground window, clear suspended and log an audit note.
	if e.suspended {
		if snap.IdleSeconds < 5 && win.ProcessName != "" && !strings.EqualFold(win.ProcessName, "LockApp.exe") {
			e.suspended = false
			_ = e.store.LogTamperEvent("SUSPEND_AUTO_CLEARED", "warning",
				"Active user input observed while suspended; automatically resumed tracking")
		} else {
			return
		}
	}

	cfg := e.cfgMgr.Get()
	idleThreshold := int64(cfg.IdleThresholdSeconds)
	if idleThreshold < 30 {
		idleThreshold = 180
	}

	// 1. Handle IDLE transition.
	if snap.IdleSeconds >= idleThreshold {
		idleStart := now.Add(-time.Duration(snap.IdleSeconds) * time.Second)
		if e.current == nil || !e.current.isIdle {
			if e.current != nil {
				endAt := idleStart
				if endAt.Before(e.current.startTime) {
					endAt = e.current.lastSeen
				}
				e.closeCurrentLocked(endAt)
			}
			e.startIdleLocked(idleStart, now)
		} else {
			e.extendCurrentLocked(now, cfg.CheckpointSeconds)
		}
		return
	}

	if e.current != nil && e.current.isIdle {
		e.closeCurrentLocked(now)
	}

	if win.ProcessName == "" {
		return
	}
	// Never record the genuine installed ScreenLog viewer itself in app usage or sessions
	// (matched by full canonical install path, NOT basename alone, preventing rename evasion).
	if e.isSelfGUI(win) {
		if e.current != nil && !e.current.isIdle {
			e.closeCurrentLocked(now)
		}
		return
	}

	// 2. Native OS browser tab URL & page title correlation.
	urlStr := ""
	title := resolvedTitle
	source := win.Source
	if source == "" {
		source = "win_hook"
	}

	if win.IsBrowser {
		urlStr = bURL
		source = "uia_native"

		// Record chronological browser event whenever active tab URL or title changes.
		dedupKey := urlStr + "|" + title
		if e.lastBrowserLog[fam] != dedupKey && (urlStr != "" || title != "") {
			evType := "tab_change"
			if prev, ok := e.lastBrowserLog[fam]; ok && strings.HasPrefix(prev, urlStr+"|") {
				evType = "title_change"
			} else if urlStr != "" {
				evType = "url_change"
			}
			e.lastBrowserLog[fam] = dedupKey
			_, _ = e.store.InsertBrowserEvent(storage.BrowserEvent{
				Timestamp:   storage.FormatTime(now),
				Browser:     fam,
				EventType:   evType,
				URL:         urlStr,
				Domain:      storage.ExtractDomain(urlStr),
				PageTitle:   title,
				IsIncognito: isIncognito,
				Source:      "uia_native",
			})
		}
	}

	e.applyActiveWindowLocked(win, resolvedAppName, urlStr, title, source, isIncognito, now)
}

func (e *Engine) applyActiveWindowLocked(win platform.WindowSnapshot, appName, urlStr, title, source string, isIncognito bool, now time.Time) {
	cfg := e.cfgMgr.Get()
	if e.current != nil && !e.current.isIdle {
		sameProc := strings.EqualFold(e.current.processName, win.ProcessName)
		sameApp := e.current.appName == appName
		sameTitle := e.current.windowTitle == title
		sameURL := e.current.url == urlStr
		sameIncog := e.current.isIncognito == isIncognito

		if sameProc && sameApp && sameTitle && sameURL && sameIncog {
			e.extendCurrentLocked(now, cfg.CheckpointSeconds)
			return
		}
		e.closeCurrentLocked(now)
	}

	dom := storage.ExtractDomain(urlStr)
	sess := storage.ActivitySession{
		StartTime:       storage.FormatTime(now),
		EndTime:         storage.FormatTime(now),
		DurationSeconds: 0,
		ProcessName:     win.ProcessName,
		AppName:         appName,
		ExecutablePath:  win.ExecutablePath,
		WindowTitle:     title,
		URL:             urlStr,
		Domain:          dom,
		IsIdle:          false,
		IsIncognito:     isIncognito,
		TrackingSource:  source,
		MonitorID:       win.MonitorID,
		IsClosed:        false,
	}
	id, err := e.store.StartSession(sess)
	if err != nil {
		return
	}
	e.current = &activeSessionState{
		id:             id,
		startTime:      now,
		lastSeen:       now,
		lastCheckpoint: now,
		processName:    win.ProcessName,
		appName:        appName,
		execPath:       win.ExecutablePath,
		windowTitle:    title,
		url:            urlStr,
		domain:         dom,
		isIdle:         false,
		isIncognito:    isIncognito,
		source:         source,
		monitorID:      win.MonitorID,
	}
}

func (e *Engine) startIdleLocked(idleStart, now time.Time) {
	dur := int64(now.Sub(idleStart).Seconds())
	if dur < 0 {
		dur = 0
	}
	sess := storage.ActivitySession{
		StartTime:       storage.FormatTime(idleStart),
		EndTime:         storage.FormatTime(now),
		DurationSeconds: dur,
		ProcessName:     "IDLE",
		AppName:         "Idle",
		WindowTitle:     "User Inactive",
		IsIdle:          true,
		TrackingSource:  "idle",
		IsClosed:        false,
	}
	id, err := e.store.StartSession(sess)
	if err != nil {
		return
	}
	e.current = &activeSessionState{
		id:             id,
		startTime:      idleStart,
		lastSeen:       now,
		lastCheckpoint: now,
		processName:    "IDLE",
		appName:        "Idle",
		windowTitle:    "User Inactive",
		isIdle:         true,
		source:         "idle",
	}
}

func (e *Engine) extendCurrentLocked(now time.Time, checkpointSec int) {
	if e.current == nil {
		return
	}
	e.current.lastSeen = now
	if checkpointSec < 5 {
		checkpointSec = 15
	}
	if now.Sub(e.current.lastCheckpoint) >= time.Duration(checkpointSec)*time.Second {
		dur := int64(now.Sub(e.current.startTime).Seconds())
		if dur < 0 {
			dur = 0
		}
		_ = e.store.UpdateSession(e.current.id, storage.FormatTime(now), dur, false)
		e.current.lastCheckpoint = now
	}
}

func (e *Engine) closeCurrentLocked(endAt time.Time) {
	if e.current == nil {
		return
	}
	if endAt.Before(e.current.startTime) {
		endAt = e.current.startTime
	}
	dur := int64(endAt.Sub(e.current.startTime).Seconds())
	if dur < 1 {
		dur = 1
	}
	_ = e.store.UpdateSession(e.current.id, storage.FormatTime(endAt), dur, true)
	e.current = nil
}

func (e *Engine) Status() EngineStatus {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now().UTC()
	st := EngineStatus{
		StartedAt:       storage.FormatTime(e.startedAt),
		UptimeSeconds:   int64(now.Sub(e.startedAt).Seconds()),
		Paused:          e.paused,
		Suspended:       e.suspended,
		BrowserTracking: "native_uia",
	}
	if !e.lastAgentSeen.IsZero() {
		st.LastAgentHeartbeat = storage.FormatTime(e.lastAgentSeen)
	}
	if e.current != nil {
		st.CurrentProcess = e.current.processName
		st.CurrentApp = e.current.appName
		st.CurrentTitle = e.current.windowTitle
		st.CurrentURL = e.current.url
		st.IsIdle = e.current.isIdle
	}
	return st
}
