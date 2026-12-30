package platform

import (
	"context"
	"strings"
	"time"
)

type WindowSnapshot struct {
	Timestamp      time.Time `json:"timestamp"`
	WindowHandle   uintptr   `json:"window_handle"`
	PID            uint32    `json:"pid"`
	ProcessName    string    `json:"process_name"`
	AppName        string    `json:"app_name,omitempty"`
	ExecutablePath string    `json:"executable_path"`
	WindowTitle    string    `json:"window_title"`
	MonitorID      string    `json:"monitor_id"`
	IsBrowser      bool      `json:"is_browser"`
	BrowserFamily  string    `json:"browser_family"`
	IsIncognito    bool      `json:"is_incognito"`
	Source         string    `json:"source"`
}

type PowerEventType string

const (
	PowerSuspend       PowerEventType = "SYSTEM_SLEEP"
	PowerResume        PowerEventType = "SYSTEM_RESUME"
	PowerLidClose      PowerEventType = "LID_CLOSE"
	PowerLidOpen       PowerEventType = "LID_OPEN"
	PowerDisplayOff    PowerEventType = "DISPLAY_OFF"
	PowerDisplayOn     PowerEventType = "DISPLAY_ON"
	PowerSessionLock   PowerEventType = "SESSION_LOCK"
	PowerSessionUnlock PowerEventType = "SESSION_UNLOCK"
	PowerSessionLogoff PowerEventType = "SESSION_LOGOFF"
)

type PowerEvent struct {
	Timestamp time.Time      `json:"timestamp"`
	Type      PowerEventType `json:"type"`
	Details   string         `json:"details"`
}

type BrowserTabInfo struct {
	URL         string
	PageTitle   string
	Browser     string
	IsIncognito bool
}

type ActivityMonitor interface {
	Start(ctx context.Context, onWindow func(WindowSnapshot), onPower func(PowerEvent)) error
	CurrentWindow() (WindowSnapshot, error)
	IdleDuration() (time.Duration, error)
}

type BrowserTabExtractor interface {
	Extract(hwnd uintptr, processName, windowTitle string) (BrowserTabInfo, error)
	Close()
}

var incognitoMarkers = []string{
	"(incognito)",
	"- incognito",
	"[inprivate]",
	"inprivate",
	"(private browsing)",
	"— private browsing",
	"- private browsing",
	"(private)",
}

var browserTitleSuffixes = []string{
	" - Google Chrome",
	" - Microsoft\u200b Edge",
	" - Microsoft Edge",
	" - Brave",
	" - Opera",
	" - Vivaldi",
	" - Arc",
	" — Mozilla Firefox",
	" - Mozilla Firefox",
	" — Firefox Private Browsing",
	" (Incognito)",
	" [InPrivate]",
	" (Private Browsing)",
	" - InPrivate",
}

func DetectBrowserFamily(processName string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(processName)) {
	case "chrome.exe", "google-chrome", "chromium", "chromium.exe":
		return "chrome", true
	case "msedge.exe", "microsoft-edge":
		return "msedge", true
	case "brave.exe", "brave-browser":
		return "brave", true
	case "opera.exe", "opera":
		return "opera", true
	case "vivaldi.exe", "vivaldi":
		return "vivaldi", true
	case "firefox.exe", "firefox", "waterfox.exe", "librewolf.exe", "zen.exe":
		return "firefox", true
	case "arc.exe":
		return "arc", true
	default:
		return "", false
	}
}

func DetectIncognitoFromTitle(windowTitle string) bool {
	lower := strings.ToLower(windowTitle)
	for _, m := range incognitoMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func CleanBrowserTitle(windowTitle string) string {
	cleaned := strings.TrimSpace(windowTitle)
	for _, s := range browserTitleSuffixes {
		cleaned = strings.TrimSuffix(cleaned, s)
	}
	return strings.TrimSpace(cleaned)
}
