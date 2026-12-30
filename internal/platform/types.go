package platform

import (
	"context"
	"strings"
	"time"
)

// WindowSnapshot represents the currently active foreground window.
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
	Source         string    `json:"source"` // win_hook or win_poll
}

// PowerEventType identifies OS power and session transitions.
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

// PowerEvent represents a power, lid, or lock-screen transition.
type PowerEvent struct {
	Timestamp time.Time      `json:"timestamp"`
	Type      PowerEventType `json:"type"`
	Details   string         `json:"details"`
}

// BrowserTabInfo holds the active tab URL and page title extracted natively via OS UI Automation.
type BrowserTabInfo struct {
	URL         string
	PageTitle   string
	Browser     string
	IsIncognito bool
}

// ActivityMonitor is the OS-abstracted interface for active window, idle, and power monitoring.
// macOS (CoreGraphics/NSWorkspace) or Linux (X11/Wayland/DBus) implementations can implement this interface.
type ActivityMonitor interface {
	Start(ctx context.Context, onWindow func(WindowSnapshot), onPower func(PowerEvent)) error
	CurrentWindow() (WindowSnapshot, error)
	IdleDuration() (time.Duration, error)
}

// BrowserTabExtractor extracts active browser tab URL and title directly from the OS accessibility tree
// (Windows UI Automation COM API) with zero browser extensions required.
type BrowserTabExtractor interface {
	Extract(hwnd uintptr, processName, windowTitle string) (BrowserTabInfo, error)
	Close()
}

// DetectBrowserFamily maps executable names to normalized browser identifiers.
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
	case "firefox.exe", "firefox":
		return "firefox", true
	case "arc.exe":
		return "arc", true
	case "waterfox.exe", "librewolf.exe", "zen.exe":
		return "firefox", true
	default:
		return "", false
	}
}

// DetectIncognitoFromTitle detects private/incognito windows from their OS window title bar.
func DetectIncognitoFromTitle(windowTitle string) bool {
	lower := strings.ToLower(windowTitle)
	markers := []string{
		"(incognito)",
		"- incognito",
		"[inprivate]",
		"inprivate",
		"(private browsing)",
		"— private browsing",
		"- private browsing",
		"(private)",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// CleanBrowserTitle strips standard browser suffixes from a window title to recover the page title.
func CleanBrowserTitle(windowTitle string) string {
	suffixes := []string{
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
	cleaned := strings.TrimSpace(windowTitle)
	for _, s := range suffixes {
		cleaned = strings.TrimSuffix(cleaned, s)
	}
	return strings.TrimSpace(cleaned)
}
