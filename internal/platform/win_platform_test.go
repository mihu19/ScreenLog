//go:build windows

package platform

import (
	"testing"
	"time"
)

func TestWindowsMonitorAndUIAInit(t *testing.T) {
	mon := NewActivityMonitor(time.Second)

	idle, err := mon.IdleDuration()
	if err != nil {
		t.Fatalf("IdleDuration failed: %v", err)
	}
	t.Logf("Current idle duration: %s", idle)

	win, err := mon.CurrentWindow()
	if err != nil {
		t.Fatalf("CurrentWindow failed: %v", err)
	}
	t.Logf("Current foreground window: proc=%q title=%q monitor=%q hwnd=%d",
		win.ProcessName, win.WindowTitle, win.MonitorID, win.WindowHandle)

	// Exercise pure-Go COM IUIAutomation initialization & query against the current window handle.
	uia := NewBrowserTabExtractor()
	defer uia.Close()
	res, err := uia.Extract(win.WindowHandle, win.ProcessName, win.WindowTitle)
	if err != nil {
		t.Fatalf("UIA Extract failed: %v", err)
	}
	t.Logf("UIA Extract completed cleanly: title=%q url=%q", res.PageTitle, res.URL)
}
