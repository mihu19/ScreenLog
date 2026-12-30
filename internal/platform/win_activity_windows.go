//go:build windows

package platform

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")

	procSetWinEventHook               = user32.NewProc("SetWinEventHook")
	procUnhookWinEvent                = user32.NewProc("UnhookWinEvent")
	procGetMessageW                   = user32.NewProc("GetMessageW")
	procTranslateMessage              = user32.NewProc("TranslateMessage")
	procDispatchMessageW              = user32.NewProc("DispatchMessageW")
	procPostThreadMessageW            = user32.NewProc("PostThreadMessageW")
	procGetForegroundWindow           = user32.NewProc("GetForegroundWindow")
	procGetWindowTextLengthW          = user32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW                = user32.NewProc("GetWindowTextW")
	procGetWindowThreadProcessId      = user32.NewProc("GetWindowThreadProcessId")
	procGetLastInputInfo              = user32.NewProc("GetLastInputInfo")
	procMonitorFromWindow             = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW               = user32.NewProc("GetMonitorInfoW")
	procRegisterClassExW              = user32.NewProc("RegisterClassExW")
	procCreateWindowExW               = user32.NewProc("CreateWindowExW")
	procDestroyWindow                 = user32.NewProc("DestroyWindow")
	procDefWindowProcW                = user32.NewProc("DefWindowProcW")
	procRegisterPowerSettingNotif     = user32.NewProc("RegisterPowerSettingNotification")
	procUnregisterPowerSettingNotif   = user32.NewProc("UnregisterPowerSettingNotification")
	procGetTickCount                  = kernel32.NewProc("GetTickCount")
	procGetCurrentThreadId            = kernel32.NewProc("GetCurrentThreadId")
	procWTSRegisterSessionNotif       = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotif     = wtsapi32.NewProc("WTSUnRegisterSessionNotification")
)

const (
	eventSystemForeground  = 0x0003
	eventObjectNameChange  = 0x800C
	winEventOutOfContext   = 0x0000
	winEventSkipOwnProcess = 0x0002
	objidWindow            = 0
	wmQuit                 = 0x0012
	wmPowerBroadcast       = 0x0218
	wmWTSSessionChange     = 0x02B1

	pbtApmSuspend          = 0x0004
	pbtApmResumeSuspend    = 0x0007
	pbtApmResumeAutomatic  = 0x0012
	pbtPowerSettingChange  = 0x8013

	wtsSessionLogoff = 0x6
	wtsSessionLock   = 0x7
	wtsSessionUnlock = 0x8

	notifyForThisSession = 0
	deviceNotifyWinHdl   = 0

	monitorDefaultToNearest = 0x00000002
)

var (
	// GUID_LIDSWITCH_STATE_CHANGE {BA3E0F4D-B817-4094-A2D1-D56379E6A0F3}
	guidLidSwitchStateChange = windows.GUID{
		Data1: 0xBA3E0F4D,
		Data2: 0xB817,
		Data3: 0x4094,
		Data4: [8]byte{0xA2, 0xD1, 0xD5, 0x63, 0x79, 0xE6, 0xA0, 0xF3},
	}
	// GUID_CONSOLE_DISPLAY_STATE {6FE69556-704A-47A0-8F24-C28D936FDA47}
	guidConsoleDisplayState = windows.GUID{
		Data1: 0x6FE69556,
		Data2: 0x704A,
		Data3: 0x47A0,
		Data4: [8]byte{0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47},
	}
)

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

type point struct {
	x, y int32
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
	lPriv   uint32
}

type rect struct {
	left, top, right, bottom int32
}

type monitorInfoExW struct {
	cbSize    uint32
	rcMonitor rect
	rcWork    rect
	dwFlags   uint32
	szDevice  [32]uint16
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type powerBroadcastSetting struct {
	PowerSetting windows.GUID
	DataLength   uint32
	Data         [1]byte
}

// Package-level active monitor singleton for Win32 callbacks (allocating syscall.NewCallback once).
var (
	hookMu        sync.RWMutex
	activeMonitor *WindowsActivityMonitor
	winEventCb    = syscall.NewCallback(winEventProc)
	wndProcCb     = syscall.NewCallback(powerWndProc)
)

// WindowsActivityMonitor implements ActivityMonitor using Win32 SetWinEventHook + lightweight polling fallback.
type WindowsActivityMonitor struct {
	pollInterval time.Duration
	onWindow     func(WindowSnapshot)
	onPower      func(PowerEvent)
}

func NewActivityMonitor(pollInterval time.Duration) ActivityMonitor {
	if pollInterval < 500*time.Millisecond {
		pollInterval = 1500 * time.Millisecond
	}
	return &WindowsActivityMonitor{pollInterval: pollInterval}
}

func winEventProc(hWinEventHook uintptr, event uint32, hwnd uintptr, idObject int32, idChild int32, idEventThread uint32, dwmsEventTime uint32) uintptr {
	if hwnd == 0 {
		return 0
	}
	if event == eventObjectNameChange {
		if idObject != objidWindow {
			return 0
		}
		fg, _, _ := procGetForegroundWindow.Call()
		if fg != hwnd {
			return 0
		}
	}
	hookMu.RLock()
	m := activeMonitor
	hookMu.RUnlock()
	if m != nil && m.onWindow != nil {
		if snap, err := inspectWindow(hwnd, "win_hook"); err == nil && snap.ProcessName != "" {
			m.onWindow(snap)
		}
	}
	return 0
}

func powerWndProc(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	hookMu.RLock()
	m := activeMonitor
	hookMu.RUnlock()

	if m != nil && m.onPower != nil {
		now := time.Now().UTC()
		switch uMsg {
		case wmPowerBroadcast:
			switch wParam {
			case pbtApmSuspend:
				m.onPower(PowerEvent{Timestamp: now, Type: PowerSuspend, Details: "OS entering sleep/hibernate"})
			case pbtApmResumeSuspend, pbtApmResumeAutomatic:
				m.onPower(PowerEvent{Timestamp: now, Type: PowerResume, Details: "OS resumed from sleep/hibernate"})
			case pbtPowerSettingChange:
				if lParam != 0 {
					pbs := (*powerBroadcastSetting)(unsafe.Pointer(lParam))
					val := uint32(0)
					if pbs.DataLength >= 4 {
						val = *(*uint32)(unsafe.Pointer(&pbs.Data[0]))
					} else if pbs.DataLength >= 1 {
						val = uint32(pbs.Data[0])
					}
					if pbs.PowerSetting == guidLidSwitchStateChange {
						if val == 0 {
							m.onPower(PowerEvent{Timestamp: now, Type: PowerLidClose, Details: "Laptop lid closed"})
						} else {
							m.onPower(PowerEvent{Timestamp: now, Type: PowerLidOpen, Details: "Laptop lid opened"})
						}
					} else if pbs.PowerSetting == guidConsoleDisplayState {
						if val == 0 {
							m.onPower(PowerEvent{Timestamp: now, Type: PowerDisplayOff, Details: "Display turned off"})
						} else if val == 1 {
							m.onPower(PowerEvent{Timestamp: now, Type: PowerDisplayOn, Details: "Display turned on"})
						}
					}
				}
			}
		case wmWTSSessionChange:
			switch wParam {
			case wtsSessionLock:
				m.onPower(PowerEvent{Timestamp: now, Type: PowerSessionLock, Details: "Windows workstation locked"})
			case wtsSessionUnlock:
				m.onPower(PowerEvent{Timestamp: now, Type: PowerSessionUnlock, Details: "Windows workstation unlocked"})
			case wtsSessionLogoff:
				m.onPower(PowerEvent{Timestamp: now, Type: PowerSessionLogoff, Details: "Windows user session logoff"})
			}
		}
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
	return ret
}

func (m *WindowsActivityMonitor) Start(ctx context.Context, onWindow func(WindowSnapshot), onPower func(PowerEvent)) error {
	m.onWindow = onWindow
	m.onPower = onPower

	hookMu.Lock()
	activeMonitor = m
	hookMu.Unlock()

	defer func() {
		hookMu.Lock()
		if activeMonitor == m {
			activeMonitor = nil
		}
		hookMu.Unlock()
	}()

	// Dedicated OS thread for Win32 SetWinEventHook + message-only window power/session pump.
	threadIDCh := make(chan uint32, 1)
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tid, _, _ := procGetCurrentThreadId.Call()
		threadIDCh <- uint32(tid)

		h1, _, _ := procSetWinEventHook.Call(
			eventSystemForeground, eventSystemForeground,
			0, winEventCb, 0, 0,
			winEventOutOfContext|winEventSkipOwnProcess,
		)
		h2, _, _ := procSetWinEventHook.Call(
			eventObjectNameChange, eventObjectNameChange,
			0, winEventCb, 0, 0,
			winEventOutOfContext|winEventSkipOwnProcess,
		)
		defer func() {
			if h1 != 0 {
				procUnhookWinEvent.Call(h1)
			}
			if h2 != 0 {
				procUnhookWinEvent.Call(h2)
			}
		}()

		// Hidden top-level (0x0) window to receive WM_POWERBROADCAST & WM_WTSSESSION_CHANGE.
		// Note: WM_WTSSESSION_CHANGE & WM_POWERBROADCAST require a top-level hidden window (not HWND_MESSAGE).
		className, _ := windows.UTF16PtrFromString("TimeTrackerPowerListener")
		var wc wndClassExW
		wc.cbSize = uint32(unsafe.Sizeof(wc))
		wc.lpfnWndProc = wndProcCb
		wc.lpszClassName = className
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(className)),
			0, 0, 0, 0, 0, 0, 0, 0, 0,
		)
		var lidNotif, dispNotif uintptr
		if hwnd != 0 {
			procWTSRegisterSessionNotif.Call(hwnd, notifyForThisSession)
			lidNotif, _, _ = procRegisterPowerSettingNotif.Call(hwnd, uintptr(unsafe.Pointer(&guidLidSwitchStateChange)), deviceNotifyWinHdl)
			dispNotif, _, _ = procRegisterPowerSettingNotif.Call(hwnd, uintptr(unsafe.Pointer(&guidConsoleDisplayState)), deviceNotifyWinHdl)
			defer func() {
				if lidNotif != 0 {
					procUnregisterPowerSettingNotif.Call(lidNotif)
				}
				if dispNotif != 0 {
					procUnregisterPowerSettingNotif.Call(dispNotif)
				}
				procWTSUnRegisterSessionNotif.Call(hwnd)
				procDestroyWindow.Call(hwnd)
			}()
		}

		var message msg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&message)))
		}
	}()

	pumpTID := <-threadIDCh
	defer func() {
		procPostThreadMessageW.Call(uintptr(pumpTID), wmQuit, 0, 0)
		select {
		case <-pumpDone:
		case <-time.After(2 * time.Second):
		}
	}()

	// Initial snapshot + lightweight polling fallback + sleep clock-jump detector.
	if snap, err := m.CurrentWindow(); err == nil && snap.ProcessName != "" && onWindow != nil {
		onWindow(snap)
	}

	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()

	lastWall := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			// Fallback sleep/hibernate detector: if wall clock jumped > 15s beyond tick interval.
			wallGap := now.Sub(lastWall)
			if wallGap > m.pollInterval+15*time.Second && onPower != nil {
				onPower(PowerEvent{
					Timestamp: now.UTC(),
					Type:      PowerResume,
					Details:   fmt.Sprintf("Detected system clock gap of %s (sleep/hibernate)", wallGap.Round(time.Second)),
				})
			}
			lastWall = now

			if snap, err := m.CurrentWindow(); err == nil && snap.ProcessName != "" && onWindow != nil {
				onWindow(snap)
			}
		}
	}
}

func (m *WindowsActivityMonitor) CurrentWindow() (WindowSnapshot, error) {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return WindowSnapshot{}, nil
	}
	return inspectWindow(hwnd, "win_poll")
}

func (m *WindowsActivityMonitor) IdleDuration() (time.Duration, error) {
	var lii lastInputInfo
	lii.cbSize = uint32(unsafe.Sizeof(lii))
	r, _, err := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii)))
	if r == 0 {
		return 0, fmt.Errorf("GetLastInputInfo: %w", err)
	}
	tick, _, _ := procGetTickCount.Call()
	// Unsigned 32-bit difference safely handles 49.7-day tick wraparound.
	elapsedMs := uint32(tick) - lii.dwTime
	return time.Duration(elapsedMs) * time.Millisecond, nil
}

func inspectWindow(hwnd uintptr, source string) (WindowSnapshot, error) {
	var pid uint32
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return WindowSnapshot{}, nil
	}

	title := getWindowTitle(hwnd)
	exePath := getProcessImagePath(pid)
	procName := ""
	if exePath != "" {
		procName = filepath.Base(exePath)
	}
	// Unwrap UWP / Microsoft Store apps hosted inside ApplicationFrameHost.exe.
	if strings.EqualFold(procName, "ApplicationFrameHost.exe") {
		if realPID, realExe, realProc := unwrapUWPWindow(hwnd, pid); realProc != "" {
			pid = realPID
			exePath = realExe
			procName = realProc
		}
	}
	if procName == "" {
		procName = fmt.Sprintf("pid_%d", pid)
	}

	appName := ResolveAppName(procName, exePath, title)
	monID := getMonitorID(hwnd)
	family, isBrowser := DetectBrowserFamily(procName)
	isIncognito := isBrowser && DetectIncognitoFromTitle(title)

	return WindowSnapshot{
		Timestamp:      time.Now().UTC(),
		WindowHandle:   hwnd,
		PID:            pid,
		ProcessName:    procName,
		AppName:        appName,
		ExecutablePath: exePath,
		WindowTitle:    title,
		MonitorID:      monID,
		IsBrowser:      isBrowser,
		BrowserFamily:  family,
		IsIncognito:    isIncognito,
		Source:         source,
	}, nil
}

func getWindowTitle(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return ""
	}
	if n > 1024 {
		n = 1024
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}

func getProcessImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func getMonitorID(hwnd uintptr) string {
	hMon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest)
	if hMon == 0 {
		return ""
	}
	var mi monitorInfoExW
	mi.cbSize = uint32(unsafe.Sizeof(mi))
	r, _, _ := procGetMonitorInfoW.Call(hMon, uintptr(unsafe.Pointer(&mi)))
	if r == 0 {
		return ""
	}
	return windows.UTF16ToString(mi.szDevice[:])
}
