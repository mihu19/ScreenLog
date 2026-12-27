//go:build !windows

package platform

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Stub implementation for non-Windows OSes (macOS/Linux) so the codebase stays modular
// and cross-compiles cleanly while OS-specific hooks can be added per platform.

type stubActivityMonitor struct{}

func NewActivityMonitor(_ time.Duration) ActivityMonitor { return &stubActivityMonitor{} }

func (s *stubActivityMonitor) Start(ctx context.Context, _ func(WindowSnapshot), _ func(PowerEvent)) error {
	<-ctx.Done()
	return nil
}

func (s *stubActivityMonitor) CurrentWindow() (WindowSnapshot, error) {
	return WindowSnapshot{}, errors.New("window tracking not yet implemented on this OS")
}

func (s *stubActivityMonitor) IdleDuration() (time.Duration, error) {
	return 0, nil
}

type stubBrowserTabExtractor struct{}

func NewBrowserTabExtractor() BrowserTabExtractor { return &stubBrowserTabExtractor{} }

func (s *stubBrowserTabExtractor) Extract(_ uintptr, processName, windowTitle string) (BrowserTabInfo, error) {
	fam, _ := DetectBrowserFamily(processName)
	return BrowserTabInfo{
		PageTitle:   CleanBrowserTitle(windowTitle),
		Browser:     fam,
		IsIncognito: DetectIncognitoFromTitle(windowTitle),
	}, nil
}

func (s *stubBrowserTabExtractor) Close() {}

func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func SpawnHiddenDetached(exe string, args ...string) (int, error) {
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

func IsElevated() bool                                           { return os.Geteuid() == 0 }
func LockDataDirACLs(dir string) error                           { return os.Chmod(dir, 0o700) }
func HardenCurrentProcessDACL() error                            { return nil }
func LaunchInActiveUserSession(exe, cmdLine string) (int, error) { return 0, errors.New("windows only") }
func IsWindowsService() bool                                     { return false }
func RunAsWindowsService(_ string, run func(context.Context) error, _ func() bool) error {
	return run(context.Background())
}
func InstallWindowsService(_, _, _, _ string, _ ...string) error { return errors.New("windows only") }
func StartWindowsService(_ string) error                         { return errors.New("windows only") }
func QueryWindowsServiceRunning(_ string) (bool, error)          { return false, errors.New("windows only") }
func StopAndRemoveWindowsService(_ string) error                 { return errors.New("windows only") }
func DesktopShortcutPath(_ bool) string                          { return "" }
func EnsureProtectedDesktopShortcut(_, _, _, _ string, _ bool) (bool, error) {
	return false, nil
}
func RemoveProtectedDesktopShortcut(_ string) error { return nil }
func AcquireSingleInstanceMutex(_ string) (func(), bool) {
	return func() {}, true
}
func HideOwnConsoleWindow() {}
