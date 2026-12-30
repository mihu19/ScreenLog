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

// Stub implementation for non-Windows builds so `go build` / `go test` remain cross-platform ready.
// macOS (CoreGraphics/NSWorkspace) or Linux (X11/Wayland/DBus) backends can implement ActivityMonitor
// and BrowserTabExtractor in dedicated _darwin.go / _linux.go files.

type stubMonitor struct{}

func NewActivityMonitor(_ time.Duration) ActivityMonitor { return &stubMonitor{} }

func (s *stubMonitor) Start(ctx context.Context, _ func(WindowSnapshot), _ func(PowerEvent)) error {
	<-ctx.Done()
	return nil
}

func (s *stubMonitor) CurrentWindow() (WindowSnapshot, error) {
	return WindowSnapshot{}, errors.New("activity monitoring not implemented on this OS yet")
}

func (s *stubMonitor) IdleDuration() (time.Duration, error) {
	return 0, nil
}

type stubUIA struct{}

func NewBrowserTabExtractor() BrowserTabExtractor { return &stubUIA{} }
func (s *stubUIA) Extract(_ uintptr, _, windowTitle string) (BrowserTabInfo, error) {
	return BrowserTabInfo{PageTitle: CleanBrowserTitle(windowTitle)}, nil
}
func (s *stubUIA) Close() {}

type ManagedProcess struct {
	PID int
}

func (p *ManagedProcess) Alive() bool      { return p != nil && IsProcessAlive(p.PID) }
func (p *ManagedProcess) Terminate() error { return nil }
func (p *ManagedProcess) Close()           {}

func IsReparsePoint(_ string) bool  { return false }
func HasReparsePoint(_ string) bool { return false }
func CurrentUserSID() string        { return "" }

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

func IsElevated() bool                             { return os.Geteuid() == 0 }
func VerifyAdminOnlyInstallDir(_ string) error     { return nil }
func LockDataDirACLs(_ string) error               { return nil }
func HardenCurrentProcessDACL() error              { return nil }
func HideOwnConsoleWindow()                        {}
func IsWindowsService() bool                       { return false }
func LaunchInActiveUserSession(_ string, _ ...string) (*ManagedProcess, error) {
	return nil, errors.New("Windows session bridge unavailable on this OS")
}
func RunAsWindowsService(_ string, _ func(context.Context) error, _ func() bool) error {
	return errors.New("Windows SCM unavailable on this OS")
}
func RunAsWindowsServiceWithEvents(_ string, _ func(context.Context) error, _ func() bool, _ func(PowerEvent)) error {
	return errors.New("Windows SCM unavailable on this OS")
}
func InstallWindowsService(_, _, _, _ string, _ ...string) error {
	return errors.New("Windows SCM unavailable on this OS")
}
func StartWindowsService(_ string) error               { return errors.New("Windows SCM unavailable on this OS") }
func RestartWindowsService(_ string) error             { return errors.New("Windows SCM unavailable on this OS") }
func QueryWindowsServiceRunning(_ string) (bool, error) { return false, errors.New("Windows SCM unavailable on this OS") }
func StopAndRemoveWindowsService(_ string) error       { return errors.New("Windows SCM unavailable on this OS") }

func DesktopShortcutPath(_ bool) string { return "" }
func EnsureProtectedDesktopShortcut(_, _, _, _ string, _ bool) (bool, error) {
	return false, nil
}
func RemoveProtectedDesktopShortcut(_ string) error { return nil }
func AcquireSingleInstanceMutex(_ string) (func(), bool) {
	return func() {}, true
}
