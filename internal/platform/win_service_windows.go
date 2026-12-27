//go:build windows

package platform

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// IsWindowsService reports whether the process was launched by the Windows Service Control Manager.
func IsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type serviceHandler struct {
	run               func(ctx context.Context) error
	canStop           func() bool
}

func (h *serviceHandler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- h.run(ctx)
	}()

	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-errCh:
			cancel()
			s <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Shutdown:
				// Always allow OS shutdown cleanly so sessions flush before power-off.
				cancel()
				s <- svc.Status{State: svc.StopPending}
				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
				}
				return false, 0
			case svc.Stop:
				// Only allow manual SCM stop if authorized with master password token.
				if h.canStop != nil && !h.canStop() {
					// Keep running; ignore unauthorized stop request.
					s <- svc.Status{State: svc.Running, Accepts: accepted}
					continue
				}
				cancel()
				s <- svc.Status{State: svc.StopPending}
				select {
				case <-errCh:
				case <-time.After(8 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// RunAsWindowsService executes run inside the Windows SCM lifecycle.
func RunAsWindowsService(serviceName string, run func(ctx context.Context) error, canStop func() bool) error {
	return svc.Run(serviceName, &serviceHandler{run: run, canStop: canStop})
}

// InstallWindowsService registers an Automatic LocalSystem service with crash recovery actions.
func InstallWindowsService(name, displayName, desc, exePath string, args ...string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(name); err == nil {
		_ = existing.Close()
		return nil // Already installed
	}

	s, err := m.CreateService(name, exePath, mgr.Config{
		DisplayName:      displayName,
		Description:      desc,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
	}, args...)
	if err != nil {
		return fmt.Errorf("create service %s: %w", name, err)
	}
	defer s.Close()

	// Configure automatic crash recovery: restart after 1s, 2s, 5s.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 1 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	}, 86400)

	// Harden service DACL so non-admin users cannot stop/pause/modify/delete the service.
	// SY=Full, BA=Full, AU=QueryStatus/Interrogate only (CCLCSWLOCRRC).
	sdCmd := exec.Command("sc.exe", "sdset", name, "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)")
	sdCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = sdCmd.Run()

	return nil
}

// StartWindowsService starts a registered Windows service if it is not already running.
func StartWindowsService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()

	st, err := s.Query()
	if err == nil && (st.State == svc.Running || st.State == svc.StartPending) {
		return nil
	}
	return s.Start()
}

// QueryWindowsServiceRunning returns true if the named Windows service is currently Running.
func QueryWindowsServiceRunning(name string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return false, err
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return false, err
	}
	return st.State == svc.Running || st.State == svc.StartPending, nil
}

// StopAndRemoveWindowsService stops (after auth token is written) and deletes a Windows service.
func StopAndRemoveWindowsService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return nil // Already removed
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	return s.Delete()
}
