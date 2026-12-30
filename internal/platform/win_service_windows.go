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

func IsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type serviceHandler struct {
	run     func(ctx context.Context) error
	canStop func() bool
	onPower func(PowerEvent)
}

func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	accepted := svc.AcceptStop | svc.AcceptShutdown
	if h.onPower != nil {
		accepted |= svc.AcceptPowerEvent | svc.AcceptSessionChange
	}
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
			case svc.PowerEvent:
				if h.onPower != nil {
					now := time.Now().UTC()
					switch c.EventType {
					case pbtApmSuspend:
						h.onPower(PowerEvent{Timestamp: now, Type: PowerSuspend, Details: "SCM OS entering sleep/hibernate"})
					case pbtApmResumeSuspend, pbtApmResumeAutomatic:
						h.onPower(PowerEvent{Timestamp: now, Type: PowerResume, Details: "SCM OS resumed from sleep/hibernate"})
					}
				}
			case svc.SessionChange:
				if h.onPower != nil {
					now := time.Now().UTC()
					switch c.EventType {
					case wtsSessionLock:
						h.onPower(PowerEvent{Timestamp: now, Type: PowerSessionLock, Details: "SCM workstation locked"})
					case wtsSessionUnlock:
						h.onPower(PowerEvent{Timestamp: now, Type: PowerSessionUnlock, Details: "SCM workstation unlocked"})
					case wtsSessionLogoff:
						h.onPower(PowerEvent{Timestamp: now, Type: PowerSessionLogoff, Details: "SCM user session logoff"})
					}
				}
			case svc.Shutdown:
				cancel()
				s <- svc.Status{State: svc.StopPending}
				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
				}
				return false, 0
			case svc.Stop:
				if h.canStop != nil && !h.canStop() {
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

func RunAsWindowsService(serviceName string, run func(ctx context.Context) error, canStop func() bool) error {
	return RunAsWindowsServiceWithEvents(serviceName, run, canStop, nil)
}

func RunAsWindowsServiceWithEvents(serviceName string, run func(ctx context.Context) error, canStop func() bool, onPower func(PowerEvent)) error {
	return svc.Run(serviceName, &serviceHandler{run: run, canStop: canStop, onPower: onPower})
}

func applyServiceHardening(s *mgr.Service, name string) error {
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 1 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	}, 86400); err != nil {
		return fmt.Errorf("set recovery actions for %s: %w", name, err)
	}

	sdCmd := exec.Command(systemToolPath("sc.exe"), "sdset", name, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLO;;;AU)")
	sdCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := sdCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("harden service DACL for %s: %w (%s)", name, err, string(out))
	}
	return nil
}

func InstallWindowsService(name, displayName, desc, exePath string, args ...string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	cfg := mgr.Config{
		DisplayName:      displayName,
		Description:      desc,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
		BinaryPathName:   buildEscapedCommandLine(exePath, args),
	}

	if existing, err := m.OpenService(name); err == nil {
		defer existing.Close()
		if err := existing.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("update existing service %s: %w", name, err)
		}
		return applyServiceHardening(existing, name)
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

	return applyServiceHardening(s, name)
}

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

	if st, err := s.Query(); err == nil && (st.State == svc.Running || st.State == svc.StartPending) {
		return nil
	}
	return s.Start()
}

func stopAndWaitService(s *mgr.Service, timeout time.Duration) {
	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func RestartWindowsService(name string) error {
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

	stopAndWaitService(s, 8*time.Second)
	return s.Start()
}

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

func StopAndRemoveWindowsService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer s.Close()

	stopAndWaitService(s, 10*time.Second)
	return s.Delete()
}
