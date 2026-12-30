package watchdog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"timetracker/internal/auth"
	"timetracker/internal/config"
	"timetracker/internal/platform"
	"timetracker/internal/storage"
)

const maxShutdownTokenTTLSeconds = 65

type Heartbeat struct {
	Role      string `json:"role"`
	PID       int    `json:"pid"`
	Timestamp int64  `json:"timestamp"`
}

func WriteShutdownAuth(dataDir, shutdownKey, reason string) error {
	if shutdownKey == "" {
		return fmt.Errorf("missing shutdown signing key")
	}
	now := time.Now().UTC().Unix()
	nonce, err := auth.GenerateRandomHex(12)
	if err != nil {
		return err
	}
	cleanReason := strings.NewReplacer(":", "_", "|", "_").Replace(reason)
	payload := fmt.Sprintf("%d:%d:%s:%s", now, now+60, nonce, cleanReason)
	content := fmt.Sprintf("%s|%s", payload, auth.ComputeShutdownMAC(shutdownKey, payload))
	return atomicWriteFile(config.ShutdownTokenPath(dataDir), []byte(content))
}

func HasValidShutdownAuth(dataDir, shutdownKey string) bool {
	if shutdownKey == "" {
		return false
	}
	raw, err := os.ReadFile(config.ShutdownTokenPath(dataDir))
	if err != nil {
		return false
	}
	payload, sig, ok := strings.Cut(strings.TrimSpace(string(raw)), "|")
	if !ok || !auth.VerifyShutdownMAC(shutdownKey, payload, sig) {
		return false
	}
	parts := strings.SplitN(payload, ":", 4)
	if len(parts) != 4 || parts[2] == "" {
		return false
	}
	iat, err1 := strconv.ParseInt(parts[0], 10, 64)
	exp, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || exp <= iat || (exp-iat) > maxShutdownTokenTTLSeconds {
		return false
	}
	now := time.Now().UTC().Unix()
	return now >= iat-5 && now <= exp
}

func ClearShutdownAuth(dataDir string) {
	_ = os.Remove(config.ShutdownTokenPath(dataDir))
}

func WriteHeartbeat(dataDir, role string) error {
	b, err := json.Marshal(Heartbeat{
		Role:      role,
		PID:       os.Getpid(),
		Timestamp: time.Now().UTC().Unix(),
	})
	if err != nil {
		return err
	}
	return atomicWriteFile(config.HeartbeatPath(dataDir, role), b)
}

func ReadHeartbeat(dataDir, role string) (Heartbeat, error) {
	var hb Heartbeat
	raw, err := os.ReadFile(config.HeartbeatPath(dataDir, role))
	if err != nil {
		return hb, err
	}
	return hb, json.Unmarshal(raw, &hb)
}

func atomicWriteFile(dst string, data []byte) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(dst)
		if err2 := os.Rename(tmp, dst); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func isFreshHeartbeat(hb Heartbeat, maxAgeSec int64) bool {
	age := time.Now().UTC().Unix() - hb.Timestamp
	return age >= -5 && age <= maxAgeSec
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func RunStandaloneWatchdog(ctx context.Context, cfgMgr *config.Manager, exePath string) error {
	cfg := cfgMgr.Get()
	httpClient := &http.Client{Timeout: 1200 * time.Millisecond}
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	_ = WriteHeartbeat(cfg.DataDir, "watchdog")
	missedHealth := 0

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			cfg = cfgMgr.Get()
			_ = WriteHeartbeat(cfg.DataDir, "watchdog")

			if HasValidShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey()) {
				return nil
			}
			if isDaemonHealthy(httpClient, cfg.BindAddr, cfg.DataDir) {
				missedHealth = 0
				continue
			}

			missedHealth++
			hb, err := ReadHeartbeat(cfg.DataDir, "daemon")
			pidDead := err != nil || !platform.IsProcessAlive(hb.PID)
			if pidDead || missedHealth >= 2 {
				missedHealth = 0
				logTamperDirect(cfg.DBPath, "WATCHDOG_RESTART", "critical",
					fmt.Sprintf("Tracker daemon (pid=%d) terminated without authorization; watchdog respawning immediately", hb.PID))
				_, _ = platform.SpawnHiddenDetached(exePath, "daemon", "--data-dir", cfg.DataDir, "--from-watchdog")
				if !sleepContext(ctx, 2*time.Second) {
					return nil
				}
			}
		}
	}
}

func SuperviseWatchdogFromDaemon(ctx context.Context, cfgMgr *config.Manager, store *storage.Store, exePath string) {
	cfg := cfgMgr.Get()
	_ = WriteHeartbeat(cfg.DataDir, "daemon")

	if hb, err := ReadHeartbeat(cfg.DataDir, "watchdog"); err != nil || !platform.IsProcessAlive(hb.PID) || !isFreshHeartbeat(hb, 10) {
		_, _ = platform.SpawnHiddenDetached(exePath, "watchdog", "--data-dir", cfg.DataDir)
	}

	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg = cfgMgr.Get()
			_ = WriteHeartbeat(cfg.DataDir, "daemon")

			if HasValidShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey()) {
				return
			}
			hb, err := ReadHeartbeat(cfg.DataDir, "watchdog")
			if err != nil || !platform.IsProcessAlive(hb.PID) || !isFreshHeartbeat(hb, 10) {
				_ = store.LogTamperEvent("WATCHDOG_RESTART", "critical",
					fmt.Sprintf("Paired watchdog process (pid=%d) terminated; daemon respawning watchdog", hb.PID))
				_, _ = platform.SpawnHiddenDetached(exePath, "watchdog", "--data-dir", cfg.DataDir)
				if !sleepContext(ctx, 1500*time.Millisecond) {
					return
				}
			}
		}
	}
}

func RunServiceWatchdog(ctx context.Context, cfgMgr *config.Manager) error {
	httpClient := &http.Client{Timeout: 1500 * time.Millisecond}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	missedHealth := 0

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			cfg := cfgMgr.Get()
			if HasValidShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey()) {
				missedHealth = 0
				continue
			}
			running, err := platform.QueryWindowsServiceRunning(config.MainServiceName)
			if err == nil && !running {
				missedHealth = 0
				logTamperDirect(cfg.DBPath, "WATCHDOG_RESTART", "critical",
					"Main Windows service (TimeTrackerSvc) was stopped without authorization; watchdog restarting service")
				_ = platform.StartWindowsService(config.MainServiceName)
				if !sleepContext(ctx, 2*time.Second) {
					return nil
				}
				continue
			}
			if !running {
				continue
			}
			if httpHealthOK(httpClient, cfg.BindAddr) {
				missedHealth = 0
				continue
			}
			missedHealth++
			if missedHealth >= 5 {
				missedHealth = 0
				logTamperDirect(cfg.DBPath, "WATCHDOG_RESTART", "critical",
					"Main Windows service (TimeTrackerSvc) became unresponsive to health checks; watchdog restarting service")
				_ = platform.RestartWindowsService(config.MainServiceName)
				if !sleepContext(ctx, 3*time.Second) {
					return nil
				}
			}
		}
	}
}

// SupervisePeerServiceAndAgent keeps the paired watchdog service and the interactive
// desktop session agent alive from inside the Session 0 SYSTEM service.
func SupervisePeerServiceAndAgent(ctx context.Context, cfgMgr *config.Manager, store *storage.Store, exePath string, lastAgentFn func() time.Time) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	var (
		agentProc        *platform.ManagedProcess
		agentStartedAt   time.Time
		lastSpawnAttempt time.Time
		lastErrLogged    time.Time
	)

	defer func() {
		if agentProc != nil {
			agentProc.Close()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := cfgMgr.Get()
			if HasValidShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey()) {
				continue
			}

			if running, err := platform.QueryWindowsServiceRunning(config.WatchdogServiceName); err == nil && !running {
				_ = store.LogTamperEvent("WATCHDOG_RESTART", "critical",
					"Watchdog Windows service (TimeTrackerWatchdogSvc) was stopped; main service restarting it")
				_ = platform.StartWindowsService(config.WatchdogServiceName)
			}

			agentAlive := agentProc != nil && agentProc.Alive()
			hbRecent := time.Since(lastAgentFn()) < 10*time.Second
			if agentAlive && time.Since(agentStartedAt) > 15*time.Second && !hbRecent {
				_ = store.LogTamperEvent("AGENT_FROZEN", "critical",
					fmt.Sprintf("Interactive session tracker agent (pid=%d) stopped reporting heartbeats; terminating and respawning", agentProc.PID))
				_ = agentProc.Terminate()
				agentProc.Close()
				agentProc = nil
				agentAlive = false
			}

			if agentAlive || hbRecent || time.Since(lastSpawnAttempt) < 3*time.Second {
				continue
			}

			lastSpawnAttempt = time.Now()
			prevPID := 0
			if agentProc != nil {
				prevPID = agentProc.PID
				agentProc.Close()
				agentProc = nil
			}

			pollMs := cfg.PollIntervalMs
			if pollMs < 500 {
				pollMs = config.DefaultPollIntervalMs
			}
			proc, err := platform.LaunchInActiveUserSession(
				exePath,
				"agent",
				"--managed",
				"--bind", cfg.BindAddr,
				"--poll-ms", strconv.Itoa(pollMs),
			)
			if err == nil && proc != nil {
				if prevPID > 0 {
					_ = store.LogTamperEvent("AGENT_KILLED", "critical",
						fmt.Sprintf("Interactive session tracker agent (pid=%d) exited unexpectedly; respawned pid=%d", prevPID, proc.PID))
				}
				agentProc = proc
				agentStartedAt = time.Now()
			} else if err != nil && time.Since(lastErrLogged) >= time.Minute {
				lastErrLogged = time.Now()
				_ = store.LogTamperEvent("AGENT_LAUNCH_RETRY", "warning",
					fmt.Sprintf("Interactive session agent launch pending: %v", err))
			}
		}
	}
}

func httpHealthOK(client *http.Client, bindAddr string) bool {
	resp, err := client.Get("http://" + bindAddr + "/api/v1/health")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func isDaemonHealthy(client *http.Client, bindAddr, dataDir string) bool {
	if httpHealthOK(client, bindAddr) {
		return true
	}
	hb, err := ReadHeartbeat(dataDir, "daemon")
	return err == nil && platform.IsProcessAlive(hb.PID) && isFreshHeartbeat(hb, 6)
}

func logTamperDirect(dbPath, eventType, severity, details string) {
	st, err := storage.Open(dbPath)
	if err != nil {
		return
	}
	defer st.Close()
	_ = st.LogTamperEvent(eventType, severity, details)
}
