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

type Heartbeat struct {
	Role      string `json:"role"`
	PID       int    `json:"pid"`
	Timestamp int64  `json:"timestamp"`
}

// WriteShutdownAuth creates an HMAC-signed short-lived shutdown authorization file
// so paired watchdog processes and Windows Services allow a password-verified stop.
func WriteShutdownAuth(dataDir, internalSecret, reason string) error {
	expiry := time.Now().UTC().Add(60 * time.Second).Unix()
	payload := fmt.Sprintf("%d:%s", expiry, reason)
	sig := auth.ComputeShutdownMAC(internalSecret, payload)
	content := fmt.Sprintf("%s|%s", payload, sig)
	return os.WriteFile(config.ShutdownTokenPath(dataDir), []byte(content), 0o600)
}

// HasValidShutdownAuth verifies whether a valid, unexpired, HMAC-signed shutdown authorization exists.
func HasValidShutdownAuth(dataDir, internalSecret string) bool {
	raw, err := os.ReadFile(config.ShutdownTokenPath(dataDir))
	if err != nil {
		return false
	}
	parts := strings.SplitN(strings.TrimSpace(string(raw)), "|", 2)
	if len(parts) != 2 {
		return false
	}
	payload, sig := parts[0], parts[1]
	if !auth.VerifyShutdownMAC(internalSecret, payload, sig) {
		return false
	}
	pParts := strings.SplitN(payload, ":", 2)
	if len(pParts) < 1 {
		return false
	}
	exp, err := strconv.ParseInt(pParts[0], 10, 64)
	if err != nil {
		return false
	}
	return time.Now().UTC().Unix() <= exp
}

// ClearShutdownAuth removes any prior shutdown authorization file upon fresh launch.
func ClearShutdownAuth(dataDir string) {
	_ = os.Remove(config.ShutdownTokenPath(dataDir))
}

// WriteHeartbeat updates the role's PID + timestamp heartbeat file atomically.
func WriteHeartbeat(dataDir, role string) error {
	hb := Heartbeat{
		Role:      role,
		PID:       os.Getpid(),
		Timestamp: time.Now().UTC().Unix(),
	}
	b, err := json.Marshal(hb)
	if err != nil {
		return err
	}
	path := config.HeartbeatPath(dataDir, role)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		_ = os.Rename(tmp, path)
	}
	return nil
}

// ReadHeartbeat reads a peer's heartbeat file.
func ReadHeartbeat(dataDir, role string) (Heartbeat, error) {
	var hb Heartbeat
	raw, err := os.ReadFile(config.HeartbeatPath(dataDir, role))
	if err != nil {
		return hb, err
	}
	err = json.Unmarshal(raw, &hb)
	return hb, err
}

// RunStandaloneWatchdog runs the paired watchdog process that monitors the main tracker daemon
// and respawns it within ~2 seconds if terminated without master-password authorization.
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

			if HasValidShutdownAuth(cfg.DataDir, cfg.InternalSecret) {
				// Authorized shutdown requested via master password: exit watchdog cleanly too.
				return nil
			}

			daemonAlive := isDaemonHealthy(httpClient, cfg.BindAddr, cfg.DataDir)
			if daemonAlive {
				missedHealth = 0
				continue
			}

			missedHealth++
			// Respawn immediately if PID is confirmed dead, or after 2 consecutive failed health probes (~3s).
			hb, err := ReadHeartbeat(cfg.DataDir, "daemon")
			pidDead := err != nil || !platform.IsProcessAlive(hb.PID)

			if pidDead || missedHealth >= 2 {
				missedHealth = 0
				logTamperDirect(cfg.DBPath, "WATCHDOG_RESTART", "critical",
					fmt.Sprintf("Tracker daemon (pid=%d) terminated without authorization; watchdog respawning immediately", hb.PID))
				_, _ = platform.SpawnHiddenDetached(exePath, "daemon", "--data-dir", cfg.DataDir, "--from-watchdog")
				// Give spawned daemon a short grace period to bind its HTTP socket.
				time.Sleep(2 * time.Second)
			}
		}
	}
}

// SuperviseWatchdogFromDaemon runs inside the main daemon to watch the paired standalone watchdog
// and respawn it if someone kills the watchdog first.
func SuperviseWatchdogFromDaemon(ctx context.Context, cfgMgr *config.Manager, store *storage.Store, exePath string) {
	cfg := cfgMgr.Get()
	_ = WriteHeartbeat(cfg.DataDir, "daemon")

	// Ensure watchdog is running on startup.
	hb, err := ReadHeartbeat(cfg.DataDir, "watchdog")
	if err != nil || !platform.IsProcessAlive(hb.PID) {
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

			if HasValidShutdownAuth(cfg.DataDir, cfg.InternalSecret) {
				return
			}
			hb, err := ReadHeartbeat(cfg.DataDir, "watchdog")
			if err != nil || !platform.IsProcessAlive(hb.PID) || time.Now().UTC().Unix()-hb.Timestamp > 10 {
				_ = store.LogTamperEvent("WATCHDOG_RESTART", "critical",
					fmt.Sprintf("Paired watchdog process (pid=%d) terminated; daemon respawning watchdog", hb.PID))
				_, _ = platform.SpawnHiddenDetached(exePath, "watchdog", "--data-dir", cfg.DataDir)
				time.Sleep(1500 * time.Millisecond)
			}
		}
	}
}

// RunServiceWatchdog runs inside TimeTrackerWatchdogSvc (Windows Service) to protect TimeTrackerSvc.
func RunServiceWatchdog(ctx context.Context, cfgMgr *config.Manager) error {
	httpClient := &http.Client{Timeout: 1500 * time.Millisecond}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			cfg := cfgMgr.Get()
			if HasValidShutdownAuth(cfg.DataDir, cfg.InternalSecret) {
				continue
			}
			running, err := platform.QueryWindowsServiceRunning(config.MainServiceName)
			if err == nil && !running {
				logTamperDirect(cfg.DBPath, "WATCHDOG_RESTART", "critical",
					"Main Windows service (TimeTrackerSvc) was stopped without authorization; watchdog restarting service")
				_ = platform.StartWindowsService(config.MainServiceName)
				time.Sleep(2 * time.Second)
				continue
			}
			// Also verify HTTP liveness if service reports running.
			if running {
				resp, err := httpClient.Get("http://" + cfg.BindAddr + "/api/v1/health")
				if err == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}
}

// SupervisePeerServiceAndAgent runs inside TimeTrackerSvc (Session 0 SYSTEM service) to:
// 1. Restart TimeTrackerWatchdogSvc if stopped.
// 2. Launch and keep alive the interactive user-session agent (timetracker agent) in the active desktop session.
func SupervisePeerServiceAndAgent(ctx context.Context, cfgMgr *config.Manager, store *storage.Store, exePath string, lastAgentFn func() time.Time) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	var lastAgentPID int
	var lastSpawnAttempt time.Time
	var lastErrLogged time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := cfgMgr.Get()
			if HasValidShutdownAuth(cfg.DataDir, cfg.InternalSecret) {
				continue
			}

			// 1. Protect paired watchdog Windows Service.
			if running, err := platform.QueryWindowsServiceRunning(config.WatchdogServiceName); err == nil && !running {
				_ = store.LogTamperEvent("WATCHDOG_RESTART", "critical",
					"Watchdog Windows service (TimeTrackerWatchdogSvc) was stopped; main service restarting it")
				_ = platform.StartWindowsService(config.WatchdogServiceName)
			}

			// 2. Supervise interactive user-session activity agent (bridges Session 0 isolation).
			agentAlive := lastAgentPID > 0 && platform.IsProcessAlive(lastAgentPID)
			hbRecent := time.Since(lastAgentFn()) < 8*time.Second

			if !agentAlive && !hbRecent && time.Since(lastSpawnAttempt) >= 3*time.Second {
				lastSpawnAttempt = time.Now()
				wasRunning := lastAgentPID > 0
				pollMs := cfg.PollIntervalMs
				if pollMs < 500 {
					pollMs = config.DefaultPollIntervalMs
				}
				cmdLine := fmt.Sprintf(`"%s" agent --bind "%s" --poll-ms %d --secret "%s"`,
					exePath, cfg.BindAddr, pollMs, cfg.InternalSecret)
				pid, err := platform.LaunchInActiveUserSession(exePath, cmdLine)
				if err == nil && pid > 0 {
					if wasRunning {
						_ = store.LogTamperEvent("AGENT_KILLED", "critical",
							fmt.Sprintf("Interactive session tracker agent (pid=%d) exited unexpectedly; respawned pid=%d", lastAgentPID, pid))
					}
					lastAgentPID = pid
				} else if err != nil && time.Since(lastErrLogged) >= time.Minute {
					lastErrLogged = time.Now()
					_ = store.LogTamperEvent("AGENT_LAUNCH_RETRY", "warning",
						fmt.Sprintf("Interactive session agent launch pending: %v", err))
				}
			}
		}
	}
}

func isDaemonHealthy(client *http.Client, bindAddr, dataDir string) bool {
	resp, err := client.Get("http://" + bindAddr + "/api/v1/health")
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true
		}
	}
	hb, err := ReadHeartbeat(dataDir, "daemon")
	if err == nil && platform.IsProcessAlive(hb.PID) && time.Now().UTC().Unix()-hb.Timestamp <= 6 {
		return true
	}
	return false
}

func logTamperDirect(dbPath, eventType, severity, details string) {
	st, err := storage.Open(dbPath)
	if err != nil {
		return
	}
	defer st.Close()
	_ = st.LogTamperEvent(eventType, severity, details)
}
