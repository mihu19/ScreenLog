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

// WriteShutdownAuth creates an HMAC-signed short-lived shutdown authorization file atomically
// so paired watchdog processes and Windows Services allow a password-verified stop.
func WriteShutdownAuth(dataDir, shutdownKey, reason string) error {
	if shutdownKey == "" {
		return fmt.Errorf("missing shutdown signing key")
	}
	now := time.Now().UTC().Unix()
	expiry := now + 60
	nonce, err := auth.GenerateRandomHex(12)
	if err != nil {
		return err
	}
	cleanReason := strings.ReplaceAll(strings.ReplaceAll(reason, ":", "_"), "|", "_")
	payload := fmt.Sprintf("%d:%d:%s:%s", now, expiry, nonce, cleanReason)
	sig := auth.ComputeShutdownMAC(shutdownKey, payload)
	content := fmt.Sprintf("%s|%s", payload, sig)

	dst := config.ShutdownTokenPath(dataDir)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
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

// HasValidShutdownAuth verifies whether a valid, unexpired, bounded-TTL, HMAC-signed shutdown authorization exists.
func HasValidShutdownAuth(dataDir, shutdownKey string) bool {
	if shutdownKey == "" {
		return false
	}
	raw, err := os.ReadFile(config.ShutdownTokenPath(dataDir))
	if err != nil {
		return false
	}
	parts := strings.SplitN(strings.TrimSpace(string(raw)), "|", 2)
	if len(parts) != 2 {
		return false
	}
	payload, sig := parts[0], parts[1]
	if !auth.VerifyShutdownMAC(shutdownKey, payload, sig) {
		return false
	}
	pParts := strings.SplitN(payload, ":", 4)
	if len(pParts) != 4 || pParts[2] == "" {
		return false
	}
	iat, err1 := strconv.ParseInt(pParts[0], 10, 64)
	exp, err2 := strconv.ParseInt(pParts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return false
	}
	if exp <= iat || (exp-iat) > maxShutdownTokenTTLSeconds {
		return false
	}
	now := time.Now().UTC().Unix()
	return now >= iat-5 && now <= exp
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

func isFreshHeartbeat(hb Heartbeat, maxAgeSec int64) bool {
	now := time.Now().UTC().Unix()
	age := now - hb.Timestamp
	// Reject stale OR forged far-future timestamps.
	return age >= -5 && age <= maxAgeSec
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

			if HasValidShutdownAuth(cfg.DataDir, cfg.EffectiveShutdownKey()) {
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
	if err != nil || !platform.IsProcessAlive(hb.PID) || !isFreshHeartbeat(hb, 10) {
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
				time.Sleep(2 * time.Second)
				continue
			}
			// Verify HTTP liveness if service reports running; restart if unresponsive for ~10s.
			if running {
				resp, err := httpClient.Get("http://" + cfg.BindAddr + "/api/v1/health")
				if err == nil {
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						missedHealth = 0
						continue
					}
				}
				missedHealth++
				if missedHealth >= 5 {
					missedHealth = 0
					logTamperDirect(cfg.DBPath, "WATCHDOG_RESTART", "critical",
						"Main Windows service (TimeTrackerSvc) became unresponsive to health checks; watchdog restarting service")
					_ = platform.RestartWindowsService(config.MainServiceName)
					time.Sleep(3 * time.Second)
				}
			}
		}
	}
}

// SupervisePeerServiceAndAgent runs inside TimeTrackerSvc (Session 0 SYSTEM service) to:
// 1. Restart TimeTrackerWatchdogSvc if stopped.
// 2. Launch and keep alive the interactive user-session agent (timetracker agent) in the active desktop session,
//    detecting both unexpected exits AND frozen/suspended agent threads via heartbeat supervision.
func SupervisePeerServiceAndAgent(ctx context.Context, cfgMgr *config.Manager, store *storage.Store, exePath string, lastAgentFn func() time.Time) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	var agentProc *platform.ManagedProcess
	var agentStartedAt time.Time
	var lastSpawnAttempt time.Time
	var lastErrLogged time.Time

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

			// 1. Protect paired watchdog Windows Service.
			if running, err := platform.QueryWindowsServiceRunning(config.WatchdogServiceName); err == nil && !running {
				_ = store.LogTamperEvent("WATCHDOG_RESTART", "critical",
					"Watchdog Windows service (TimeTrackerWatchdogSvc) was stopped; main service restarting it")
				_ = platform.StartWindowsService(config.WatchdogServiceName)
			}

			// 2. Supervise interactive user-session activity agent (bridges Session 0 isolation).
			agentAlive := agentProc != nil && agentProc.Alive()
			hbRecent := time.Since(lastAgentFn()) < 10*time.Second
			agentFrozen := agentAlive && time.Since(agentStartedAt) > 15*time.Second && !hbRecent

			if agentFrozen {
				_ = store.LogTamperEvent("AGENT_FROZEN", "critical",
					fmt.Sprintf("Interactive session tracker agent (pid=%d) stopped reporting heartbeats; terminating and respawning", agentProc.PID))
				_ = agentProc.Terminate()
				agentProc.Close()
				agentProc = nil
				agentAlive = false
			}

			if !agentAlive && !hbRecent && time.Since(lastSpawnAttempt) >= 3*time.Second {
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
				// Pass --managed (no --secret on CLI; agent loads agent.json from Program Files).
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
	if err == nil && platform.IsProcessAlive(hb.PID) && isFreshHeartbeat(hb, 6) {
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
