package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const (
	DefaultBindAddr         = "127.0.0.1:47821"
	DefaultPollIntervalMs   = 1500
	DefaultIdleThresholdSec = 180
	DefaultRetentionDays    = 30
	DefaultCheckpointSec    = 15

	MainServiceName     = "TimeTrackerSvc"
	WatchdogServiceName = "TimeTrackerWatchdogSvc"
)

var (
	ErrNotConfigured    = errors.New("master password is not configured; run 'timetracker setup' first")
	ErrInvalidBindAddr  = errors.New("bind address must be a valid loopback host:port (127.0.0.1, localhost, or ::1)")
	ErrMissingSecret    = errors.New("configuration is missing internal_secret")
)

// Config holds the non-plaintext protected configuration for TimeTracker.
// No plaintext passwords are ever stored here.
type Config struct {
	Version              int    `json:"version"`
	MasterPasswordHash   string `json:"master_password_hash"`
	InternalSecret       string `json:"internal_secret"`
	ShutdownSigningKey   string `json:"shutdown_signing_key,omitempty"`
	BindAddr             string `json:"bind_addr"`
	DataDir              string `json:"data_dir"`
	DBPath               string `json:"db_path"`
	PollIntervalMs       int    `json:"poll_interval_ms"`
	IdleThresholdSeconds int    `json:"idle_threshold_seconds"`
	RetentionDays        int    `json:"retention_days"`
	CheckpointSeconds    int    `json:"checkpoint_seconds"`
	ServiceMode          bool   `json:"service_mode"`
}

// EffectiveShutdownKey returns the dedicated shutdown signing key (never exposed to the
// unprivileged desktop agent), falling back to InternalSecret only for pre-upgrade configs.
func (c Config) EffectiveShutdownKey() string {
	if c.ShutdownSigningKey != "" {
		return c.ShutdownSigningKey
	}
	return c.InternalSecret
}

// ValidateLoopbackBindAddr ensures addr is a valid loopback host:port.
func ValidateLoopbackBindAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrInvalidBindAddr
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ErrInvalidBindAddr
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return ErrInvalidBindAddr
	}
	return nil
}

// Manager provides thread-safe access, disk reload detection, and atomic persistence for Config.
type Manager struct {
	mu      sync.RWMutex
	path    string
	dataDir string
	cfg     Config
	modTime time.Time
	size    int64
}

// ServiceDataDir returns the fixed Windows Service data directory (%ProgramData%\TimeTracker),
// intentionally ignoring user-controlled environment variables like TIMETRACKER_DATA_DIR.
func ServiceDataDir() string {
	if runtime.GOOS == "windows" {
		if progData := os.Getenv("ProgramData"); progData != "" {
			return filepath.Join(progData, "TimeTracker")
		}
		return `C:\ProgramData\TimeTracker`
	}
	return "./data"
}

// DefaultDataDir determines the appropriate data directory.
// Priority: TIMETRACKER_DATA_DIR env -> ProgramData (if exists/service) -> executable-adjacent portable data folder.
func DefaultDataDir() string {
	if env := os.Getenv("TIMETRACKER_DATA_DIR"); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		progData := os.Getenv("ProgramData")
		if progData != "" {
			svcDir := filepath.Join(progData, "TimeTracker")
			if _, err := os.Stat(filepath.Join(svcDir, "config.json")); err == nil {
				return svcDir
			}
		}
	}
	exe, err := os.Executable()
	if err == nil {
		portableDir := filepath.Join(filepath.Dir(exe), "data")
		if _, err := os.Stat(filepath.Join(portableDir, "config.json")); err == nil {
			return portableDir
		}
		if runtime.GOOS == "windows" {
			pf := os.Getenv("ProgramFiles")
			if pf != "" && len(exe) >= len(pf) && filepath.Clean(exe[:len(pf)]) == filepath.Clean(pf) {
				if progData := os.Getenv("ProgramData"); progData != "" {
					return filepath.Join(progData, "TimeTracker")
				}
			}
		}
		return portableDir
	}
	return "./data"
}

// DefaultConfig returns a Config populated with safe defaults.
func DefaultConfig(dataDir string) Config {
	if dataDir == "" {
		dataDir = DefaultDataDir()
	}
	return Config{
		Version:              1,
		BindAddr:             DefaultBindAddr,
		DataDir:              dataDir,
		DBPath:               filepath.Join(dataDir, "activity.db"),
		PollIntervalMs:       DefaultPollIntervalMs,
		IdleThresholdSeconds: DefaultIdleThresholdSec,
		RetentionDays:        DefaultRetentionDays,
		CheckpointSeconds:    DefaultCheckpointSec,
	}
}

func ConfigPath(dataDir string) string {
	if dataDir == "" {
		dataDir = DefaultDataDir()
	}
	return filepath.Join(dataDir, "config.json")
}

func ShutdownTokenPath(dataDir string) string {
	return filepath.Join(dataDir, ".shutdown_auth")
}

func HeartbeatPath(dataDir, role string) string {
	return filepath.Join(dataDir, fmt.Sprintf(".hb_%s.json", role))
}

func readConfigFile(cfgPath, dataDir string) (Config, time.Time, int64, error) {
	fi, err := os.Stat(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, time.Time{}, 0, ErrNotConfigured
		}
		return Config{}, time.Time{}, 0, fmt.Errorf("stat config %s: %w", cfgPath, err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, time.Time{}, 0, ErrNotConfigured
		}
		return Config{}, time.Time{}, 0, fmt.Errorf("read config %s: %w", cfgPath, err)
	}
	cfg := DefaultConfig(dataDir)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, time.Time{}, 0, fmt.Errorf("parse config %s: %w", cfgPath, err)
	}
	if cfg.MasterPasswordHash == "" {
		return Config{}, time.Time{}, 0, ErrNotConfigured
	}
	cfg.DataDir = dataDir
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(dataDir, "activity.db")
	}
	if ValidateLoopbackBindAddr(cfg.BindAddr) != nil {
		cfg.BindAddr = DefaultBindAddr
	}
	if cfg.PollIntervalMs < 500 {
		cfg.PollIntervalMs = DefaultPollIntervalMs
	}
	if cfg.IdleThresholdSeconds < 30 {
		cfg.IdleThresholdSeconds = DefaultIdleThresholdSec
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = DefaultRetentionDays
	}
	if cfg.CheckpointSeconds < 5 {
		cfg.CheckpointSeconds = DefaultCheckpointSec
	}
	return cfg, fi.ModTime(), fi.Size(), nil
}

// Load reads config.json from dataDir and returns a Manager.
func Load(dataDir string) (*Manager, error) {
	if dataDir == "" {
		dataDir = DefaultDataDir()
	}
	cfgPath := ConfigPath(dataDir)
	cfg, modTime, size, err := readConfigFile(cfgPath, dataDir)
	if err != nil {
		return nil, err
	}
	return &Manager{
		path:    cfgPath,
		dataDir: dataDir,
		cfg:     cfg,
		modTime: modTime,
		size:    size,
	}, nil
}

// SaveNew writes an initial Config atomically with restrictive permissions.
func SaveNew(cfg Config) (*Manager, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDataDir()
	}
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(cfg.DataDir, "activity.db")
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = DefaultBindAddr
	}
	if err := ValidateLoopbackBindAddr(cfg.BindAddr); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	m := &Manager{
		path:    ConfigPath(cfg.DataDir),
		dataDir: cfg.DataDir,
		cfg:     cfg,
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) reloadIfChangedLocked() {
	fi, err := os.Stat(m.path)
	if err != nil {
		return
	}
	if !fi.ModTime().Equal(m.modTime) || fi.Size() != m.size {
		if cfg, modTime, size, err := readConfigFile(m.path, m.dataDir); err == nil {
			m.cfg = cfg
			m.modTime = modTime
			m.size = size
		}
	}
}

func (m *Manager) Get() Config {
	m.mu.RLock()
	fi, err := os.Stat(m.path)
	changed := err == nil && (!fi.ModTime().Equal(m.modTime) || fi.Size() != m.size)
	if !changed {
		cfg := m.cfg
		m.mu.RUnlock()
		return cfg
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChangedLocked()
	return m.cfg
}

func (m *Manager) Update(fn func(*Config) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadIfChangedLocked()
	next := m.cfg
	if err := fn(&next); err != nil {
		return err
	}
	if err := ValidateLoopbackBindAddr(next.BindAddr); err != nil {
		return err
	}
	m.cfg = next
	return m.saveLocked()
}

func (m *Manager) saveLocked() error {
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, m.path); err != nil {
		_ = os.Remove(m.path)
		if err2 := os.Rename(tmp, m.path); err2 != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("replace config: %w", err2)
		}
	}
	if fi, err := os.Stat(m.path); err == nil {
		m.modTime = fi.ModTime()
		m.size = fi.Size()
	}
	return nil
}

// AgentConfig contains ONLY the low-privilege loopback parameters needed by the
// interactive desktop session agent (never MasterPasswordHash or ShutdownSigningKey).
type AgentConfig struct {
	BindAddr       string `json:"bind_addr"`
	InternalSecret string `json:"internal_secret"`
	PollIntervalMs int    `json:"poll_interval_ms"`
}

func AgentConfigPath(exeDir string) string {
	return filepath.Join(exeDir, "agent.json")
}

// WriteAgentConfig writes agent.json into exeDir (readable by Users:(RX) in Program Files)
// so the non-elevated interactive desktop session agent can connect without reading ProgramData.
func WriteAgentConfig(exeDir string, cfg Config) error {
	if exeDir == "" {
		return nil
	}
	ac := AgentConfig{
		BindAddr:       cfg.BindAddr,
		InternalSecret: cfg.InternalSecret,
		PollIntervalMs: cfg.PollIntervalMs,
	}
	if ValidateLoopbackBindAddr(ac.BindAddr) != nil {
		ac.BindAddr = DefaultBindAddr
	}
	if ac.PollIntervalMs < 500 {
		ac.PollIntervalMs = DefaultPollIntervalMs
	}
	data, err := json.MarshalIndent(ac, "", "  ")
	if err != nil {
		return err
	}
	dst := AgentConfigPath(exeDir)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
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

// LoadAgentConfig loads agent connection settings from agent.json next to the binary
// or falls back to config.json in dataDir.
func LoadAgentConfig(exeDir, dataDir string) (AgentConfig, error) {
	if exeDir != "" {
		if b, err := os.ReadFile(AgentConfigPath(exeDir)); err == nil {
			var ac AgentConfig
			if err := json.Unmarshal(b, &ac); err == nil && ac.InternalSecret != "" {
				if ValidateLoopbackBindAddr(ac.BindAddr) != nil {
					ac.BindAddr = DefaultBindAddr
				}
				if ac.PollIntervalMs < 500 {
					ac.PollIntervalMs = DefaultPollIntervalMs
				}
				return ac, nil
			}
		}
	}
	mgr, err := Load(dataDir)
	if err != nil {
		return AgentConfig{}, err
	}
	c := mgr.Get()
	return AgentConfig{
		BindAddr:       c.BindAddr,
		InternalSecret: c.InternalSecret,
		PollIntervalMs: c.PollIntervalMs,
	}, nil
}
