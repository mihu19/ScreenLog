package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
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
	ErrNotConfigured = errors.New("master password is not configured; run 'timetracker setup' first")
)

// Config holds the non-plaintext protected configuration for TimeTracker.
// No plaintext passwords are ever stored here.
type Config struct {
	Version              int    `json:"version"`
	MasterPasswordHash   string `json:"master_password_hash"`
	InternalSecret       string `json:"internal_secret"`
	BindAddr             string `json:"bind_addr"`
	DataDir              string `json:"data_dir"`
	DBPath               string `json:"db_path"`
	PollIntervalMs       int    `json:"poll_interval_ms"`
	IdleThresholdSeconds int    `json:"idle_threshold_seconds"`
	RetentionDays        int    `json:"retention_days"`
	CheckpointSeconds    int    `json:"checkpoint_seconds"`
	ServiceMode          bool   `json:"service_mode"`
}

// Manager provides thread-safe access and atomic persistence for Config.
type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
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

// Load reads config.json from dataDir and returns a Manager.
func Load(dataDir string) (*Manager, error) {
	if dataDir == "" {
		dataDir = DefaultDataDir()
	}
	cfgPath := ConfigPath(dataDir)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotConfigured
		}
		return nil, fmt.Errorf("read config %s: %w", cfgPath, err)
	}
	cfg := DefaultConfig(dataDir)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", cfgPath, err)
	}
	if cfg.MasterPasswordHash == "" {
		return nil, ErrNotConfigured
	}
	cfg.DataDir = dataDir
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(dataDir, "activity.db")
	}
	if cfg.BindAddr == "" {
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
	return &Manager{path: cfgPath, cfg: cfg}, nil
}

// SaveNew writes an initial Config atomically with restrictive permissions.
func SaveNew(cfg Config) (*Manager, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDataDir()
	}
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(cfg.DataDir, "activity.db")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	m := &Manager{
		path: ConfigPath(cfg.DataDir),
		cfg:  cfg,
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) Get() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Manager) Update(fn func(*Config) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cfg
	if err := fn(&next); err != nil {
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
	return nil
}

// AgentConfig contains only the non-sensitive loopback parameters needed by the
// interactive desktop session agent (no password hash or SQLite path).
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
	if ac.BindAddr == "" {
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
				if ac.BindAddr == "" {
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
