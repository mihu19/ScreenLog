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
	"strings"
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
	ErrNotConfigured   = errors.New("master password is not configured; run 'timetracker setup' first")
	ErrInvalidBindAddr = errors.New("bind address must be a valid loopback host:port (127.0.0.1, localhost, or ::1)")
	ErrMissingSecret   = errors.New("configuration is missing internal_secret")
)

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

// EffectiveShutdownKey returns the dedicated shutdown signing key, falling back
// to InternalSecret only for pre-upgrade configs.
func (c Config) EffectiveShutdownKey() string {
	if c.ShutdownSigningKey != "" {
		return c.ShutdownSigningKey
	}
	return c.InternalSecret
}

func ValidateLoopbackBindAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrInvalidBindAddr
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ErrInvalidBindAddr
	}
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return nil
	default:
		return ErrInvalidBindAddr
	}
}

type Manager struct {
	mu      sync.RWMutex
	path    string
	dataDir string
	cfg     Config
	modTime time.Time
	size    int64
}

// ServiceDataDir returns the fixed Windows Service directory, ignoring user env overrides.
func ServiceDataDir() string {
	if runtime.GOOS == "windows" {
		if progData := os.Getenv("ProgramData"); progData != "" {
			return filepath.Join(progData, "TimeTracker")
		}
		return `C:\ProgramData\TimeTracker`
	}
	return "./data"
}

func DefaultDataDir() string {
	if env := os.Getenv("TIMETRACKER_DATA_DIR"); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		if progData := os.Getenv("ProgramData"); progData != "" {
			svcDir := filepath.Join(progData, "TimeTracker")
			if _, err := os.Stat(filepath.Join(svcDir, "config.json")); err == nil {
				return svcDir
			}
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "./data"
	}
	portableDir := filepath.Join(filepath.Dir(exe), "data")
	if _, err := os.Stat(filepath.Join(portableDir, "config.json")); err == nil {
		return portableDir
	}
	if runtime.GOOS == "windows" {
		if pf := os.Getenv("ProgramFiles"); pf != "" && len(exe) >= len(pf) && strings.EqualFold(filepath.Clean(exe[:len(pf)]), filepath.Clean(pf)) {
			if progData := os.Getenv("ProgramData"); progData != "" {
				return filepath.Join(progData, "TimeTracker")
			}
		}
	}
	return portableDir
}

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
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, time.Time{}, 0, ErrNotConfigured
		}
		return Config{}, time.Time{}, 0, fmt.Errorf("stat config %s: %w", cfgPath, err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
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
	if err := atomicWriteFile(m.path, data, 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if fi, err := os.Stat(m.path); err == nil {
		m.modTime = fi.ModTime()
		m.size = fi.Size()
	}
	return nil
}

func atomicWriteFile(dst string, data []byte, perm os.FileMode) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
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

// AgentConfig exposes only low-privilege loopback settings to the desktop session agent.
type AgentConfig struct {
	BindAddr       string `json:"bind_addr"`
	InternalSecret string `json:"internal_secret"`
	PollIntervalMs int    `json:"poll_interval_ms"`
}

func AgentConfigPath(exeDir string) string {
	return filepath.Join(exeDir, "agent.json")
}

func normalizeAgentConfig(ac AgentConfig) AgentConfig {
	if ValidateLoopbackBindAddr(ac.BindAddr) != nil {
		ac.BindAddr = DefaultBindAddr
	}
	if ac.PollIntervalMs < 500 {
		ac.PollIntervalMs = DefaultPollIntervalMs
	}
	return ac
}

func WriteAgentConfig(exeDir string, cfg Config) error {
	if exeDir == "" {
		return nil
	}
	ac := normalizeAgentConfig(AgentConfig{
		BindAddr:       cfg.BindAddr,
		InternalSecret: cfg.InternalSecret,
		PollIntervalMs: cfg.PollIntervalMs,
	})
	data, err := json.MarshalIndent(ac, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(AgentConfigPath(exeDir), data, 0o644)
}

func LoadAgentConfig(exeDir, dataDir string) (AgentConfig, error) {
	if exeDir != "" {
		if b, err := os.ReadFile(AgentConfigPath(exeDir)); err == nil {
			var ac AgentConfig
			if err := json.Unmarshal(b, &ac); err == nil && ac.InternalSecret != "" {
				return normalizeAgentConfig(ac), nil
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
