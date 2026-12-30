package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestValidateLoopbackBindAddr(t *testing.T) {
	for _, a := range []string{"127.0.0.1:47821", "localhost:8080", "[::1]:47821"} {
		if err := ValidateLoopbackBindAddr(a); err != nil {
			t.Errorf("expected %q to be valid, got %v", a, err)
		}
	}
	for _, a := range []string{"0.0.0.0:47821", "192.168.1.10:47821", "evil.com:47821", "127.0.0.1:0", "127.0.0.1:99999", "notanaddr"} {
		if err := ValidateLoopbackBindAddr(a); err == nil {
			t.Errorf("expected %q to be rejected", a)
		}
	}
}

func TestAgentConfigNeverExposesShutdownSigningKey(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig(dir)
	cfg.MasterPasswordHash = "$argon2id$v=19$m=65536,t=3,p=4$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	cfg.InternalSecret = "agent-secret-only"
	cfg.ShutdownSigningKey = "super-sensitive-shutdown-key"

	if err := WriteAgentConfig(dir, cfg); err != nil {
		t.Fatalf("WriteAgentConfig: %v", err)
	}
	s := mustReadString(t, AgentConfigPath(dir))
	if strings.Contains(s, cfg.ShutdownSigningKey) || strings.Contains(s, cfg.MasterPasswordHash) {
		t.Fatalf("agent.json leaked sensitive secrets: %s", s)
	}
	if cfg.EffectiveShutdownKey() != cfg.ShutdownSigningKey {
		t.Fatalf("expected EffectiveShutdownKey to return ShutdownSigningKey")
	}

	mgr, err := SaveNew(cfg)
	if err != nil {
		t.Fatalf("SaveNew: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	updated := strings.ReplaceAll(mustReadString(t, ConfigPath(dir)), "agent-secret-only", "rotated-secret-value")
	if err := os.WriteFile(ConfigPath(dir), []byte(updated), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if got := mgr.Get().InternalSecret; got != "rotated-secret-value" {
		t.Fatalf("expected Manager.Get to reload updated config, got %q", got)
	}
}

func mustReadString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}
