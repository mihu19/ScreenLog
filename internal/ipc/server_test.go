package ipc

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"timetracker/internal/auth"
	"timetracker/internal/config"
	"timetracker/internal/storage"
	"timetracker/internal/tracker"
)

func startTestIPCServer(t *testing.T) (string, *config.Manager, *storage.Store, func()) {
	t.Helper()
	dir := t.TempDir()
	hash, err := auth.HashPassword("MasterPass123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// Pick an ephemeral loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg := config.DefaultConfig(dir)
	cfg.BindAddr = addr
	cfg.MasterPasswordHash = hash
	cfg.InternalSecret = "agent-only-secret-0123456789abcdef"
	cfg.ShutdownSigningKey = "shutdown-only-key-fedcba9876543210"
	cfgMgr, err := config.SaveNew(cfg)
	if err != nil {
		t.Fatalf("SaveNew: %v", err)
	}

	st, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}

	eng := tracker.NewEngine(st, cfgMgr, nil)
	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(cfgMgr, st, eng, cancel)

	go func() {
		_ = srv.Start(ctx)
	}()

	// Wait until server is ready.
	client := NewClient(addr, cfg.InternalSecret)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if client.Healthy() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !client.Healthy() {
		cancel()
		_ = st.Close()
		t.Fatalf("IPC server did not start on %s", addr)
	}

	cleanup := func() {
		cancel()
		time.Sleep(50 * time.Millisecond)
		eng.Shutdown()
		_ = st.Close()
	}
	return addr, cfgMgr, st, cleanup
}

func TestIPCBlocksDNSRebindingAndBrowserHeaders(t *testing.T) {
	addr, _, _, cleanup := startTestIPCServer(t)
	defer cleanup()

	hc := &http.Client{Timeout: 3 * time.Second}

	// 1. DNS rebinding Host header must be rejected with 403.
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/status", nil)
	req.Host = "attacker.example:47821"
	req.Header.Set(LocalGUIHeader, "1")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS rebinding Host header, got %d", resp.StatusCode)
	}

	// 2. Browser Origin / Sec-Fetch-Site headers must be rejected with 403.
	for _, hdr := range [][2]string{
		{"Origin", "https://evil.example"},
		{"Referer", "https://evil.example/page"},
		{"Sec-Fetch-Site", "same-origin"},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/status", nil)
		req.Header.Set(LocalGUIHeader, "1")
		req.Header.Set(hdr[0], hdr[1])
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("request with %s failed: %v", hdr[0], err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when header %s is present, got %d", hdr[0], resp.StatusCode)
		}
	}

	// 3. Legitimate local request from our own process with valid Host succeeds.
	reqOK, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/status", nil)
	reqOK.Header.Set(LocalGUIHeader, "1")
	respOK, err := hc.Do(reqOK)
	if err != nil {
		t.Fatalf("valid local request failed: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for legitimate local request, got %d", respOK.StatusCode)
	}
}

func TestIPCExportValidationAndPersistentRateLimit(t *testing.T) {
	addr, cfgMgr, st, cleanup := startTestIPCServer(t)
	defer cleanup()

	hc := &http.Client{Timeout: 5 * time.Second}

	// Invalid export kind must return 400 (blocks Content-Disposition injection).
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/export?format=csv&kind=bad%22%3Bfilename%3Dx.exe", nil)
	req.Header.Set(LocalGUIHeader, "1")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("export request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid export kind, got %d", resp.StatusCode)
	}

	// Trigger 5 failed password attempts to lock out.
	for i := 0; i < 5; i++ {
		r, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/api/v1/control/pause", strings.NewReader(`{}`))
		r.Header.Set("X-TT-Master-Password", "wrong-password")
		rp, err := hc.Do(r)
		if err != nil {
			t.Fatalf("pause attempt %d failed: %v", i, err)
		}
		_ = rp.Body.Close()
		if rp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, rp.StatusCode)
		}
	}

	// 6th attempt must be rate-limited (429) and persisted in SQLite app_meta.
	r6, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/api/v1/control/pause", strings.NewReader(`{}`))
	r6.Header.Set("X-TT-Master-Password", "MasterPass123!")
	rp6, err := hc.Do(r6)
	if err != nil {
		t.Fatalf("6th attempt failed: %v", err)
	}
	_ = rp6.Body.Close()
	if rp6.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failures, got %d", rp6.StatusCode)
	}

	// A brand-new persistent RateLimiter backed by the same DB must also stay locked out.
	freshLimiter := auth.NewPersistentRateLimiter(st)
	if err := freshLimiter.Check(); err == nil {
		t.Fatalf("expected fresh persistent rate limiter to remain locked after restart")
	}

	// Ensure config reload sees external password changes immediately.
	newHash, _ := auth.HashPassword("RotatedPass999!")
	rawCfg := cfgMgr.Get()
	rawCfg.MasterPasswordHash = newHash
	// Simulate CLI writing config.json directly.
	if err := os.WriteFile(config.ConfigPath(rawCfg.DataDir), []byte(`{"master_password_hash":"`+newHash+`","internal_secret":"`+rawCfg.InternalSecret+`","bind_addr":"`+rawCfg.BindAddr+`"}`), 0o600); err != nil {
		t.Fatalf("write updated config: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if got := cfgMgr.Get().MasterPasswordHash; got != newHash {
		t.Fatalf("expected config.Manager.Get to auto-reload rotated password hash")
	}
}
