package watchdog

import (
	"testing"
	"time"
)

func TestShutdownAuthLifecycle(t *testing.T) {
	dir := t.TempDir()
	secret := "super-secret-internal-key"

	if HasValidShutdownAuth(dir, secret) {
		t.Fatal("should not have valid shutdown auth initially")
	}
	if err := WriteShutdownAuth(dir, secret, "test_stop"); err != nil {
		t.Fatalf("WriteShutdownAuth failed: %v", err)
	}
	if !HasValidShutdownAuth(dir, secret) {
		t.Fatal("expected valid shutdown auth with matching secret")
	}
	if HasValidShutdownAuth(dir, "wrong-secret") {
		t.Fatal("expected invalid shutdown auth with wrong secret")
	}
	ClearShutdownAuth(dir)
	if HasValidShutdownAuth(dir, secret) {
		t.Fatal("expected shutdown auth cleared")
	}
}

func TestHeartbeatReadWrite(t *testing.T) {
	dir := t.TempDir()
	if err := WriteHeartbeat(dir, "daemon"); err != nil {
		t.Fatalf("WriteHeartbeat failed: %v", err)
	}
	hb, err := ReadHeartbeat(dir, "daemon")
	if err != nil {
		t.Fatalf("ReadHeartbeat failed: %v", err)
	}
	if hb.Role != "daemon" || hb.PID <= 0 || time.Now().UTC().Unix()-hb.Timestamp > 5 {
		t.Fatalf("unexpected heartbeat: %+v", hb)
	}
}
