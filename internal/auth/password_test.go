package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}
	ok, err := VerifyPassword("CorrectHorseBatteryStaple!", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, got ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("WrongPassword123", hash)
	if err != nil || ok {
		t.Fatalf("expected invalid password rejection, got ok=%v err=%v", ok, err)
	}
}

func TestShortPasswordRejected(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected error for short password")
	}
}

func TestShutdownMAC(t *testing.T) {
	sig := ComputeShutdownMAC("secret-key", "stop:1700000000")
	if !VerifyShutdownMAC("secret-key", "stop:1700000000", sig) {
		t.Fatal("expected valid MAC")
	}
	if VerifyShutdownMAC("wrong-key", "stop:1700000000", sig) {
		t.Fatal("expected invalid MAC for wrong key")
	}
	if VerifyShutdownMAC("", "stop:1700000000", ComputeShutdownMAC("", "stop:1700000000")) {
		t.Fatal("VerifyShutdownMAC must reject empty secret")
	}
	if _, err := VerifyPassword("anything", "$argon2id$v=19$m=999999999,t=0,p=0$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err == nil {
		t.Fatal("expected out-of-bounds PHC parameters to be rejected")
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter()
	for i := 0; i < 4; i++ {
		rl.RecordFailure()
		if err := rl.Check(); err != nil {
			t.Fatalf("should not lock before 5 failures, failed at %d: %v", i+1, err)
		}
	}
	rl.RecordFailure()
	if err := rl.Check(); err == nil {
		t.Fatal("expected lockout on 5th failure")
	}
	rl.RecordSuccess()
	if err := rl.Check(); err != nil {
		t.Fatalf("expected unlock after success: %v", err)
	}
}
