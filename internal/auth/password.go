package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	// Argon2id parameters following OWASP strong interactive recommendations
	// while keeping verification fast (<150ms) and memory bounded (64 MiB).
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	saltLen             = 16

	MinPasswordLength = 8
)

var (
	ErrInvalidHashFormat = errors.New("invalid password hash format")
	ErrPasswordTooShort  = errors.New("master password must be at least 8 characters")
	ErrRateLimited       = errors.New("too many failed password attempts; try again later")
)

// HashPassword generates a salted Argon2id PHC string for the given master password.
func HashPassword(password string) (string, error) {
	if len(password) < MinPasswordLength {
		return "", ErrPasswordTooShort
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword compares a plaintext password against a stored Argon2id PHC hash in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidHashFormat
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrInvalidHashFormat
	}
	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, ErrInvalidHashFormat
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidHashFormat
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, ErrInvalidHashFormat
	}
	computed := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

// GenerateRandomHex creates a cryptographically secure random hex token of nBytes entropy.
func GenerateRandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ComputeShutdownMAC signs a shutdown authorization payload using the per-install secret.
func ComputeShutdownMAC(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyShutdownMAC checks a shutdown token signature in constant time.
func VerifyShutdownMAC(secret, payload, sigHex string) bool {
	expected := ComputeShutdownMAC(secret, payload)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(sigHex)) == 1
}

// ConstantTimeTokenEqual compares two secret tokens safely.
func ConstantTimeTokenEqual(a, b string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// RateLimiter prevents brute-force password attacks with exponential backoff after failures.
type RateLimiter struct {
	mu           sync.Mutex
	failures     int
	lockedUntil  time.Time
	maxFreeTries int
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{maxFreeTries: 5}
}

func (r *RateLimiter) Check() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Now().Before(r.lockedUntil) {
		remaining := time.Until(r.lockedUntil).Round(time.Second)
		return fmt.Errorf("%w (%s remaining)", ErrRateLimited, remaining)
	}
	return nil
}

func (r *RateLimiter) RecordFailure() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures++
	if r.failures >= r.maxFreeTries {
		exp := r.failures - r.maxFreeTries
		if exp > 6 {
			exp = 6
		}
		lockDuration := time.Duration(5<<exp) * time.Second // 5s, 10s, 20s ... up to 320s
		r.lockedUntil = time.Now().Add(lockDuration)
	}
}

func (r *RateLimiter) RecordSuccess() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = 0
	r.lockedUntil = time.Time{}
}

// SessionStore manages authenticated dashboard sessions in memory.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[string]time.Time
	ttl      time.Duration
}

func NewSessionStore(ttl time.Duration) *SessionStore {
	return &SessionStore{
		sessions: make(map[string]time.Time),
		ttl:      ttl,
	}
}

func (s *SessionStore) Create() (string, error) {
	tok, err := GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	s.sessions[tok] = time.Now().Add(s.ttl)
	return tok, nil
}

func (s *SessionStore) Validate(tok string) bool {
	if tok == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[tok]
	if !ok || time.Now().After(exp) {
		delete(s.sessions, tok)
		return false
	}
	// Sliding expiration while actively browsing dashboard.
	s.sessions[tok] = time.Now().Add(s.ttl)
	return true
}

func (s *SessionStore) Revoke(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, tok)
}

func (s *SessionStore) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = make(map[string]time.Time)
}

func (s *SessionStore) pruneLocked() {
	now := time.Now()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
}
