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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	MaxPasswordBytes  = 1024

	minArgonMemory  uint32 = 8 * 1024   // 8 MiB
	maxArgonMemory  uint32 = 256 * 1024 // 256 MiB
	minArgonTime    uint32 = 1
	maxArgonTime    uint32 = 10
	minArgonThreads uint8  = 1
	maxArgonThreads uint8  = 8
)

var (
	ErrInvalidHashFormat = errors.New("invalid password hash format")
	ErrPasswordTooShort  = errors.New("master password must be at least 8 characters")
	ErrPasswordTooLong   = errors.New("master password exceeds maximum length")
	ErrRateLimited       = errors.New("too many failed password attempts; try again later")
)

// HashPassword generates a salted Argon2id PHC string for the given master password.
func HashPassword(password string) (string, error) {
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return "", ErrPasswordTooShort
	}
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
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
	if len(password) > MaxPasswordBytes {
		return false, nil
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, ErrInvalidHashFormat
	}
	if !strings.HasPrefix(parts[2], "v=") {
		return false, ErrInvalidHashFormat
	}
	version, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || version != argon2.Version {
		return false, ErrInvalidHashFormat
	}

	memory, iterations, parallelism, err := parseArgonParams(parts[3])
	if err != nil {
		return false, ErrInvalidHashFormat
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return false, ErrInvalidHashFormat
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < 16 || len(expectedHash) > 64 {
		return false, ErrInvalidHashFormat
	}
	computed := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

func parseArgonParams(paramStr string) (uint32, uint32, uint8, error) {
	kvs := strings.Split(paramStr, ",")
	if len(kvs) != 3 {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	if !strings.HasPrefix(kvs[0], "m=") || !strings.HasPrefix(kvs[1], "t=") || !strings.HasPrefix(kvs[2], "p=") {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	m, err := strconv.ParseUint(strings.TrimPrefix(kvs[0], "m="), 10, 32)
	if err != nil || uint32(m) < minArgonMemory || uint32(m) > maxArgonMemory {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	t, err := strconv.ParseUint(strings.TrimPrefix(kvs[1], "t="), 10, 32)
	if err != nil || uint32(t) < minArgonTime || uint32(t) > maxArgonTime {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	p, err := strconv.ParseUint(strings.TrimPrefix(kvs[2], "p="), 10, 8)
	if err != nil || uint8(p) < minArgonThreads || uint8(p) > maxArgonThreads {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	return uint32(m), uint32(t), uint8(p), nil
}

// GenerateRandomHex creates a cryptographically secure random hex token of nBytes entropy.
func GenerateRandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ComputeShutdownMAC signs a shutdown authorization payload using the per-install shutdown key.
func ComputeShutdownMAC(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyShutdownMAC checks a shutdown token signature in constant time.
func VerifyShutdownMAC(secret, payload, sigHex string) bool {
	if len(secret) == 0 || len(payload) == 0 || len(sigHex) == 0 {
		return false
	}
	provided, err := hex.DecodeString(sigHex)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	expected := mac.Sum(nil)
	return hmac.Equal(expected, provided)
}

// ConstantTimeTokenEqual compares two secret tokens safely.
func ConstantTimeTokenEqual(a, b string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// RateLimitPersistence persists failed-attempt lockout state across restarts and CLI/API boundaries.
type RateLimitPersistence interface {
	LoadRateLimit() (failures int, lockedUntil time.Time)
	SaveRateLimit(failures int, lockedUntil time.Time)
}

// RateLimiter prevents brute-force password attacks with exponential backoff after failures,
// serializing Argon2id verifications to prevent concurrent OOM DoS and TOCTOU burst bypasses.
type RateLimiter struct {
	mu           sync.Mutex
	sem          chan struct{}
	failures     int
	lockedUntil  time.Time
	maxFreeTries int
	store        RateLimitPersistence
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		sem:          make(chan struct{}, 1),
		maxFreeTries: 5,
	}
}

// NewPersistentRateLimiter creates a RateLimiter backed by durable storage (e.g. SQLite app_meta).
func NewPersistentRateLimiter(store RateLimitPersistence) *RateLimiter {
	r := NewRateLimiter()
	r.store = store
	if store != nil {
		r.failures, r.lockedUntil = store.LoadRateLimit()
	}
	return r
}

func (r *RateLimiter) syncFromStoreLocked() {
	if r.store == nil {
		return
	}
	f, until := r.store.LoadRateLimit()
	if f > r.failures || until.After(r.lockedUntil) {
		r.failures = f
		r.lockedUntil = until
	}
}

func (r *RateLimiter) persistLocked() {
	if r.store != nil {
		r.store.SaveRateLimit(r.failures, r.lockedUntil)
	}
}

func (r *RateLimiter) Check() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.syncFromStoreLocked()
	if time.Now().Before(r.lockedUntil) {
		remaining := time.Until(r.lockedUntil).Round(time.Second)
		if remaining < time.Second {
			remaining = time.Second
		}
		return fmt.Errorf("%w (%s remaining)", ErrRateLimited, remaining)
	}
	return nil
}

func (r *RateLimiter) RecordFailure() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.syncFromStoreLocked()
	r.failures++
	if r.failures >= r.maxFreeTries {
		exp := r.failures - r.maxFreeTries
		if exp > 6 {
			exp = 6
		}
		lockDuration := time.Duration(5<<exp) * time.Second // 5s, 10s, 20s ... up to 320s
		r.lockedUntil = time.Now().Add(lockDuration)
	}
	r.persistLocked()
}

func (r *RateLimiter) RecordSuccess() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = 0
	r.lockedUntil = time.Time{}
	r.persistLocked()
}

// Verify atomically gates a password verification attempt behind a non-blocking single-slot
// semaphore (preventing concurrent Argon2id OOM DoS and TOCTOU bursts) and updates backoff state.
func (r *RateLimiter) Verify(verifyFn func() (bool, error)) (bool, error) {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		return false, fmt.Errorf("%w (verification in progress)", ErrRateLimited)
	}

	if err := r.Check(); err != nil {
		return false, err
	}
	ok, err := verifyFn()
	if err != nil {
		return false, err
	}
	if !ok {
		r.RecordFailure()
		return false, nil
	}
	r.RecordSuccess()
	return true, nil
}
