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
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	saltLen             = 16

	MinPasswordLength = 8
	MaxPasswordBytes  = 1024

	minArgonMemory  uint32 = 8 * 1024
	maxArgonMemory  uint32 = 256 * 1024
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
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func VerifyPassword(password, encodedHash string) (bool, error) {
	if len(password) > MaxPasswordBytes {
		return false, nil
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, ErrInvalidHashFormat
	}
	verStr, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return false, ErrInvalidHashFormat
	}
	version, err := strconv.Atoi(verStr)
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
	mStr, okM := strings.CutPrefix(kvs[0], "m=")
	tStr, okT := strings.CutPrefix(kvs[1], "t=")
	pStr, okP := strings.CutPrefix(kvs[2], "p=")
	if !okM || !okT || !okP {
		return 0, 0, 0, ErrInvalidHashFormat
	}

	m, err := strconv.ParseUint(mStr, 10, 32)
	if err != nil || uint32(m) < minArgonMemory || uint32(m) > maxArgonMemory {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	t, err := strconv.ParseUint(tStr, 10, 32)
	if err != nil || uint32(t) < minArgonTime || uint32(t) > maxArgonTime {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	p, err := strconv.ParseUint(pStr, 10, 8)
	if err != nil || uint8(p) < minArgonThreads || uint8(p) > maxArgonThreads {
		return 0, 0, 0, ErrInvalidHashFormat
	}
	return uint32(m), uint32(t), uint8(p), nil
}

func GenerateRandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func ComputeShutdownMAC(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyShutdownMAC(secret, payload, sigHex string) bool {
	if secret == "" || payload == "" || sigHex == "" {
		return false
	}
	provided, err := hex.DecodeString(sigHex)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hmac.Equal(mac.Sum(nil), provided)
}

func ConstantTimeTokenEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type RateLimitPersistence interface {
	LoadRateLimit() (failures int, lockedUntil time.Time)
	SaveRateLimit(failures int, lockedUntil time.Time)
}

// RateLimiter serializes Argon2id checks and applies exponential lockout after failures.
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
		remaining := max(time.Until(r.lockedUntil).Round(time.Second), time.Second)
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
		exp := min(r.failures-r.maxFreeTries, 6)
		r.lockedUntil = time.Now().Add(time.Duration(5<<exp) * time.Second)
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
