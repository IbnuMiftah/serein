package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"serein/backend/internal/crypto"
)

const (
	// Cap password input length in bytes to prevent CPU/memory DoS on unbounded inputs.
	maxPasswordBytes = 256

	// Strict upper and lower bounds on parsed PHC parameters prevent a tampered or
	// maliciously crafted stored hash from triggering memory/CPU exhaustion or weak KDFs.
	minArgon2MemoryKiB   = 8
	maxArgon2MemoryKiB   = 262144
	minArgon2Iterations  = 1
	maxArgon2Iterations  = 10
	minArgon2Parallelism = 1
	maxArgon2Parallelism = 16
	minArgon2SaltLen     = 8
	maxArgon2SaltLen     = 64
	minArgon2HashLen     = 16
	maxArgon2HashLen     = 64
)

// Argon2Params configures the Argon2id work factor and output sizes.
type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLen     uint32
	KeyLen      uint32
}

// DefaultArgon2 is the OWASP first-choice Argon2id profile (~46 MiB, t=1, p=1).
var DefaultArgon2 = Argon2Params{
	MemoryKiB:   47104,
	Iterations:  1,
	Parallelism: 1,
	SaltLen:     16,
	KeyLen:      32,
}

var (
	// ErrPasswordTooLong is returned by Hash when a password exceeds 256 bytes.
	ErrPasswordTooLong = errors.New("auth: password too long")
	// ErrBusy is the sentinel error for concurrency-limit saturation.
	ErrBusy = errors.New("auth: password hasher busy")
	// ErrInvalidHash is returned by Verify when a stored PHC string is malformed or
	// violates algorithm, version, or parameter bounds. It never includes hash bytes.
	ErrInvalidHash = errors.New("auth: malformed password hash")
)

// argon2IDKey is a package variable so tests can wrap it to measure concurrency and invocations.
var argon2IDKey = argon2.IDKey

// PasswordHasher hashes and verifies passwords with Argon2id under a bounded concurrency semaphore.
type PasswordHasher struct {
	params    Argon2Params
	sem       chan struct{}
	dummySalt []byte
}

// NewPasswordHasher constructs a PasswordHasher with bounded concurrency (maxConcurrent >= 1).
// Zero fields in p fall back to DefaultArgon2 so callers cannot accidentally construct a zero-cost hasher.
func NewPasswordHasher(p Argon2Params, maxConcurrent int) *PasswordHasher {
	def := DefaultArgon2
	if p.MemoryKiB == 0 {
		p.MemoryKiB = def.MemoryKiB
	}
	if p.Iterations == 0 {
		p.Iterations = def.Iterations
	}
	if p.Parallelism == 0 {
		p.Parallelism = def.Parallelism
	}
	if p.SaltLen == 0 {
		p.SaltLen = def.SaltLen
	}
	if p.KeyLen == 0 {
		p.KeyLen = def.KeyLen
	}
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}

	// Fixed salt used by DummyVerify so the unknown-user path performs one full Argon2id
	// computation without consuming CSPRNG entropy or leaking account existence via timing.
	dummySalt := make([]byte, p.SaltLen)
	for i := range dummySalt {
		dummySalt[i] = byte(i + 1)
	}

	return &PasswordHasher{
		params:    p,
		sem:       make(chan struct{}, maxConcurrent),
		dummySalt: dummySalt,
	}
}

func (h *PasswordHasher) acquire(ctx context.Context) error {
	// Fast-path check ensures an already-cancelled context does not enter Argon2id even
	// when a semaphore slot happens to be free.
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Hash derives a salted Argon2id PHC string for password.
func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) > maxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer func() { <-h.sem }()

	salt := make([]byte, h.params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generating password salt: %w", err)
	}

	key := argon2IDKey(
		[]byte(password),
		salt,
		h.params.Iterations,
		h.params.MemoryKiB,
		h.params.Parallelism,
		h.params.KeyLen,
	)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(key)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.params.MemoryKiB,
		h.params.Iterations,
		h.params.Parallelism,
		b64Salt,
		b64Key,
	), nil
}

// Verify checks password against a stored Argon2id PHC string in constant time.
// Inputs longer than 256 bytes return ok=false, err=nil so callers do not expose an oracle.
// Malformed PHC strings return ok=false and ErrInvalidHash without panicking.
func (h *PasswordHasher) Verify(ctx context.Context, password, phc string) (ok, needsRehash bool, err error) {
	if len(password) > maxPasswordBytes {
		return false, false, nil
	}

	parsed, err := parsePHC(phc)
	if err != nil {
		return false, false, err
	}

	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer func() { <-h.sem }()

	derived := argon2IDKey(
		[]byte(password),
		parsed.salt,
		parsed.iterations,
		parsed.memoryKiB,
		parsed.parallelism,
		uint32(len(parsed.hash)),
	)

	// Constant-time comparison prevents timing side-channels on the derived hash bytes.
	if !crypto.Equal(derived, parsed.hash) {
		return false, false, nil
	}

	needsRehash = parsed.memoryKiB != h.params.MemoryKiB ||
		parsed.iterations != h.params.Iterations ||
		parsed.parallelism != h.params.Parallelism ||
		uint32(len(parsed.salt)) != h.params.SaltLen ||
		uint32(len(parsed.hash)) != h.params.KeyLen

	return true, needsRehash, nil
}

// DummyVerify performs one full Argon2id computation with the current parameters against
// a fixed salt so unknown-user login attempts match the computational cost of Verify.
func (h *PasswordHasher) DummyVerify(ctx context.Context, password string) {
	if len(password) > maxPasswordBytes {
		return
	}
	if err := h.acquire(ctx); err != nil {
		return
	}
	defer func() { <-h.sem }()

	_ = argon2IDKey(
		[]byte(password),
		h.dummySalt,
		h.params.Iterations,
		h.params.MemoryKiB,
		h.params.Parallelism,
		h.params.KeyLen,
	)
}

type parsedPHC struct {
	memoryKiB   uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	hash        []byte
}

func parsePHC(phc string) (parsedPHC, error) {
	// Expected exact form: $argon2id$v=19$m=<M>,t=<T>,p=<P>$<salt>$<hash>
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" {
		return parsedPHC{}, ErrInvalidHash
	}
	if parts[1] != "argon2id" {
		return parsedPHC{}, ErrInvalidHash
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return parsedPHC{}, ErrInvalidHash
	}

	paramParts := strings.Split(parts[3], ",")
	if len(paramParts) != 3 {
		return parsedPHC{}, ErrInvalidHash
	}

	m, ok := parseCanonicalParam(paramParts[0], "m=")
	if !ok || m < minArgon2MemoryKiB || m > maxArgon2MemoryKiB {
		return parsedPHC{}, ErrInvalidHash
	}
	t, ok := parseCanonicalParam(paramParts[1], "t=")
	if !ok || t < minArgon2Iterations || t > maxArgon2Iterations {
		return parsedPHC{}, ErrInvalidHash
	}
	p, ok := parseCanonicalParam(paramParts[2], "p=")
	if !ok || p < minArgon2Parallelism || p > maxArgon2Parallelism {
		return parsedPHC{}, ErrInvalidHash
	}

	// Reject CR/LF explicitly because encoding/base64 silently strips them.
	if strings.ContainsAny(parts[4], "\r\n") || strings.ContainsAny(parts[5], "\r\n") {
		return parsedPHC{}, ErrInvalidHash
	}

	// Strict decoding rejects non-zero trailing padding bits so any single flipped
	// character in the base64 salt or hash is guaranteed to fail verification.
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < minArgon2SaltLen || len(salt) > maxArgon2SaltLen {
		return parsedPHC{}, ErrInvalidHash
	}
	hash, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(hash) < minArgon2HashLen || len(hash) > maxArgon2HashLen {
		return parsedPHC{}, ErrInvalidHash
	}

	return parsedPHC{
		memoryKiB:   uint32(m),
		iterations:  uint32(t),
		parallelism: uint8(p),
		salt:        salt,
		hash:        hash,
	}, nil
}

func parseCanonicalParam(kv, prefix string) (uint64, bool) {
	if !strings.HasPrefix(kv, prefix) {
		return 0, false
	}
	raw := strings.TrimPrefix(kv, prefix)
	val, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, false
	}
	// Reject non-canonical forms such as leading zeroes ("m=064") or "+" signs.
	if strconv.FormatUint(val, 10) != raw {
		return 0, false
	}
	return val, true
}
