package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/testdb"
)

var fastTestArgon2 = Argon2Params{
	MemoryKiB:   64,
	Iterations:  1,
	Parallelism: 1,
	SaltLen:     16,
	KeyLen:      32,
}

func TestPasswordHasherRoundTripAndFormat(t *testing.T) {
	ctx := context.Background()

	// Verify OWASP default PHC output format.
	defaultHasher := NewPasswordHasher(DefaultArgon2, 2)
	defaultPHC, err := defaultHasher.Hash(ctx, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("DefaultArgon2 Hash failed: %v", err)
	}
	defaultRe := regexp.MustCompile(`^\$argon2id\$v=19\$m=47104,t=1,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	if !defaultRe.MatchString(defaultPHC) {
		t.Fatalf("DefaultArgon2 PHC format mismatch: got %q", defaultPHC)
	}

	h := NewPasswordHasher(fastTestArgon2, 2)
	phc1, err := h.Hash(ctx, "serein-test-passphrase")
	if err != nil {
		t.Fatalf("Hash 1 failed: %v", err)
	}
	phc2, err := h.Hash(ctx, "serein-test-passphrase")
	if err != nil {
		t.Fatalf("Hash 2 failed: %v", err)
	}
	if phc1 == phc2 {
		t.Fatalf("hashing the same password twice produced identical PHC strings")
	}

	ok, needsRehash, err := h.Verify(ctx, "serein-test-passphrase", phc1)
	if err != nil || !ok || needsRehash {
		t.Fatalf("Verify(correct) = (%v, %v, %v), want (true, false, nil)", ok, needsRehash, err)
	}

	ok, needsRehash, err = h.Verify(ctx, "wrong-passphrase", phc1)
	if err != nil || ok || needsRehash {
		t.Fatalf("Verify(wrong) = (%v, %v, %v), want (false, false, nil)", ok, needsRehash, err)
	}
}

func flipPHCChar(b byte) byte {
	switch {
	case b >= '0' && b <= '8':
		return b + 1
	case b == '9':
		return '8'
	case b == 'A':
		return 'B'
	default:
		return 'A'
	}
}

func TestPasswordHasherFlippedCharFails(t *testing.T) {
	ctx := context.Background()
	h := NewPasswordHasher(fastTestArgon2, 2)
	const password = "serein-integrity-check"

	phc, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	for i := 0; i < len(phc); i++ {
		mutated := []byte(phc)
		mutated[i] = flipPHCChar(mutated[i])
		ok, _, _ := h.Verify(ctx, password, string(mutated))
		if ok {
			t.Fatalf("Verify unexpectedly succeeded after flipping byte %d (%q -> %q)", i, phc[i], mutated[i])
		}
	}
}

func TestPasswordHasherMalformedPHC(t *testing.T) {
	ctx := context.Background()
	h := NewPasswordHasher(fastTestArgon2, 2)

	const (
		validSalt = "AAAAAAAAAAAAAAAAAAAAAA"                      // 16 bytes
		validHash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // 32 bytes
	)

	cases := []struct {
		name string
		phc  string
	}{
		{"empty", ""},
		{"garbage", "not-a-phc-string"},
		{"bcrypt", "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
		{"argon2i", "$argon2i$v=19$m=64,t=1,p=1$" + validSalt + "$" + validHash},
		{"argon2d", "$argon2d$v=19$m=64,t=1,p=1$" + validSalt + "$" + validHash},
		{"version_18", "$argon2id$v=18$m=64,t=1,p=1$" + validSalt + "$" + validHash},
		{"version_20", "$argon2id$v=20$m=64,t=1,p=1$" + validSalt + "$" + validHash},
		{"truncated_no_hash", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt},
		{"truncated_hash_short", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$AAAA"},
		{"memory_too_high", "$argon2id$v=19$m=999999999,t=1,p=1$" + validSalt + "$" + validHash},
		{"memory_too_low", "$argon2id$v=19$m=7,t=1,p=1$" + validSalt + "$" + validHash},
		{"iterations_zero", "$argon2id$v=19$m=64,t=0,p=1$" + validSalt + "$" + validHash},
		{"iterations_too_high", "$argon2id$v=19$m=64,t=11,p=1$" + validSalt + "$" + validHash},
		{"parallelism_zero", "$argon2id$v=19$m=64,t=1,p=0$" + validSalt + "$" + validHash},
		{"parallelism_too_high", "$argon2id$v=19$m=64,t=1,p=17$" + validSalt + "$" + validHash},
		{"salt_too_short", "$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAA$" + validHash},
		{"salt_too_long", "$argon2id$v=19$m=64,t=1,p=1$" + strings.Repeat("A", 88) + "$" + validHash},
		{"hash_too_long", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + strings.Repeat("A", 88)},
		{"invalid_base64", "$argon2id$v=19$m=64,t=1,p=1$!!!invalid!!!$" + validHash},
		{"newline_in_hash", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validHash[:10] + "\n" + validHash[10:]},
		{"missing_leading_dollar", "argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validHash},
		{"extra_segment", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validHash + "$extra"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, needsRehash, err := h.Verify(ctx, "any-password", tc.phc)
			if ok || needsRehash {
				t.Fatalf("Verify(%s) = (ok=%v, needsRehash=%v), want (false, false)", tc.name, ok, needsRehash)
			}
			if !errors.Is(err, ErrInvalidHash) {
				t.Fatalf("Verify(%s) err = %v, want ErrInvalidHash", tc.name, err)
			}
		})
	}
}

func TestPasswordHasherNeedsRehash(t *testing.T) {
	ctx := context.Background()
	weak := NewPasswordHasher(Argon2Params{MemoryKiB: 32, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 2)
	strong := NewPasswordHasher(Argon2Params{MemoryKiB: 64, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 2)

	phc, err := weak.Hash(ctx, "upgrade-me-passphrase")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	ok, needsRehash, err := strong.Verify(ctx, "upgrade-me-passphrase", phc)
	if err != nil || !ok || !needsRehash {
		t.Fatalf("strong.Verify(weak hash) = (%v, %v, %v), want (true, true, nil)", ok, needsRehash, err)
	}

	// Wrong password must not signal needsRehash.
	ok, needsRehash, err = strong.Verify(ctx, "wrong-password", phc)
	if err != nil || ok || needsRehash {
		t.Fatalf("strong.Verify(wrong) = (%v, %v, %v), want (false, false, nil)", ok, needsRehash, err)
	}

	// Current parameters must not signal needsRehash.
	currentPHC, err := strong.Hash(ctx, "upgrade-me-passphrase")
	if err != nil {
		t.Fatalf("strong.Hash failed: %v", err)
	}
	ok, needsRehash, err = strong.Verify(ctx, "upgrade-me-passphrase", currentPHC)
	if err != nil || !ok || needsRehash {
		t.Fatalf("strong.Verify(current) = (%v, %v, %v), want (true, false, nil)", ok, needsRehash, err)
	}
}

func TestPasswordHasherMaxLength(t *testing.T) {
	ctx := context.Background()
	h := NewPasswordHasher(fastTestArgon2, 2)

	exact := strings.Repeat("x", maxPasswordBytes)
	phc, err := h.Hash(ctx, exact)
	if err != nil {
		t.Fatalf("Hash(256 bytes) failed: %v", err)
	}
	ok, _, err := h.Verify(ctx, exact, phc)
	if err != nil || !ok {
		t.Fatalf("Verify(256 bytes) = (%v, %v), want (true, nil)", ok, err)
	}

	tooLong := strings.Repeat("x", maxPasswordBytes+1)
	if _, err := h.Hash(ctx, tooLong); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("Hash(257 bytes) err = %v, want ErrPasswordTooLong", err)
	}

	// Verify returns ok=false, err=nil for oversized inputs (no oracle).
	ok, needsRehash, err := h.Verify(ctx, tooLong, phc)
	if ok || needsRehash || err != nil {
		t.Fatalf("Verify(257 bytes) = (%v, %v, %v), want (false, false, nil)", ok, needsRehash, err)
	}
}

func TestPasswordHasherContextCancelledWhileWaiting(t *testing.T) {
	orig := argon2IDKey
	t.Cleanup(func() { argon2IDKey = orig })

	entered := make(chan struct{})
	release := make(chan struct{})
	argon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return orig(password, salt, timeCost, memory, threads, keyLen)
	}

	h := NewPasswordHasher(fastTestArgon2, 1)

	done := make(chan error, 1)
	go func() {
		_, err := h.Hash(context.Background(), "holder-password")
		done <- err
	}()
	<-entered

	waitCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := h.Hash(waitCtx, "blocked-password"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Hash with cancelled ctx returned %v, want context.Canceled", err)
	}

	// Verify with a valid PHC also respects ctx while waiting on the semaphore.
	const validPHC = "$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, _, err := h.Verify(waitCtx, "blocked-password", validPHC); !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify with cancelled ctx returned %v, want context.Canceled", err)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("holder Hash failed: %v", err)
	}
}

func TestPasswordHasherConcurrencyCap(t *testing.T) {
	orig := argon2IDKey
	t.Cleanup(func() { argon2IDKey = orig })

	ctx := context.Background()
	h := NewPasswordHasher(fastTestArgon2, 3)
	phc, err := h.Hash(ctx, "concurrency-cap-test")
	if err != nil {
		t.Fatalf("setup Hash failed: %v", err)
	}

	var cur, peak atomic.Int32
	argon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		n := cur.Add(1)
		for {
			prev := peak.Load()
			if n <= prev || peak.CompareAndSwap(prev, n) {
				break
			}
		}
		<-time.After(25 * time.Millisecond)
		cur.Add(-1)
		return orig(password, salt, timeCost, memory, threads, keyLen)
	}

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, err := h.Verify(ctx, "concurrency-cap-test", phc)
			if err != nil {
				errs <- err
				return
			}
			if !ok {
				errs <- errors.New("verify returned false")
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent Verify error: %v", err)
	}

	gotPeak := peak.Load()
	if gotPeak > 3 || gotPeak <= 1 {
		t.Fatalf("peak concurrency = %d, want 1 < peak <= 3", gotPeak)
	}
}

func TestPasswordHasherSemaphoreReleasedOnPanic(t *testing.T) {
	orig := argon2IDKey
	t.Cleanup(func() { argon2IDKey = orig })

	argon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		panic("simulated kdf panic")
	}

	h := NewPasswordHasher(fastTestArgon2, 1)
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = h.Hash(context.Background(), "trigger-panic")
	}()
	if !panicked {
		t.Fatalf("expected panic from wrapped argon2IDKey")
	}

	argon2IDKey = orig
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := h.Hash(ctx, "after-panic"); err != nil {
		t.Fatalf("Hash after panic failed (semaphore leaked?): %v", err)
	}
}

func TestPasswordHasherDummyVerifyCallsArgon2Once(t *testing.T) {
	orig := argon2IDKey
	t.Cleanup(func() { argon2IDKey = orig })

	var calls atomic.Int32
	var gotMem, gotTime, gotKeyLen uint32
	var gotThreads uint8
	var gotSaltLen int
	argon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		calls.Add(1)
		gotMem = memory
		gotTime = timeCost
		gotThreads = threads
		gotKeyLen = keyLen
		gotSaltLen = len(salt)
		return orig(password, salt, timeCost, memory, threads, keyLen)
	}

	h := NewPasswordHasher(fastTestArgon2, 2)
	h.DummyVerify(context.Background(), "unknown-user-attempt")

	if calls.Load() != 1 {
		t.Fatalf("DummyVerify called argon2IDKey %d times, want 1", calls.Load())
	}
	if gotMem != fastTestArgon2.MemoryKiB || gotTime != fastTestArgon2.Iterations ||
		gotThreads != fastTestArgon2.Parallelism || gotKeyLen != fastTestArgon2.KeyLen ||
		uint32(gotSaltLen) != fastTestArgon2.SaltLen {
		t.Fatalf("DummyVerify params mismatch: m=%d t=%d p=%d keyLen=%d saltLen=%d",
			gotMem, gotTime, gotThreads, gotKeyLen, gotSaltLen)
	}
}

func TestPasswordHasherDatabaseIntegration(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()

	var userID string
	err := db.Admin.QueryRow(
		ctx,
		`INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING id`,
		"alice@example.com",
		"Alice Example",
	).Scan(&userID)
	if err != nil {
		t.Fatalf("inserting fixture user: %v", err)
	}

	h := NewPasswordHasher(DefaultArgon2, 2)
	const password = "correct-horse-battery-staple"
	phc, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	// Insert and read back through db.App (serein_app least-privilege role).
	if _, err := db.App.Exec(
		ctx,
		`INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`,
		userID,
		phc,
	); err != nil {
		t.Fatalf("inserting valid argon2id hash via serein_app: %v", err)
	}

	var stored string
	if err := db.App.QueryRow(
		ctx,
		`SELECT password_hash FROM credentials WHERE user_id = $1`,
		userID,
	).Scan(&stored); err != nil {
		t.Fatalf("reading stored hash via serein_app: %v", err)
	}

	ok, needsRehash, err := h.Verify(ctx, password, stored)
	if err != nil || !ok || needsRehash {
		t.Fatalf("Verify(stored) = (%v, %v, %v), want (true, false, nil)", ok, needsRehash, err)
	}

	// Database CHECK constraint must reject non-argon2id hashes (e.g. bcrypt).
	var userID2 string
	err = db.Admin.QueryRow(
		ctx,
		`INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING id`,
		"bob@example.com",
		"Bob Example",
	).Scan(&userID2)
	if err != nil {
		t.Fatalf("inserting second fixture user: %v", err)
	}

	_, err = db.App.Exec(
		ctx,
		`INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`,
		userID2,
		"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
	)
	if err == nil {
		t.Fatalf("expected DB CHECK constraint to reject bcrypt hash, but INSERT succeeded")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("expected PostgreSQL check_violation (23514), got %v", err)
	}
}
