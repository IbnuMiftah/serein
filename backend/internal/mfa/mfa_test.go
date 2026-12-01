package mfa

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{t: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// TestRFC6238SHA1Vectors verifies our TOTP implementation against the official
// RFC 6238 Appendix B test vectors for HMAC-SHA1 (8 digits, 30s period).
func TestRFC6238SHA1Vectors(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test seed: ASCII "12345678901234567890".
	testBytes := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}

	for _, tc := range vectors {
		got, _ := ComputeTOTP(testBytes, time.Unix(tc.unix, 0).UTC(), 30, 8)
		if got != tc.want {
			t.Fatalf("ComputeTOTP(t=%d) = %q, want %q", tc.unix, got, tc.want)
		}
	}
}

type mfaTestEnv struct {
	db    *testdb.Env
	keys  *crypto.KeyRing
	keyed *crypto.Hasher
	aud   *audit.Logger
	clock *fakeClock
	svc   *Service
}

func newMFATestEnv(t *testing.T) *mfaTestEnv {
	t.Helper()
	db := testdb.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	kek := make([]byte, crypto.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand.Read kek: %v", err)
	}
	keys, err := crypto.NewKeyRing("k1", map[string][]byte{"k1": kek})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	hmacMaster := make([]byte, crypto.KeySize)
	if _, err := rand.Read(hmacMaster); err != nil {
		t.Fatalf("rand.Read hmac: %v", err)
	}
	keyed, err := crypto.NewHasher(hmacMaster)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}

	aud := audit.New(db.App, keys, log)
	clock := newFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	svc := NewService(db.App, keys, keyed, aud, clock, log)

	return &mfaTestEnv{db: db, keys: keys, keyed: keyed, aud: aud, clock: clock, svc: svc}
}

func (e *mfaTestEnv) insertUser(t *testing.T, email, name string, roles []string) Actor {
	t.Helper()
	ctx := context.Background()
	var uid string
	if err := e.db.Admin.QueryRow(ctx, `
		INSERT INTO users (email, display_name, status, email_verified_at)
		VALUES ($1, $2, 'active', $3::timestamptz) RETURNING id::text`,
		email, name, e.clock.Now(),
	).Scan(&uid); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	for _, r := range roles {
		if _, err := e.db.Admin.Exec(ctx, `INSERT INTO role_assignments (user_id, role) VALUES ($1, $2)`, uid, r); err != nil {
			t.Fatalf("insert role %s: %v", r, err)
		}
	}
	return Actor{
		UserID:      uid,
		DisplayName: name,
		IP:          netip.MustParseAddr("198.51.100.25"),
	}
}

func TestMFALifecycleReplayProtectionBackupCodesAndStorage(t *testing.T) {
	env := newMFATestEnv(t)
	ctx := context.Background()
	alice := env.insertUser(t, "alice@example.com", "Alice Member", []string{"member"})

	// 1. Start enrolment -> returns Base32 secret and otpauth URI.
	enr, err := env.svc.StartEnrollment(ctx, alice, "alice@example.com")
	if err != nil {
		t.Fatalf("StartEnrollment: %v", err)
	}
	if enr.SecretBase32 == "" || !strings.HasPrefix(enr.OTPAuthURI, "otpauth://totp/Serein:") {
		t.Fatalf("unexpected Enrollment: %+v", enr)
	}

	rawSecret, err := base32NoPad.DecodeString(enr.SecretBase32)
	if err != nil {
		t.Fatalf("decoding Base32 secret: %v", err)
	}

	// Wrong code cannot enable MFA.
	if _, err := env.svc.Enable(ctx, alice, "000000"); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("Enable with wrong code: err = %v, want ErrInvalidMFACode", err)
	}

	// Valid code enables MFA and returns 10 backup codes.
	initCode, _ := ComputeTOTP(rawSecret, env.clock.Now(), totpPeriodSec, totpDigits)
	backupCodes, err := env.svc.Enable(ctx, alice, initCode)
	if err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if len(backupCodes) != 10 {
		t.Fatalf("got %d backup codes, want 10", len(backupCodes))
	}

	// Replaying the exact same code used to enable must be rejected.
	if err := env.svc.VerifyTOTP(ctx, alice, initCode); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("replaying enable code: err = %v, want ErrInvalidMFACode", err)
	}

	// Advance 30s -> next step's code succeeds once, then replay in the same step is rejected.
	env.clock.Advance(30 * time.Second)
	nextCode, _ := ComputeTOTP(rawSecret, env.clock.Now(), totpPeriodSec, totpDigits)
	if err := env.svc.VerifyTOTP(ctx, alice, nextCode); err != nil {
		t.Fatalf("VerifyTOTP next step failed: %v", err)
	}
	if err := env.svc.VerifyTOTP(ctx, alice, nextCode); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("same-step replay: err = %v, want ErrInvalidMFACode", err)
	}

	// Advance 60s -> code from +1 step ahead (within ±1 skew) succeeds; code from 2 steps behind fails.
	env.clock.Advance(60 * time.Second)
	staleCode, _ := ComputeTOTP(rawSecret, env.clock.Now().Add(-60*time.Second), totpPeriodSec, totpDigits)
	if err := env.svc.VerifyTOTP(ctx, alice, staleCode); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("2-step-old code: err = %v, want ErrInvalidMFACode", err)
	}
	skewCode, _ := ComputeTOTP(rawSecret, env.clock.Now().Add(30*time.Second), totpPeriodSec, totpDigits)
	if err := env.svc.VerifyTOTP(ctx, alice, skewCode); err != nil {
		t.Fatalf("+1 step skew code failed: %v", err)
	}

	// Backup code works exactly once (case/whitespace insensitive), fails on reuse.
	if err := env.svc.VerifyBackupCode(ctx, alice, "  "+strings.ToLower(backupCodes[0])+"  "); err != nil {
		t.Fatalf("VerifyBackupCode first use failed: %v", err)
	}
	if err := env.svc.VerifyBackupCode(ctx, alice, backupCodes[0]); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("VerifyBackupCode reuse: err = %v, want ErrInvalidMFACode", err)
	}

	// Regenerating backup codes invalidates unused old codes and issues 10 working new ones.
	newCodes, err := env.svc.RegenerateBackupCodes(ctx, alice)
	if err != nil || len(newCodes) != 10 {
		t.Fatalf("RegenerateBackupCodes = (%d codes, %v), want (10, nil)", len(newCodes), err)
	}
	if err := env.svc.VerifyBackupCode(ctx, alice, backupCodes[1]); !errors.Is(err, ErrInvalidMFACode) {
		t.Fatalf("old backup code after regenerate: err = %v, want ErrInvalidMFACode", err)
	}
	if err := env.svc.VerifyBackupCode(ctx, alice, newCodes[0]); err != nil {
		t.Fatalf("new backup code failed: %v", err)
	}

	// Verify secrets are encrypted/hashed at rest (no plaintext in DB).
	var secretEnc []byte
	if err := env.db.Admin.QueryRow(ctx, `SELECT secret_enc FROM mfa_totp WHERE user_id = $1`, alice.UserID).Scan(&secretEnc); err != nil {
		t.Fatalf("querying secret_enc: %v", err)
	}
	if strings.Contains(string(secretEnc), enr.SecretBase32) || strings.Contains(string(secretEnc), string(rawSecret)) {
		t.Fatalf("mfa_totp.secret_enc contains plaintext secret")
	}
	// Swapping AAD to a different user must fail AES-GCM decryption.
	if _, err := env.keys.Open(secretEnc, totpAAD("00000000-0000-0000-0000-000000000000")); err == nil {
		t.Fatalf("expected AAD mismatch to fail decryption")
	}

	// Non-privileged member can disable MFA cleanly.
	if err := env.svc.Disable(ctx, alice); err != nil {
		t.Fatalf("member Disable failed: %v", err)
	}
	enabled, err := env.svc.IsEnabled(ctx, alice.UserID)
	if err != nil || enabled {
		t.Fatalf("IsEnabled after Disable = (%v, %v), want (false, nil)", enabled, err)
	}
}

func TestPrivilegedRolesRequireMFAAndCannotDisable(t *testing.T) {
	env := newMFATestEnv(t)
	ctx := context.Background()

	for _, role := range []string{"admin", "security_officer", "auditor"} {
		t.Run(role, func(t *testing.T) {
			actor := env.insertUser(t, role+"@example.com", "Priv "+role, []string{"member", role})

			// Before enrolment, privileged user is blocked from receiving tokens.
			if err := env.svc.CheckPrivilegedMFAEnforcement(ctx, actor.UserID); !errors.Is(err, ErrMFAEnrollmentRequired) {
				t.Fatalf("before MFA: err = %v, want ErrMFAEnrollmentRequired", err)
			}

			// Enrol and enable MFA -> now passes enforcement.
			enr, err := env.svc.StartEnrollment(ctx, actor, role+"@example.com")
			if err != nil {
				t.Fatalf("StartEnrollment: %v", err)
			}
			raw, _ := base32NoPad.DecodeString(enr.SecretBase32)
			code, _ := ComputeTOTP(raw, env.clock.Now(), totpPeriodSec, totpDigits)
			if _, err := env.svc.Enable(ctx, actor, code); err != nil {
				t.Fatalf("Enable: %v", err)
			}

			if err := env.svc.CheckPrivilegedMFAEnforcement(ctx, actor.UserID); err != nil {
				t.Fatalf("after MFA: err = %v, want nil", err)
			}

			// Privileged user CANNOT disable MFA.
			if err := env.svc.Disable(ctx, actor); !errors.Is(err, ErrMFAEnrollmentRequired) {
				t.Fatalf("Disable for %s: err = %v, want ErrMFAEnrollmentRequired", role, err)
			}
		})
	}
}
