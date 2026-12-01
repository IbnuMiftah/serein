package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

type loginTestEnv struct {
	db     *testdb.Env
	hasher *PasswordHasher
	keyed  *crypto.Hasher
	keys   *crypto.KeyRing
	aud    *audit.Logger
	audAdm *audit.Logger
	clock  *FakeClock
	svc    *LoginService
}

func newLoginTestEnv(t *testing.T) *loginTestEnv {
	t.Helper()
	db := testdb.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	kek := make([]byte, crypto.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	keys, err := crypto.NewKeyRing("v1", map[string][]byte{"v1": kek})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	keyed := newTestHMAC(t)
	hasher := NewPasswordHasher(fastTestArgon2, 4)
	aud := audit.New(db.App, keys, log)
	audAdm := audit.New(db.Admin, keys, log)
	clock := NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	svc := NewLoginService(db.App, hasher, keyed, aud, clock, DefaultThrottlePolicy(), log)

	return &loginTestEnv{
		db:     db,
		hasher: hasher,
		keyed:  keyed,
		keys:   keys,
		aud:    aud,
		audAdm: audAdm,
		clock:  clock,
		svc:    svc,
	}
}

func (e *loginTestEnv) insertUser(t *testing.T, email, displayName, status, password string, roles []string) string {
	t.Helper()
	ctx := context.Background()

	var verifiedAt, deletedAt any
	if status == "active" {
		verifiedAt = e.clock.Now()
	}
	if status == "deleted" {
		deletedAt = e.clock.Now()
	}

	var userID string
	err := e.db.Admin.QueryRow(ctx, `
		INSERT INTO users (email, display_name, status, email_verified_at, deleted_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id::text`,
		strings.ToLower(email),
		displayName,
		status,
		verifiedAt,
		deletedAt,
	).Scan(&userID)
	if err != nil {
		t.Fatalf("inserting user %s: %v", email, err)
	}

	if password != "" {
		phc, err := e.hasher.Hash(ctx, password)
		if err != nil {
			t.Fatalf("hashing fixture password: %v", err)
		}
		if _, err := e.db.Admin.Exec(
			ctx,
			`INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`,
			userID,
			phc,
		); err != nil {
			t.Fatalf("inserting credential: %v", err)
		}
	}

	for _, r := range roles {
		if _, err := e.db.Admin.Exec(
			ctx,
			`INSERT INTO role_assignments (user_id, role) VALUES ($1, $2)`,
			userID,
			r,
		); err != nil {
			t.Fatalf("inserting role %s: %v", r, err)
		}
	}
	return userID
}

func TestLoginSuccessAndAudit(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "velvet-compass-orchard-seven"
	uid := env.insertUser(t, "alice@example.com", "Alice Example", "active", pwd, []string{"member"})
	ip := netip.MustParseAddr("198.51.100.10")

	got, err := env.svc.Login(ctx, LoginInput{
		Email:         "  Alice@Example.COM ",
		Password:      pwd,
		IP:            ip,
		UserAgent:     "serein-android/1.0",
		CorrelationID: "corr-1",
	})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if got.UserID != uid || got.Email != "alice@example.com" || got.DisplayName != "Alice Example" {
		t.Fatalf("unexpected Authenticated: %+v", got)
	}
	if !slices.Equal(got.Roles, []string{"member"}) {
		t.Fatalf("Roles = %v, want [member]", got.Roles)
	}

	events, err := env.audAdm.List(ctx, audit.Filter{ActionPrefix: "auth.login"})
	if err != nil {
		t.Fatalf("audit.List: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	ev := events[0]
	if ev.Action != "auth.login" || ev.Outcome != audit.OutcomeSuccess || ev.ActorID != uid || ev.IP != ip.String() {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	rawDetails, _ := json.Marshal(ev.Details)
	if strings.Contains(string(rawDetails), pwd) {
		t.Fatalf("audit details leaked password")
	}
}

func TestLoginLockoutTimeoutAndAuditSequence(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "correct-horse-battery-staple"
	env.insertUser(t, "alice@example.com", "Alice Example", "active", pwd, []string{"member"})
	ip := netip.MustParseAddr("198.51.100.11")

	variants := []string{
		"alice@example.com",
		" Alice@Example.COM ",
		"ALICE@EXAMPLE.COM",
		"alice@example.com ",
		"  alice@example.com",
	}
	for i, em := range variants {
		_, err := env.svc.Login(ctx, LoginInput{Email: em, Password: "wrong-password", IP: ip})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}

	_, err := env.svc.Login(ctx, LoginInput{Email: "alice@example.com", Password: pwd, IP: ip})
	var tma *TooManyAttemptsError
	if !errors.As(err, &tma) {
		t.Fatalf("6th attempt: err = %v, want *TooManyAttemptsError", err)
	}
	if tma.RetryAfter < 14*time.Minute+59*time.Second || tma.RetryAfter > 15*time.Minute {
		t.Fatalf("RetryAfter = %v, want in [14m59s, 15m]", tma.RetryAfter)
	}

	env.clock.Advance(15*time.Minute + time.Second)
	got, err := env.svc.Login(ctx, LoginInput{Email: "alice@example.com", Password: pwd, IP: ip})
	if err != nil || got == nil {
		t.Fatalf("Login after lockout expiry failed: (%v, %v)", got, err)
	}

	events, err := env.audAdm.List(ctx, audit.Filter{ActionPrefix: "auth.login", Limit: 50})
	if err != nil {
		t.Fatalf("audit.List: %v", err)
	}
	slices.Reverse(events)
	wantActions := []string{
		"auth.login.failed",
		"auth.login.failed",
		"auth.login.failed",
		"auth.login.failed",
		"auth.login.failed",
		"auth.login.blocked",
		"auth.login",
	}
	gotActions := make([]string, len(events))
	for i, e := range events {
		gotActions[i] = e.Action
	}
	if !slices.Equal(gotActions, wantActions) {
		t.Fatalf("audit sequence = %v, want %v", gotActions, wantActions)
	}
}

func TestLoginEnumerationIndistinguishable(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	env.insertUser(t, "exists@example.com", "Exists User", "active", "real-secret-passphrase", []string{"member"})

	runSeq := func(email string, ip netip.Addr) ([]error, time.Duration, int, int) {
		var errs []error
		for i := 0; i < 6; i++ {
			_, err := env.svc.Login(ctx, LoginInput{Email: email, Password: "bad-guess-password", IP: ip})
			errs = append(errs, err)
		}
		var tma *TooManyAttemptsError
		if !errors.As(errs[5], &tma) {
			t.Fatalf("%s 6th attempt = %v, want *TooManyAttemptsError", email, errs[5])
		}
		key, _, _ := computeThrottleKeys(env.keyed, email, ip)
		var failures, lockCount int
		if err := env.db.Admin.QueryRow(
			ctx,
			`SELECT failures, lock_count FROM login_throttle WHERE kind = 'account' AND key_hash = $1`,
			key,
		).Scan(&failures, &lockCount); err != nil {
			t.Fatalf("querying throttle for %s: %v", email, err)
		}
		return errs, tma.RetryAfter, failures, lockCount
	}

	errsA, retryA, failA, lockA := runSeq("exists@example.com", netip.MustParseAddr("198.51.100.20"))
	errsB, retryB, failB, lockB := runSeq("nobody@example.com", netip.MustParseAddr("198.51.100.21"))

	for i := 0; i < 5; i++ {
		if errsA[i] != ErrInvalidCredentials || errsB[i] != ErrInvalidCredentials {
			t.Fatalf("step %d: existing=%v unknown=%v, want both ErrInvalidCredentials", i+1, errsA[i], errsB[i])
		}
		if errsA[i].Error() != errsB[i].Error() {
			t.Fatalf("step %d error messages differ: %q vs %q", i+1, errsA[i].Error(), errsB[i].Error())
		}
	}
	if retryA != retryB {
		t.Fatalf("RetryAfter differs: existing=%v unknown=%v", retryA, retryB)
	}
	if failA != failB || lockA != lockB {
		t.Fatalf("throttle shape differs: existing=(%d,%d) unknown=(%d,%d)", failA, lockA, failB, lockB)
	}
}

func TestLoginEqualWorkArgon2Calls(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "equal-work-passphrase"
	env.insertUser(t, "active@example.com", "Active User", "active", pwd, []string{"member"})
	env.insertUser(t, "pending@example.com", "Pending User", "pending", pwd, nil)

	weakHasher := NewPasswordHasher(Argon2Params{MemoryKiB: 32, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 2)
	weakUID := env.insertUser(t, "weak@example.com", "Weak User", "active", "", []string{"member"})
	weakPHC, err := weakHasher.Hash(ctx, pwd)
	if err != nil {
		t.Fatalf("weak Hash: %v", err)
	}
	if _, err := env.db.Admin.Exec(ctx, `INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`, weakUID, weakPHC); err != nil {
		t.Fatalf("inserting weak credential: %v", err)
	}

	orig := argon2IDKey
	t.Cleanup(func() { argon2IDKey = orig })
	var calls atomic.Int32
	argon2IDKey = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		calls.Add(1)
		return orig(password, salt, timeCost, memory, threads, keyLen)
	}

	checkCalls := func(name string, want int32, fn func()) {
		t.Helper()
		calls.Store(0)
		fn()
		if got := calls.Load(); got != want {
			t.Fatalf("%s: argon2IDKey calls = %d, want %d", name, got, want)
		}
	}

	ip := netip.MustParseAddr("198.51.100.30")
	checkCalls("unknown_user", 1, func() {
		_, _ = env.svc.Login(ctx, LoginInput{Email: "ghost@example.com", Password: pwd, IP: ip})
	})
	checkCalls("inactive_user", 1, func() {
		_, _ = env.svc.Login(ctx, LoginInput{Email: "pending@example.com", Password: pwd, IP: ip})
	})
	checkCalls("wrong_password", 1, func() {
		_, _ = env.svc.Login(ctx, LoginInput{Email: "active@example.com", Password: "wrong", IP: ip})
	})
	checkCalls("success_no_rehash", 1, func() {
		if _, err := env.svc.Login(ctx, LoginInput{Email: "active@example.com", Password: pwd, IP: ip}); err != nil {
			t.Fatalf("active login failed: %v", err)
		}
	})
	checkCalls("success_with_rehash", 2, func() {
		if _, err := env.svc.Login(ctx, LoginInput{Email: "weak@example.com", Password: pwd, IP: ip}); err != nil {
			t.Fatalf("weak login failed: %v", err)
		}
	})

	for i := 0; i < 5; i++ {
		_, _ = env.svc.Login(ctx, LoginInput{Email: "lockme@example.com", Password: "wrong", IP: netip.MustParseAddr("198.51.100.31")})
	}
	checkCalls("blocked", 0, func() {
		_, err := env.svc.Login(ctx, LoginInput{Email: "lockme@example.com", Password: "wrong", IP: netip.MustParseAddr("198.51.100.31")})
		var tma *TooManyAttemptsError
		if !errors.As(err, &tma) {
			t.Fatalf("expected *TooManyAttemptsError, got %v", err)
		}
	})
}

func TestLoginWindowExpiryAndSuccessReset(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "window-test-passphrase"
	env.insertUser(t, "win@example.com", "Win User", "active", pwd, []string{"member"})
	ip := netip.MustParseAddr("198.51.100.40")

	for i := 0; i < 4; i++ {
		if _, err := env.svc.Login(ctx, LoginInput{Email: "win@example.com", Password: "wrong", IP: ip}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("batch 1 fail %d: %v", i+1, err)
		}
	}
	env.clock.Advance(16 * time.Minute)
	for i := 0; i < 4; i++ {
		if _, err := env.svc.Login(ctx, LoginInput{Email: "win@example.com", Password: "wrong", IP: ip}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("batch 2 fail %d: %v", i+1, err)
		}
	}

	if _, err := env.svc.Login(ctx, LoginInput{Email: "win@example.com", Password: pwd, IP: ip}); err != nil {
		t.Fatalf("expected login to succeed after 4 failures: %v", err)
	}
	for i := 0; i < 4; i++ {
		if _, err := env.svc.Login(ctx, LoginInput{Email: "win@example.com", Password: "wrong", IP: ip}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("post-reset fail %d: %v", i+1, err)
		}
	}
	if _, err := env.svc.Login(ctx, LoginInput{Email: "win@example.com", Password: pwd, IP: ip}); err != nil {
		t.Fatalf("expected login to succeed after reset + 4 failures: %v", err)
	}
}

func TestLoginIPThrottleAndIsolation(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "unrelated-user-passphrase"
	env.insertUser(t, "victim@example.com", "Victim User", "active", pwd, []string{"member"})

	badIP := netip.MustParseAddr("203.0.113.50")
	otherIP := netip.MustParseAddr("203.0.113.51")

	for i := 0; i < 20; i++ {
		_, err := env.svc.Login(ctx, LoginInput{
			Email:    fmt.Sprintf("spray%02d@example.com", i),
			Password: "wrong-password",
			IP:       badIP,
		})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("spray %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}

	_, err := env.svc.Login(ctx, LoginInput{Email: "victim@example.com", Password: pwd, IP: badIP})
	var tma *TooManyAttemptsError
	if !errors.As(err, &tma) {
		t.Fatalf("21st attempt from badIP: err = %v, want *TooManyAttemptsError", err)
	}

	if _, err := env.svc.Login(ctx, LoginInput{Email: "victim@example.com", Password: pwd, IP: otherIP}); err != nil {
		t.Fatalf("login from otherIP failed: %v", err)
	}
}

func TestLoginNonActiveStatusesFailAndCount(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "status-check-passphrase"

	statuses := []string{"pending", "disabled", "locked", "deleted"}
	for idx, st := range statuses {
		email := fmt.Sprintf("user-%s@example.com", st)
		env.insertUser(t, email, "Status User", st, pwd, nil)
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 60+idx))

		for attempt := 0; attempt < 5; attempt++ {
			_, err := env.svc.Login(ctx, LoginInput{Email: email, Password: pwd, IP: ip})
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("status %s attempt %d: err = %v, want ErrInvalidCredentials", st, attempt+1, err)
			}
		}
		_, err := env.svc.Login(ctx, LoginInput{Email: email, Password: pwd, IP: ip})
		var tma *TooManyAttemptsError
		if !errors.As(err, &tma) {
			t.Fatalf("status %s 6th attempt: err = %v, want *TooManyAttemptsError", st, err)
		}
	}
}

func TestLoginPrivacyNoRawSecretsOrUnknownEmailsStored(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const (
		knownPwd   = "known-secret-passphrase-991"
		unknownEm  = "secret.stranger@example.org"
		unknownPwd = "stranger-secret-passphrase-882"
	)
	env.insertUser(t, "known@example.com", "Known User", "active", knownPwd, []string{"member"})
	ip := netip.MustParseAddr("198.51.100.70")

	_, _ = env.svc.Login(ctx, LoginInput{Email: unknownEm, Password: unknownPwd, IP: ip})
	_, _ = env.svc.Login(ctx, LoginInput{Email: "known@example.com", Password: unknownPwd, IP: ip})
	if _, err := env.svc.Login(ctx, LoginInput{Email: "known@example.com", Password: knownPwd, IP: ip}); err != nil {
		t.Fatalf("known login failed: %v", err)
	}

	rows, err := env.db.Admin.Query(ctx, `SELECT kind, key_hash FROM login_throttle`)
	if err != nil {
		t.Fatalf("querying login_throttle: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var keyHash []byte
		if err := rows.Scan(&kind, &keyHash); err != nil {
			t.Fatalf("scanning login_throttle: %v", err)
		}
		if len(keyHash) != 32 {
			t.Fatalf("throttle %s key_hash len = %d, want 32", kind, len(keyHash))
		}
		s := string(keyHash)
		for _, secret := range []string{unknownEm, knownPwd, unknownPwd} {
			if strings.Contains(s, secret) {
				t.Fatalf("login_throttle leaked %q", secret)
			}
		}
	}

	events, err := env.audAdm.List(ctx, audit.Filter{Limit: 100})
	if err != nil {
		t.Fatalf("audit.List: %v", err)
	}
	for _, ev := range events {
		blob, _ := json.Marshal(ev)
		text := strings.ToLower(string(blob))
		for _, secret := range []string{unknownEm, knownPwd, unknownPwd} {
			if strings.Contains(text, strings.ToLower(secret)) {
				t.Fatalf("audit event %s leaked %q: %s", ev.Action, secret, text)
			}
		}
	}
}

type faultDB struct {
	inner      DB
	failSubstr string
	failErr    error
}

func (f *faultDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, f.failSubstr) {
		return pgconn.CommandTag{}, f.failErr
	}
	return f.inner.Exec(ctx, sql, args...)
}

func (f *faultDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, f.failSubstr) {
		return nil, f.failErr
	}
	return f.inner.Query(ctx, sql, args...)
}

func (f *faultDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, f.failSubstr) {
		return errRow{err: f.failErr}
	}
	return f.inner.QueryRow(ctx, sql, args...)
}

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

func TestLoginRehashUpgradeAndIgnoredUpdateFailure(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "rehash-upgrade-passphrase"

	weakHasher := NewPasswordHasher(Argon2Params{MemoryKiB: 32, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 2)
	uid := env.insertUser(t, "rehash@example.com", "Rehash User", "active", "", []string{"member"})
	weakPHC, err := weakHasher.Hash(ctx, pwd)
	if err != nil {
		t.Fatalf("weak Hash: %v", err)
	}
	if _, err := env.db.Admin.Exec(ctx, `INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`, uid, weakPHC); err != nil {
		t.Fatalf("inserting weak hash: %v", err)
	}

	var beforeChangedAt time.Time
	if err := env.db.Admin.QueryRow(ctx, `SELECT password_changed_at FROM credentials WHERE user_id = $1`, uid).Scan(&beforeChangedAt); err != nil {
		t.Fatalf("reading password_changed_at: %v", err)
	}

	if _, err := env.svc.Login(ctx, LoginInput{Email: "rehash@example.com", Password: pwd, IP: netip.MustParseAddr("198.51.100.80")}); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	var afterHash string
	var afterChangedAt time.Time
	if err := env.db.Admin.QueryRow(ctx, `SELECT password_hash, password_changed_at FROM credentials WHERE user_id = $1`, uid).Scan(&afterHash, &afterChangedAt); err != nil {
		t.Fatalf("reading upgraded credential: %v", err)
	}
	if afterHash == weakPHC || !strings.Contains(afterHash, "m=64,t=1,p=1") {
		t.Fatalf("hash was not upgraded: %q", afterHash)
	}
	if !afterChangedAt.Equal(beforeChangedAt) {
		t.Fatalf("password_changed_at changed on rehash: %v -> %v", beforeChangedAt, afterChangedAt)
	}

	uid2 := env.insertUser(t, "rehash2@example.com", "Rehash2 User", "active", "", []string{"member"})
	if _, err := env.db.Admin.Exec(ctx, `INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`, uid2, weakPHC); err != nil {
		t.Fatalf("inserting weak hash 2: %v", err)
	}
	fdb := &faultDB{inner: env.db.App, failSubstr: "UPDATE credentials", failErr: errors.New("simulated update failure")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := NewLoginService(fdb, env.hasher, env.keyed, env.aud, env.clock, DefaultThrottlePolicy(), log)

	if _, err := svc.Login(ctx, LoginInput{Email: "rehash2@example.com", Password: pwd, IP: netip.MustParseAddr("198.51.100.81")}); err != nil {
		t.Fatalf("Login should ignore rehash UPDATE failure, got: %v", err)
	}
}

func TestLoginAuditFailureBehaviour(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	const pwd = "audit-fail-passphrase"
	env.insertUser(t, "auditfail@example.com", "AuditFail User", "active", pwd, []string{"member"})

	fdb := &faultDB{inner: env.db.App, failSubstr: "audit_events", failErr: errors.New("audit down")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	failingAud := audit.New(fdb, env.keys, log)
	svc := NewLoginService(env.db.App, env.hasher, env.keyed, failingAud, env.clock, DefaultThrottlePolicy(), log)

	authRes, err := svc.Login(ctx, LoginInput{Email: "auditfail@example.com", Password: "wrong", IP: netip.MustParseAddr("198.51.100.90")})
	if authRes != nil || !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("failed login with broken audit = (%v, %v), want (nil, ErrInvalidCredentials)", authRes, err)
	}

	authRes, err = svc.Login(ctx, LoginInput{Email: "auditfail@example.com", Password: pwd, IP: netip.MustParseAddr("198.51.100.90")})
	if authRes != nil || err == nil {
		t.Fatalf("successful login with broken audit = (%v, %v), want (nil, non-nil error)", authRes, err)
	}
}

func TestLoginInputValidationDoesNotTouchThrottle(t *testing.T) {
	env := newLoginTestEnv(t)
	ctx := context.Background()
	ip := netip.MustParseAddr("198.51.100.99")

	cases := []struct {
		name  string
		email string
		pwd   string
	}{
		{"empty_email", "", "valid-passphrase"},
		{"no_at_sign", "alice.example.com", "valid-passphrase"},
		{"email_255_chars", strings.Repeat("a", 243) + "@example.com", "valid-passphrase"},
		{"empty_password", "alice@example.com", ""},
		{"password_257_bytes", "alice@example.com", strings.Repeat("p", 257)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := env.svc.Login(ctx, LoginInput{Email: tc.email, Password: tc.pwd, IP: ip})
			if got != nil || !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("Login(%s) = (%v, %v), want (nil, ErrInvalidInput)", tc.name, got, err)
			}
		})
	}

	var count int
	if err := env.db.Admin.QueryRow(ctx, `SELECT COUNT(*) FROM login_throttle`).Scan(&count); err != nil {
		t.Fatalf("counting login_throttle: %v", err)
	}
	if count != 0 {
		t.Fatalf("login_throttle has %d rows after invalid inputs, want 0", count)
	}
}
