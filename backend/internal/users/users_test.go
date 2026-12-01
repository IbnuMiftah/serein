package users

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
	"serein/backend/internal/mfa"
	"serein/backend/internal/testdb"
)

type spyAccountMailer struct {
	mu           sync.Mutex
	resetTokens  []string
	emailCodes   []string
	resetEmails  []string
	changeEmails []string
}

func (m *spyAccountMailer) SendPasswordReset(_ context.Context, toEmail, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetEmails = append(m.resetEmails, toEmail)
	m.resetTokens = append(m.resetTokens, token)
	return nil
}

func (m *spyAccountMailer) SendEmailChangeCode(_ context.Context, toEmail, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.changeEmails = append(m.changeEmails, toEmail)
	m.emailCodes = append(m.emailCodes, code)
	return nil
}

type usersTestEnv struct {
	db       *testdb.Env
	hasher   *auth.PasswordHasher
	keyed    *crypto.Hasher
	keys     *crypto.KeyRing
	sessions *auth.SessionService
	mfaSvc   *mfa.Service
	mailer   *spyAccountMailer
	audAdm   *audit.Logger
	clock    *auth.FakeClock
	svc      *Service
}

func newUsersTestEnv(t *testing.T) *usersTestEnv {
	t.Helper()
	db := testdb.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	kek := make([]byte, crypto.KeySize)
	hmacMaster := make([]byte, crypto.KeySize)
	jwtSeed := make([]byte, 32)
	_, _ = rand.Read(kek)
	_, _ = rand.Read(hmacMaster)
	_, _ = rand.Read(jwtSeed)

	keys, err := crypto.NewKeyRing("k1", map[string][]byte{"k1": kek})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	keyed, err := crypto.NewHasher(hmacMaster)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	jwtKeys, err := config.NewJWTKeys(jwtSeed)
	if err != nil {
		t.Fatalf("NewJWTKeys: %v", err)
	}

	audApp := audit.New(db.App, keys, log)
	audAdm := audit.New(db.Admin, keys, log)
	clock := auth.NewFakeClock(time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC))
	hasher := auth.NewPasswordHasher(auth.Argon2Params{MemoryKiB: 64, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 4)
	policy := &auth.PasswordPolicy{MinLen: 12, MaxLen: 128, Breach: auth.NewOfflineChecker()}
	sessions := auth.NewSessionService(db.App, jwtKeys, keyed, audApp, clock, auth.DefaultSessionConfig(), log)
	mfaSvc := mfa.NewService(db.App, keys, keyed, audApp, clock, log)
	mailer := &spyAccountMailer{}

	svc := NewService(db.App, hasher, policy, keyed, sessions, mfaSvc, nil, mailer, audApp, clock, log)
	return &usersTestEnv{
		db:       db,
		hasher:   hasher,
		keyed:    keyed,
		keys:     keys,
		sessions: sessions,
		mfaSvc:   mfaSvc,
		mailer:   mailer,
		audAdm:   audAdm,
		clock:    clock,
		svc:      svc,
	}
}

func (e *usersTestEnv) insertActiveUser(t *testing.T, email, name, password string) string {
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
	phc, err := e.hasher.Hash(ctx, password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if _, err := e.db.Admin.Exec(ctx, `INSERT INTO credentials (user_id, password_hash) VALUES ($1, $2)`, uid, phc); err != nil {
		t.Fatalf("insert credentials: %v", err)
	}
	if _, err := e.db.Admin.Exec(ctx, `INSERT INTO role_assignments (user_id, role) VALUES ($1, 'member')`, uid); err != nil {
		t.Fatalf("insert member role: %v", err)
	}
	return uid
}

func TestPasswordResetFlowNoEnumerationSingleUseAndMFAStepUp(t *testing.T) {
	env := newUsersTestEnv(t)
	ctx := context.Background()
	const oldPwd = "initial-strong-passphrase-01"
	const newPwd = "rotated-strong-passphrase-02"
	uid := env.insertActiveUser(t, "alice@example.com", "Alice Example", oldPwd)
	ip := netip.MustParseAddr("198.51.100.10")

	// Unknown email must return nil (no enumeration), send no email, and not leak raw email in audit.
	if err := env.svc.RequestPasswordReset(ctx, ForgotPasswordInput{Email: "stranger@example.org", IP: ip}); err != nil {
		t.Fatalf("RequestPasswordReset(unknown): %v", err)
	}
	if len(env.mailer.resetTokens) != 0 {
		t.Fatalf("unknown email should not trigger email")
	}

	// Create an active session so we can confirm reset kills it.
	pair, err := env.sessions.Create(ctx, uid, auth.SessionMeta{IP: ip, UserAgent: "test-agent"})
	if err != nil {
		t.Fatalf("sessions.Create: %v", err)
	}

	// Enrol and enable MFA on Alice to test MFA step-up during reset.
	enr, err := env.mfaSvc.StartEnrollment(ctx, mfa.Actor{UserID: uid, DisplayName: "Alice", IP: ip}, "alice@example.com")
	if err != nil {
		t.Fatalf("StartEnrollment: %v", err)
	}
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enr.SecretBase32)
	initCode, _ := mfa.ComputeTOTP(rawSecret, env.clock.Now(), 30, 6)
	if _, err := env.mfaSvc.Enable(ctx, mfa.Actor{UserID: uid, DisplayName: "Alice", IP: ip}, initCode); err != nil {
		t.Fatalf("Enable MFA: %v", err)
	}

	// Request password reset for Alice.
	if err := env.svc.RequestPasswordReset(ctx, ForgotPasswordInput{Email: "alice@example.com", IP: ip}); err != nil {
		t.Fatalf("RequestPasswordReset(alice): %v", err)
	}
	if len(env.mailer.resetTokens) != 1 {
		t.Fatalf("expected 1 reset token sent, got %d", len(env.mailer.resetTokens))
	}
	tok := env.mailer.resetTokens[0]

	// Missing MFA code must be rejected with ErrMFARequired without consuming the token.
	if err := env.svc.ConfirmPasswordReset(ctx, ResetPasswordInput{Token: tok, NewPassword: newPwd, IP: ip}); !errors.Is(err, ErrMFARequired) {
		t.Fatalf("ConfirmPasswordReset without MFA: err = %v, want ErrMFARequired", err)
	}

	// Advance 30s for a fresh TOTP step and complete reset.
	env.clock.Advance(30 * time.Second)
	totpCode, _ := mfa.ComputeTOTP(rawSecret, env.clock.Now(), 30, 6)
	if err := env.svc.ConfirmPasswordReset(ctx, ResetPasswordInput{
		Token:       tok,
		NewPassword: newPwd,
		MFACode:     totpCode,
		IP:          ip,
	}); err != nil {
		t.Fatalf("ConfirmPasswordReset with MFA failed: %v", err)
	}

	// Old session must be revoked immediately.
	if _, err := env.sessions.Validate(ctx, pair.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("old access token after reset: err = %v, want ErrInvalidToken", err)
	}

	// Reset token is strictly single-use.
	env.clock.Advance(30 * time.Second)
	totpCode2, _ := mfa.ComputeTOTP(rawSecret, env.clock.Now(), 30, 6)
	if err := env.svc.ConfirmPasswordReset(ctx, ResetPasswordInput{
		Token:       tok,
		NewPassword: "another-strong-passphrase-03",
		MFACode:     totpCode2,
		IP:          ip,
	}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("reusing reset token: err = %v, want ErrInvalidToken", err)
	}

	// Verify audit trail never leaked stranger@example.org or passwords.
	events, err := env.audAdm.List(ctx, audit.Filter{Limit: 50})
	if err != nil {
		t.Fatalf("audit.List: %v", err)
	}
	for _, ev := range events {
		blob, _ := json.Marshal(ev)
		s := strings.ToLower(string(blob))
		for _, secret := range []string{"stranger@example.org", oldPwd, newPwd, tok} {
			if strings.Contains(s, strings.ToLower(secret)) {
				t.Fatalf("audit leaked %q in event %s", secret, ev.Action)
			}
		}
	}
}

func TestPasswordChangeAndEmailChangeAndSessionsIDOR(t *testing.T) {
	env := newUsersTestEnv(t)
	ctx := context.Background()
	const pwd1 = "velvet-compass-orchard-seven"
	const pwd2 = "marble-harbor-lantern-twelve"
	aliceID := env.insertActiveUser(t, "alice@example.com", "Alice Old", pwd1)
	bobID := env.insertActiveUser(t, "bob@example.com", "Bob User", "bob-strong-passphrase-11")
	ip := netip.MustParseAddr("198.51.100.20")

	// Create 2 sessions for Alice and 1 for Bob.
	s1, err := env.sessions.Create(ctx, aliceID, auth.SessionMeta{IP: ip, UserAgent: "phone-1"})
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	s2, err := env.sessions.Create(ctx, aliceID, auth.SessionMeta{IP: ip, UserAgent: "phone-2"})
	if err != nil {
		t.Fatalf("Create s2: %v", err)
	}
	sb, err := env.sessions.Create(ctx, bobID, auth.SessionMeta{IP: ip, UserAgent: "bob-phone"})
	if err != nil {
		t.Fatalf("Create sb: %v", err)
	}
	claims1, _ := env.sessions.Validate(ctx, s1.AccessToken)
	claimsB, _ := env.sessions.Validate(ctx, sb.AccessToken)

	// Bob cannot revoke Alice's session (IDOR protection).
	if err := env.svc.RevokeSession(ctx, Actor{UserID: bobID, DisplayName: "Bob", IP: ip}, claims1.SessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Bob revoking Alice's session: err = %v, want ErrNotFound", err)
	}

	// ListSessions for Alice returns both active sessions with IsCurrent set on s1.
	list, err := env.svc.ListSessions(ctx, aliceID, claims1.SessionID)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListSessions = (%d, %v), want (2, nil)", len(list), err)
	}

	// ChangePassword with wrong current password fails; valid change revokes s2 while keeping s1 active.
	aliceActor := Actor{UserID: aliceID, DisplayName: "Alice Old", SessionID: claims1.SessionID, IP: ip}
	if err := env.svc.ChangePassword(ctx, ChangePasswordInput{
		Actor:           aliceActor,
		CurrentPassword: "wrong-password",
		NewPassword:     pwd2,
	}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("ChangePassword(wrong): err = %v, want ErrInvalidCredentials", err)
	}
	if err := env.svc.ChangePassword(ctx, ChangePasswordInput{
		Actor:           aliceActor,
		CurrentPassword: pwd1,
		NewPassword:     pwd2,
	}); err != nil {
		t.Fatalf("ChangePassword(valid): %v", err)
	}
	if _, err := env.sessions.Validate(ctx, s1.AccessToken); err != nil {
		t.Fatalf("current session s1 should remain valid after ChangePassword: %v", err)
	}
	if _, err := env.sessions.Validate(ctx, s2.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("other session s2 should be revoked after ChangePassword, got err=%v", err)
	}

	// Profile update.
	prof, err := env.svc.UpdateProfile(ctx, aliceActor, "Alice Updated")
	if err != nil || prof.DisplayName != "Alice Updated" {
		t.Fatalf("UpdateProfile = (%+v, %v)", prof, err)
	}

	// Email change requires current password and does NOT take effect until confirmed.
	if err := env.svc.StartEmailChange(ctx, aliceActor, pwd2, "alice.new@example.com"); err != nil {
		t.Fatalf("StartEmailChange: %v", err)
	}
	profBefore, _ := env.svc.GetProfile(ctx, aliceID)
	if profBefore.Email != "alice@example.com" {
		t.Fatalf("email changed before confirmation: %q", profBefore.Email)
	}
	code := env.mailer.emailCodes[0]
	if _, err := env.svc.ConfirmEmailChange(ctx, aliceActor, "000000"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ConfirmEmailChange(wrong code): err = %v, want ErrInvalidToken", err)
	}
	gotEmail, err := env.svc.ConfirmEmailChange(ctx, aliceActor, code)
	if err != nil || gotEmail != "alice.new@example.com" {
		t.Fatalf("ConfirmEmailChange(valid) = (%q, %v)", gotEmail, err)
	}
	profAfter, _ := env.svc.GetProfile(ctx, aliceID)
	if profAfter.Email != "alice.new@example.com" {
		t.Fatalf("email not updated after confirmation: %q", profAfter.Email)
	}

	// Bob's session is still unaffected.
	if _, err := env.sessions.Validate(ctx, sb.AccessToken); err != nil {
		t.Fatalf("Bob's session unexpectedly affected: %v (sid=%s)", err, claimsB.SessionID)
	}
}
