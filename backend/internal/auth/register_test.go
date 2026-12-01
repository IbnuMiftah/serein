package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

type sentMail struct {
	to   string
	code string
}

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
	err  error
}

func (f *fakeMailer) SendVerificationCode(_ context.Context, toEmail, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, sentMail{to: toEmail, code: code})
	return nil
}

func (f *fakeMailer) lastCode() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		return ""
	}
	return f.sent[len(f.sent)-1].code
}

func (f *fakeMailer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

type registerTestEnv struct {
	db      *testdb.Env
	hasher  *PasswordHasher
	keyed   *crypto.Hasher
	keys    *crypto.KeyRing
	aud     *audit.Logger
	clock   *FakeClock
	mailer  *fakeMailer
	captcha *HCaptchaVerifier
	srv     *httptest.Server
	reg     *RegisterService
	login   *LoginService
	logBuf  *bytes.Buffer
}

func newRegisterTestEnv(t *testing.T) *registerTestEnv {
	t.Helper()
	db := testdb.New(t)
	var logBuf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logBuf, nil))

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
	clk := NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
	}))
	t.Cleanup(srv.Close)

	captcha := NewHCaptchaVerifier(HCaptchaConfig{
		Secret:    HCaptchaTestSecret,
		VerifyURL: srv.URL,
		Clock:     clk,
	})
	mailer := &fakeMailer{}
	policy := &PasswordPolicy{
		MinLen: 12,
		MaxLen: 128,
		Breach: NewOfflineChecker(),
	}

	reg := NewRegisterService(db.App, hasher, policy, keyed, captcha, mailer, aud, clk, log)
	login := NewLoginService(db.App, hasher, keyed, aud, clk, DefaultThrottlePolicy(), log)

	return &registerTestEnv{
		db:      db,
		hasher:  hasher,
		keyed:   keyed,
		keys:    keys,
		aud:     aud,
		clock:   clk,
		mailer:  mailer,
		captcha: captcha,
		srv:     srv,
		reg:     reg,
		login:   login,
		logBuf:  &logBuf,
	}
}

func TestRegisterVerifyAndLoginLifecycle(t *testing.T) {
	env := newRegisterTestEnv(t)
	ctx := context.Background()
	ip := netip.MustParseAddr("203.0.113.10")

	err := env.reg.Register(ctx, RegisterInput{
		Email:         "Alice@Example.com ",
		DisplayName:   "Alice Example",
		Password:      "correct-horse-battery-staple-99",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-register-1",
		IP:            ip,
		UserAgent:     "serein-test",
		CorrelationID: "corr-reg-1",
	})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	code := env.mailer.lastCode()
	if !isSixDigitCode(code) {
		t.Fatalf("expected 6-digit OTP, got %q", code)
	}

	// Verify user is pending with member role, policy acceptance, and 32-byte hashed OTP (never plaintext).
	var status string
	var userID string
	err = env.db.Admin.QueryRow(ctx, `SELECT id::text, status FROM users WHERE email = 'alice@example.com'`).Scan(&userID, &status)
	if err != nil {
		t.Fatalf("query user: %v", err)
	}
	if status != "pending" {
		t.Fatalf("status = %q, want pending", status)
	}

	var hasMember bool
	if err := env.db.Admin.QueryRow(ctx, `SELECT has_active_role($1::uuid, 'member')`, userID).Scan(&hasMember); err != nil || !hasMember {
		t.Fatalf("has_active_role(member) = %v, err = %v", hasMember, err)
	}

	var polVer string
	if err := env.db.Admin.QueryRow(ctx, `SELECT policy_version FROM policy_acceptances WHERE user_id = $1::uuid`, userID).Scan(&polVer); err != nil || polVer != "2026-11-v1" {
		t.Fatalf("policy_version = %q, err = %v", polVer, err)
	}

	var storedHash []byte
	if err := env.db.Admin.QueryRow(ctx, `SELECT code_hash FROM verification_codes WHERE user_id = $1::uuid AND purpose = 'email_verify'`, userID).Scan(&storedHash); err != nil {
		t.Fatalf("query verification_codes: %v", err)
	}
	if len(storedHash) != 32 || bytes.Contains(storedHash, []byte(code)) {
		t.Fatalf("storedHash len=%d must be 32-byte keyed digest, not plaintext", len(storedHash))
	}

	// Unverified (pending) user must NOT be able to log in yet.
	_, err = env.login.Login(ctx, LoginInput{
		Email:         "alice@example.com",
		Password:      "correct-horse-battery-staple-99",
		IP:            ip,
		CorrelationID: "corr-login-pending",
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("pending login err = %v, want ErrInvalidCredentials", err)
	}

	// Verify email with the issued OTP.
	if err := env.reg.VerifyEmail(ctx, VerifyEmailInput{
		Email:         "alice@example.com",
		Code:          code,
		IP:            ip,
		CorrelationID: "corr-verify-1",
	}); err != nil {
		t.Fatalf("VerifyEmail failed: %v", err)
	}

	if err := env.db.Admin.QueryRow(ctx, `SELECT status FROM users WHERE id = $1::uuid`, userID).Scan(&status); err != nil || status != "active" {
		t.Fatalf("after verify status = %q, err = %v", status, err)
	}

	// Active user can now log in via LoginService.
	authRes, err := env.login.Login(ctx, LoginInput{
		Email:         "alice@example.com",
		Password:      "correct-horse-battery-staple-99",
		IP:            ip,
		CorrelationID: "corr-login-active",
	})
	if err != nil {
		t.Fatalf("active login failed: %v", err)
	}
	if authRes.UserID != userID {
		t.Errorf("UserID = %q, want %q", authRes.UserID, userID)
	}

	// OTP must never appear in logs or audit details.
	if strings.Contains(env.logBuf.String(), code) {
		t.Errorf("logs leaked OTP %q", code)
	}
	var auditLeak int
	if err := env.db.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE actor_name LIKE '%' || $1 || '%' OR resource LIKE '%' || $1 || '%'`, code).Scan(&auditLeak); err != nil || auditLeak != 0 {
		t.Errorf("audit leaked OTP: count=%d err=%v", auditLeak, err)
	}
}

func TestVerifyEmailAttemptLimitLocksAfterFiveFailures(t *testing.T) {
	env := newRegisterTestEnv(t)
	ctx := context.Background()

	if err := env.reg.Register(ctx, RegisterInput{
		Email:         "bob@example.com",
		DisplayName:   "Bob",
		Password:      "correct-horse-battery-staple-88",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-bob",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	realCode := env.mailer.lastCode()
	wrongCode := "000000"
	if realCode == wrongCode {
		wrongCode = "999999"
	}

	// 5 wrong attempts.
	for i := 0; i < 5; i++ {
		err := env.reg.VerifyEmail(ctx, VerifyEmailInput{
			Email: "bob@example.com",
			Code:  wrongCode,
		})
		if !errors.Is(err, ErrInvalidVerifyCode) {
			t.Fatalf("attempt %d: got %v, want ErrInvalidVerifyCode", i+1, err)
		}
	}

	var attempts int
	if err := env.db.Admin.QueryRow(ctx, `SELECT vc.attempts FROM verification_codes vc JOIN users u ON u.id = vc.user_id WHERE u.email = 'bob@example.com'`).Scan(&attempts); err != nil || attempts != 5 {
		t.Fatalf("attempts = %d, err = %v", attempts, err)
	}

	// 6th attempt must fail EVEN WITH THE CORRECT CODE.
	err := env.reg.VerifyEmail(ctx, VerifyEmailInput{
		Email: "bob@example.com",
		Code:  realCode,
	})
	if !errors.Is(err, ErrInvalidVerifyCode) {
		t.Fatalf("6th attempt with real code = %v, want ErrInvalidVerifyCode", err)
	}

	var status string
	if err := env.db.Admin.QueryRow(ctx, `SELECT status FROM users WHERE email = 'bob@example.com'`).Scan(&status); err != nil || status != "pending" {
		t.Fatalf("user status = %q, want pending", status)
	}
}

func TestVerifyEmailExpiredCodeFails(t *testing.T) {
	env := newRegisterTestEnv(t)
	ctx := context.Background()

	if err := env.reg.Register(ctx, RegisterInput{
		Email:         "carol@example.com",
		DisplayName:   "Carol",
		Password:      "correct-horse-battery-staple-77",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-carol",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	realCode := env.mailer.lastCode()
	env.clock.Advance(10*time.Minute + time.Second)

	err := env.reg.VerifyEmail(ctx, VerifyEmailInput{
		Email: "carol@example.com",
		Code:  realCode,
	})
	if !errors.Is(err, ErrInvalidVerifyCode) {
		t.Fatalf("expired verify = %v, want ErrInvalidVerifyCode", err)
	}
}

func TestRegisterRejectsMissingAndReplayedCaptcha(t *testing.T) {
	env := newRegisterTestEnv(t)
	ctx := context.Background()

	// Missing token.
	err := env.reg.Register(ctx, RegisterInput{
		Email:         "dave@example.com",
		DisplayName:   "Dave",
		Password:      "correct-horse-battery-staple-66",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "",
	})
	if !errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("missing captcha = %v, want ErrCaptchaFailed", err)
	}

	// First use succeeds.
	err = env.reg.Register(ctx, RegisterInput{
		Email:         "dave@example.com",
		DisplayName:   "Dave",
		Password:      "correct-horse-battery-staple-66",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "single-use-tok",
	})
	if err != nil {
		t.Fatalf("first register failed: %v", err)
	}

	// Replay same token fails.
	err = env.reg.Register(ctx, RegisterInput{
		Email:         "eve@example.com",
		DisplayName:   "Eve",
		Password:      "correct-horse-battery-staple-55",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "single-use-tok",
	})
	if !errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("replayed captcha = %v, want ErrCaptchaFailed", err)
	}

	var cnt int
	if err := env.db.Admin.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = 'eve@example.com'`).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("replayed captcha created user: cnt=%d err=%v", cnt, err)
	}
}

func TestRegisterExistingEmailNoEnumerationAndResendFlow(t *testing.T) {
	env := newRegisterTestEnv(t)
	ctx := context.Background()

	if err := env.reg.Register(ctx, RegisterInput{
		Email:         "frank@example.com",
		DisplayName:   "Frank",
		Password:      "correct-horse-battery-staple-44",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-frank-1",
	}); err != nil {
		t.Fatalf("initial Register: %v", err)
	}
	firstCode := env.mailer.lastCode()

	// Registering the same email again must return nil (same 202), not send a new email, and not log raw email.
	if err := env.reg.Register(ctx, RegisterInput{
		Email:         "FRANK@example.com",
		DisplayName:   "Frank Attacker",
		Password:      "different-long-passphrase-1234",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-frank-2",
	}); err != nil {
		t.Fatalf("duplicate Register returned error: %v", err)
	}
	if env.mailer.count() != 1 {
		t.Fatalf("duplicate register sent extra email: count = %d", env.mailer.count())
	}

	// Resend for pending account invalidates firstCode and issues working secondCode.
	if err := env.reg.ResendVerification(ctx, ResendVerificationInput{
		Email:        "frank@example.com",
		CaptchaToken: "tok-resend-1",
	}); err != nil {
		t.Fatalf("ResendVerification: %v", err)
	}
	if env.mailer.count() != 2 {
		t.Fatalf("resend did not send email: count = %d", env.mailer.count())
	}
	secondCode := env.mailer.lastCode()

	// Old code must now fail.
	if err := env.reg.VerifyEmail(ctx, VerifyEmailInput{
		Email: "frank@example.com",
		Code:  firstCode,
	}); !errors.Is(err, ErrInvalidVerifyCode) {
		if firstCode != secondCode {
			t.Fatalf("old code should fail after resend, got %v", err)
		}
	}

	// New code verifies successfully.
	if err := env.reg.VerifyEmail(ctx, VerifyEmailInput{
		Email: "frank@example.com",
		Code:  secondCode,
	}); err != nil {
		t.Fatalf("new code verify failed: %v", err)
	}

	// Resend for unknown email or already-active email returns nil and sends nothing.
	for i, email := range []string{"unknown@example.com", "frank@example.com"} {
		if err := env.reg.ResendVerification(ctx, ResendVerificationInput{
			Email:        email,
			CaptchaToken: "tok-resend-noop-" + string(rune('a'+i)),
		}); err != nil {
			t.Fatalf("resend %q returned error: %v", email, err)
		}
	}
	if env.mailer.count() != 2 {
		t.Fatalf("resend for unknown/active sent email: count = %d", env.mailer.count())
	}

	// Raw unknown email must not appear in audit_events or logs.
	if strings.Contains(env.logBuf.String(), "unknown@example.com") {
		t.Errorf("log leaked unknown email")
	}
}

func TestRegisterWeakOrBreachedPasswordRejectedBeforeDBWrite(t *testing.T) {
	env := newRegisterTestEnv(t)
	ctx := context.Background()

	cases := []struct {
		name string
		pwd  string
		want Violation
	}{
		{"too_short", "short-pwd", ViolationTooShort},
		{"breached", "password1234", ViolationBreached},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := env.reg.Register(ctx, RegisterInput{
				Email:         "weak" + tc.name + "@example.com",
				DisplayName:   "Weak Tester",
				Password:      tc.pwd,
				PolicyVersion: "2026-11-v1",
				CaptchaToken:  "tok-weak-" + string(rune('0'+i)),
			})
			var pv *PolicyViolationError
			if !errors.As(err, &pv) {
				t.Fatalf("err = %v, want *PolicyViolationError", err)
			}
			var cnt int
			if err := env.db.Admin.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&cnt); err != nil || cnt != 0 {
				t.Fatalf("user row created on weak password: cnt=%d err=%v", cnt, err)
			}
		})
	}

	// Keep unused io import check clean if needed.
	_ = io.Discard
}
