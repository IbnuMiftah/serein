package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
	"serein/backend/internal/httpx"
	"serein/backend/internal/testdb"
)

func testHandler() http.Handler {
	app := &App{
		Log: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
	return app.routes()
}

var wantHeaders = map[string]string{
	"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
	"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options":    "nosniff",
	"X-Frame-Options":           "DENY",
	"Referrer-Policy":           "no-referrer",
	"Cache-Control":             "no-store",
}

func TestHealthzOKWithSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	testHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["status"] != "ok" {
		t.Fatalf("body = %q, want {\"status\":\"ok\"}", rec.Body.String())
	}
	for k, want := range wantHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if rec.Header().Get("X-Correlation-Id") == "" {
		t.Error("missing X-Correlation-Id")
	}
}

func TestUnknownRouteUsesErrorEnvelope(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/nope"}, {http.MethodPost, "/healthz"}, {http.MethodGet, "/v1/admin/users"},
	} {
		rec := httptest.NewRecorder()
		testHandler().ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: status = %d, want 404", tc.method, tc.path, rec.Code)
		}
		var e httpx.Error
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatalf("%s %s: not an error envelope: %q", tc.method, tc.path, rec.Body.String())
		}
		if e.Code != httpx.CodeNotFound || rec.Header().Get("X-Correlation-Id") == "" {
			t.Errorf("%s %s: bad envelope %+v (header=%q)", tc.method, tc.path, e, rec.Header().Get("X-Correlation-Id"))
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: security headers missing on error response", tc.method, tc.path)
		}
	}
}

func TestPanicIsRecoveredWithoutLeakingDetail(t *testing.T) {
	boom := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("secret internal detail: /var/lib/db password=hunter2")
	})
	rec := httptest.NewRecorder()
	httpx.Baseline(slog.New(slog.NewJSONHandler(io.Discard, nil)), boom).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	for _, leak := range []string{"secret internal detail", "hunter2", "/var/lib", "goroutine", ".go:"} {
		if strings.Contains(body, leak) {
			t.Errorf("response leaks %q: %s", leak, body)
		}
	}
	var e httpx.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != httpx.CodeInternal || e.CorrelationID == "" {
		t.Errorf("bad envelope: %q", body)
	}
}

func TestCorrelationIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		rec := httptest.NewRecorder()
		testHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		id := rec.Header().Get("X-Correlation-Id")
		if seen[id] {
			t.Fatalf("duplicate correlation id %q", id)
		}
		seen[id] = true
	}
}

func TestNewAppWiresAuditAndConfig(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, Addr: ":8080"}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	app := newApp(cfg, nil, nil, nil, log)
	if app.Config != cfg || app.Audit == nil || app.Authz == nil || app.Register == nil || app.Login == nil || app.Sessions == nil || app.RoleRequests == nil || app.Log != log {
		t.Fatalf("unexpected App wiring: %+v", app)
	}
	if app.routes() == nil || app.router == nil {
		t.Fatal("routes() did not initialize router")
	}
}

func TestOpenDBFailsClosedOnUnreachableHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	dsn := config.Secret("postgres://serein_app:superlongpassword1234567890@127.0.0.1:1/serein?sslmode=disable")
	pool, err := openDB(ctx, dsn)
	if err == nil {
		pool.Close()
		t.Fatal("expected error for unreachable database")
	}
	if strings.Contains(err.Error(), "superlongpassword1234567890") {
		t.Errorf("error leaked database password: %v", err)
	}
}

func TestLoadMailAndCaptchaFromEnvFailsClosed(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	t.Setenv("SMTP_PORT", "1025")
	t.Setenv("HCAPTCHA_SECRET", auth.HCaptchaTestSecret)
	if _, _, err := loadMailAndCaptchaFromEnv(config.EnvDev, nil); err == nil {
		t.Fatal("expected error when SMTP_HOST missing")
	}

	t.Setenv("SMTP_HOST", "mailpit")
	t.Setenv("HCAPTCHA_SECRET", "")
	if _, _, err := loadMailAndCaptchaFromEnv(config.EnvDev, nil); err == nil {
		t.Fatal("expected error when HCAPTCHA_SECRET missing")
	}

	t.Setenv("HCAPTCHA_SECRET", auth.HCaptchaTestSecret)
	if _, _, err := loadMailAndCaptchaFromEnv(config.EnvProd, nil); err == nil {
		t.Fatal("expected error when test hCaptcha secret is used in prod")
	}

	mailer, captcha, err := loadMailAndCaptchaFromEnv(config.EnvDev, nil)
	if err != nil || mailer == nil || captcha == nil {
		t.Fatalf("dev env failed: mailer=%v captcha=%v err=%v", mailer, captcha, err)
	}
}

type testCapMailer struct {
	codes []string
}

func (m *testCapMailer) SendVerificationCode(_ context.Context, _, code string) error {
	m.codes = append(m.codes, code)
	return nil
}

func TestRegistrationHTTPHandlersEndToEnd(t *testing.T) {
	db := testdb.New(t)
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))

	kek := make([]byte, crypto.KeySize)
	hmacMaster := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	_, _ = rand.Read(hmacMaster)
	keys, err := crypto.NewKeyRing("k1", map[string][]byte{"k1": kek})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	keyed, err := crypto.NewHasher(hmacMaster)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}

	cfg := &config.Config{Env: config.EnvDev, Addr: ":8080", Keys: keys, Hasher: keyed}
	aud := audit.New(db.App, keys, log)
	pwHasher := auth.NewPasswordHasher(auth.Argon2Params{MemoryKiB: 8, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 2)
	policy := &auth.PasswordPolicy{MinLen: 12, MaxLen: 128, Breach: auth.NewOfflineChecker()}
	mailer := &testCapMailer{}
	captcha := auth.NewHCaptchaVerifier(auth.HCaptchaConfig{
		Secret:          auth.HCaptchaTestSecret,
		AllowTestSecret: true,
	})
	reg := auth.NewRegisterService(db.App, pwHasher, policy, keyed, captcha, mailer, aud, auth.SystemClock{}, log)
	app := &App{
		Config:   cfg,
		Pool:     db.App,
		Audit:    aud,
		Register: reg,
		Log:      log,
	}
	handler := app.routes()

	postStruct := func(path string, payload any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	const samplePass = "test-passphrase-for-registration-01"

	// 1. Register new user -> 202.
	rec1 := postStruct("/v1/auth/register", registerRequest{
		Email:         "httpuser@example.com",
		DisplayName:   "HTTP User",
		Password:      samplePass,
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-http-1",
	})
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("register 1 status = %d, body = %s", rec1.Code, rec1.Body.String())
	}

	// 2. Register same email again -> identical 202 body (no enumeration).
	rec2 := postStruct("/v1/auth/register", registerRequest{
		Email:         "httpuser@example.com",
		DisplayName:   "HTTP User",
		Password:      samplePass,
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-http-2",
	})
	if rec2.Code != http.StatusAccepted || rec2.Body.String() != rec1.Body.String() {
		t.Fatalf("duplicate register mismatch: status=%d body=%q vs %q", rec2.Code, rec2.Body.String(), rec1.Body.String())
	}

	// 3. Replayed CAPTCHA -> 400 captcha_failed.
	recReplay := postStruct("/v1/auth/register", registerRequest{
		Email:         "other@example.com",
		DisplayName:   "Other",
		Password:      samplePass,
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-http-2",
	})
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("replay status = %d, want 400", recReplay.Code)
	}
	var e httpx.Error
	if err := json.Unmarshal(recReplay.Body.Bytes(), &e); err != nil || e.Code != httpx.CodeCaptchaFailed {
		t.Fatalf("replay body = %s", recReplay.Body.String())
	}

	// 4. Weak password -> 400 invalid_input.
	recWeak := postStruct("/v1/auth/register", registerRequest{
		Email:         "weak@example.com",
		DisplayName:   "Weak",
		Password:      "short",
		PolicyVersion: "2026-11-v1",
		CaptchaToken:  "tok-http-3",
	})
	if recWeak.Code != http.StatusBadRequest {
		t.Fatalf("weak password status = %d, want 400", recWeak.Code)
	}

	// 5. Resend verification -> 202 identical body for pending and unknown emails.
	recResend1 := postStruct("/v1/auth/resend-verification", resendVerificationRequest{
		Email:        "httpuser@example.com",
		CaptchaToken: "tok-http-4",
	})
	recResend2 := postStruct("/v1/auth/resend-verification", resendVerificationRequest{
		Email:        "nobody@example.com",
		CaptchaToken: "tok-http-5",
	})
	if recResend1.Code != http.StatusAccepted || recResend2.Code != http.StatusAccepted || recResend1.Body.String() != recResend2.Body.String() {
		t.Fatalf("resend mismatch: %d/%q vs %d/%q", recResend1.Code, recResend1.Body.String(), recResend2.Code, recResend2.Body.String())
	}

	// 6. Verify email with latest code -> 204.
	if len(mailer.codes) < 2 {
		t.Fatalf("expected 2 sent codes, got %d", len(mailer.codes))
	}
	latestCode := mailer.codes[len(mailer.codes)-1]
	recVerify := postStruct("/v1/auth/verify-email", verifyEmailRequest{
		Email: "httpuser@example.com",
		Code:  latestCode,
	})
	if recVerify.Code != http.StatusNoContent {
		t.Fatalf("verify status = %d, body = %s", recVerify.Code, recVerify.Body.String())
	}
}
