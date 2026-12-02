package main

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/alerts"
	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
	"serein/backend/internal/httpx"
	"serein/backend/internal/mfa"
	"serein/backend/internal/rbac"
	"serein/backend/internal/testdb"
	"serein/backend/internal/users"
)

type capAccountMailer struct {
	mu          sync.Mutex
	resetTokens []string
	emailCodes  []string
}

func (m *capAccountMailer) SendPasswordReset(_ context.Context, _, resetToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetTokens = append(m.resetTokens, resetToken)
	return nil
}

func (m *capAccountMailer) SendEmailChangeCode(_ context.Context, _, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emailCodes = append(m.emailCodes, code)
	return nil
}

func (m *capAccountMailer) latestResetToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.resetTokens) == 0 {
		return ""
	}
	return m.resetTokens[len(m.resetTokens)-1]
}

func (m *capAccountMailer) latestEmailCode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.emailCodes) == 0 {
		return ""
	}
	return m.emailCodes[len(m.emailCodes)-1]
}

func newFullHTTPTestApp(t *testing.T, db *testdb.Env, clk *fakeClock) (*App, http.Handler, *auth.PasswordHasher, *capAccountMailer) {
	t.Helper()
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))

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

	cfg := &config.Config{
		Env:    config.EnvDev,
		Addr:   ":8080",
		Keys:   keys,
		Hasher: keyed,
		JWT:    jwtKeys,
	}
	aud := audit.New(db.App, keys, log)
	pwHasher := auth.NewPasswordHasher(auth.Argon2Params{
		MemoryKiB:   8,
		Iterations:  1,
		Parallelism: 1,
		SaltLen:     16,
		KeyLen:      32,
	}, 2)
	policy := &auth.PasswordPolicy{MinLen: 12, MaxLen: 128, Breach: auth.NewOfflineChecker()}
	regMailer := &testCapMailer{}
	acctMailer := &capAccountMailer{}
	captcha := auth.NewHCaptchaVerifier(auth.HCaptchaConfig{
		Secret:          auth.HCaptchaTestSecret,
		AllowTestSecret: true,
	})

	regSvc := auth.NewRegisterService(db.App, pwHasher, policy, keyed, captcha, regMailer, aud, clk, log)
	loginSvc := auth.NewLoginService(db.App, pwHasher, keyed, aud, clk, auth.DefaultThrottlePolicy(), log)
	sessionSvc := auth.NewSessionService(db.App, jwtKeys, keyed, aud, clk, auth.DefaultSessionConfig(), log)
	authz := rbac.NewAuthorizer(db.App, aud, nil, log)
	roleReqSvc := rbac.NewRoleRequestService(db.App, authz, aud, sessionRevokerAdapter{sessions: sessionSvc}, clk, log)
	mfaSvc := mfa.NewService(db.App, keys, keyed, aud, clk, log)
	usersSvc := users.NewService(db.App, pwHasher, policy, keyed, sessionSvc, mfaSvc, captcha, acctMailer, aud, clk, log)
	alertsSvc := alerts.NewService(db.App, aud, nil, clk, log)

	app := &App{
		Config:       cfg,
		Pool:         db.App,
		Audit:        aud,
		Authz:        authz,
		Register:     regSvc,
		Login:        loginSvc,
		Sessions:     sessionSvc,
		RoleRequests: roleReqSvc,
		MFA:          mfaSvc,
		Users:        usersSvc,
		Alerts:       alertsSvc,
		pwHasher:     pwHasher,
		Log:          log,
	}
	return app, app.routes(), pwHasher, acctMailer
}

func decodeBase32Secret(t *testing.T, manualKey string) []byte {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(manualKey)
	if err != nil {
		t.Fatalf("decode manual_key: %v", err)
	}
	return raw
}

func totpNow(secret []byte, now time.Time) string {
	code, _ := mfa.ComputeTOTP(secret, now, 30, 6)
	return code
}

func TestMFAHTTPFlowAndPrivilegedEnforcement(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	_, handler, pwHasher, _ := newFullHTTPTestApp(t, db, clk)

	const memberPass = "test-passphrase-mfa-member"
	const adminPass = "test-passphrase-mfa-admin"
	_ = seedActiveUser(t, db, pwHasher, "mfa-member@example.com", "Member User", memberPass, rbac.RoleMember)
	_ = seedActiveUser(t, db, pwHasher, "mfa-admin@example.com", "Admin User", adminPass, rbac.RoleMember, rbac.RoleAdmin)

	memTok := mustLoginHTTP(t, handler, "mfa-member@example.com", memberPass, "198.51.100.80")
	admTok := mustLoginHTTP(t, handler, "mfa-admin@example.com", adminPass, "198.51.100.81")

	// 1. Member enrolls -> 200 {otpauth_uri, manual_key}.
	recEnr := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enroll", memTok.AccessToken, nil, nil)
	if recEnr.Code != http.StatusOK {
		t.Fatalf("POST /v1/me/mfa/enroll status = %d, body = %s", recEnr.Code, recEnr.Body.String())
	}
	var enr mfaEnrollResponse
	if err := json.Unmarshal(recEnr.Body.Bytes(), &enr); err != nil {
		t.Fatalf("decode MfaEnrollment: %v", err)
	}
	if enr.ManualKey == "" || !strings.HasPrefix(enr.OTPAuthURI, "otpauth://totp/Serein:") {
		t.Fatalf("unexpected MfaEnrollment: %+v", enr)
	}
	secret := decodeBase32Secret(t, enr.ManualKey)

	// Invalid TOTP code -> 401 invalid_mfa_code.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enable", memTok.AccessToken, mfaCodePayload{
		Code: "000000",
	}, nil), http.StatusUnauthorized, httpx.CodeInvalidMFACode)

	// Valid TOTP code -> 200 {backup_codes} (10 codes).
	recEnable := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enable", memTok.AccessToken, mfaCodePayload{
		Code: totpNow(secret, clk.Now()),
	}, nil)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("POST /v1/me/mfa/enable status = %d, body = %s", recEnable.Code, recEnable.Body.String())
	}
	var bc1 backupCodesResponse
	if err := json.Unmarshal(recEnable.Body.Bytes(), &bc1); err != nil {
		t.Fatalf("decode BackupCodes: %v", err)
	}
	if len(bc1.BackupCodes) != 10 {
		t.Fatalf("backup codes count = %d, want 10", len(bc1.BackupCodes))
	}

	// Re-enrolling when already enabled -> 409 conflict.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enroll", memTok.AccessToken, nil, nil), http.StatusConflict, httpx.CodeConflict)

	// 2. Regenerate backup codes -> requires password & valid code -> returns 10 fresh codes.
	clk.Advance(30 * time.Second)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/backup-codes/regenerate", memTok.AccessToken, mfaPasswordCodePayload{
		Password: strings.Repeat("wrongpw-", 3),
		Code:     totpNow(secret, clk.Now()),
	}, nil), http.StatusUnauthorized, httpx.CodeInvalidCredentials)

	recRegen := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/backup-codes/regenerate", memTok.AccessToken, mfaPasswordCodePayload{
		Password: memberPass,
		Code:     totpNow(secret, clk.Now()),
	}, nil)
	if recRegen.Code != http.StatusOK {
		t.Fatalf("POST /v1/me/mfa/backup-codes/regenerate status = %d, body = %s", recRegen.Code, recRegen.Body.String())
	}
	var bc2 backupCodesResponse
	if err := json.Unmarshal(recRegen.Body.Bytes(), &bc2); err != nil {
		t.Fatalf("decode regenerated BackupCodes: %v", err)
	}
	if len(bc2.BackupCodes) != 10 || slices.Equal(bc1.BackupCodes, bc2.BackupCodes) {
		t.Fatalf("expected 10 new backup codes distinct from previous")
	}

	// 3. Member disables MFA -> 204 No Content.
	clk.Advance(30 * time.Second)
	recDisable := doJSONReq(t, handler, http.MethodDelete, "/v1/me/mfa", memTok.AccessToken, mfaPasswordCodePayload{
		Password: memberPass,
		Code:     totpNow(secret, clk.Now()),
	}, nil)
	if recDisable.Code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/me/mfa member status = %d, body = %s", recDisable.Code, recDisable.Body.String())
	}

	// 4. Privileged admin enrolls & enables MFA, then DELETE /v1/me/mfa -> 403 mfa_enrollment_required.
	recAdmEnr := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enroll", admTok.AccessToken, nil, nil)
	if recAdmEnr.Code != http.StatusOK {
		t.Fatalf("admin enroll status = %d", recAdmEnr.Code)
	}
	var admEnr mfaEnrollResponse
	_ = json.Unmarshal(recAdmEnr.Body.Bytes(), &admEnr)
	admSecret := decodeBase32Secret(t, admEnr.ManualKey)

	recAdmEnable := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enable", admTok.AccessToken, mfaCodePayload{
		Code: totpNow(admSecret, clk.Now()),
	}, nil)
	if recAdmEnable.Code != http.StatusOK {
		t.Fatalf("admin enable status = %d", recAdmEnable.Code)
	}

	clk.Advance(30 * time.Second)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodDelete, "/v1/me/mfa", admTok.AccessToken, mfaPasswordCodePayload{
		Password: adminPass,
		Code:     totpNow(admSecret, clk.Now()),
	}, nil), http.StatusForbidden, httpx.CodeMFAEnrollmentRequired)
}

func TestAccountRecoveryProfileEmailAndSessionsHTTP(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC))
	_, handler, pwHasher, mailer := newFullHTTPTestApp(t, db, clk)

	const pass1 = "purple-falcon-cedar-01"
	const pass2 = "cobalt-river-quartz-02"
	const pass3 = "silver-maple-anchor-03"
	_ = seedActiveUser(t, db, pwHasher, "acct@example.com", "Acct User", pass1, rbac.RoleMember)

	tok1 := mustLoginHTTP(t, handler, "acct@example.com", pass1, "198.51.100.90")
	clk.Advance(time.Second)
	tok2 := mustLoginHTTP(t, handler, "acct@example.com", pass1, "198.51.100.91")

	// GET /v1/me & PATCH /v1/me.
	recGetMe := doJSONReq(t, handler, http.MethodGet, "/v1/me", tok1.AccessToken, nil, nil)
	if recGetMe.Code != http.StatusOK {
		t.Fatalf("GET /v1/me status = %d, body = %s", recGetMe.Code, recGetMe.Body.String())
	}
	var prof profileResponse
	if err := json.Unmarshal(recGetMe.Body.Bytes(), &prof); err != nil {
		t.Fatalf("decode Profile: %v", err)
	}
	if prof.Email != "acct@example.com" || !prof.EmailVerified || prof.MFAEnabled || prof.MFAMandatory {
		t.Fatalf("unexpected Profile: %+v", prof)
	}

	recPatchMe := doJSONReq(t, handler, http.MethodPatch, "/v1/me", tok1.AccessToken, profileUpdatePayload{
		DisplayName: "Acct Renamed",
	}, nil)
	if recPatchMe.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/me status = %d, body = %s", recPatchMe.Code, recPatchMe.Body.String())
	}
	_ = json.Unmarshal(recPatchMe.Body.Bytes(), &prof)
	if prof.DisplayName != "Acct Renamed" {
		t.Fatalf("updated DisplayName = %q, want Acct Renamed", prof.DisplayName)
	}

	// GET /v1/me/sessions lists 2 sessions; DELETE /v1/me/sessions/{id} revokes the non-current one.
	recSess := doJSONReq(t, handler, http.MethodGet, "/v1/me/sessions", tok1.AccessToken, nil, nil)
	if recSess.Code != http.StatusOK {
		t.Fatalf("GET /v1/me/sessions status = %d", recSess.Code)
	}
	var sessPage sessionPageResponse
	if err := json.Unmarshal(recSess.Body.Bytes(), &sessPage); err != nil {
		t.Fatalf("decode SessionPage: %v", err)
	}
	if len(sessPage.Items) != 2 {
		t.Fatalf("sessions len = %d, want 2", len(sessPage.Items))
	}
	var otherID string
	for _, s := range sessPage.Items {
		if !s.Current {
			otherID = s.ID
		}
	}
	if otherID == "" {
		t.Fatal("expected non-current session id")
	}

	recDelSess := doJSONReq(t, handler, http.MethodDelete, "/v1/me/sessions/"+otherID, tok1.AccessToken, nil, nil)
	if recDelSess.Code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/me/sessions status = %d", recDelSess.Code)
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/me", tok2.AccessToken, nil, nil), http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Start another session and verify revoke-others kills it while keeping tok1 alive.
	tok3 := mustLoginHTTP(t, handler, "acct@example.com", pass1, "198.51.100.92")
	recRevokeOthers := doJSONReq(t, handler, http.MethodPost, "/v1/me/sessions/revoke-others", tok1.AccessToken, nil, nil)
	if recRevokeOthers.Code != http.StatusNoContent {
		t.Fatalf("POST /v1/me/sessions/revoke-others status = %d", recRevokeOthers.Code)
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/me", tok3.AccessToken, nil, nil), http.StatusUnauthorized, httpx.CodeUnauthenticated)
	if rec := doJSONReq(t, handler, http.MethodGet, "/v1/me", tok1.AccessToken, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("current session tok1 should remain valid, got %d", rec.Code)
	}

	// Email change flow -> 202 then 204 confirm.
	recEC := doJSONReq(t, handler, http.MethodPost, "/v1/me/email-change", tok1.AccessToken, emailChangePayload{
		NewEmail:        "acct-new@example.com",
		CurrentPassword: pass1,
	}, nil)
	if recEC.Code != http.StatusAccepted {
		t.Fatalf("POST /v1/me/email-change status = %d, body = %s", recEC.Code, recEC.Body.String())
	}
	ecCode := mailer.latestEmailCode()
	if ecCode == "" {
		t.Fatal("expected email change code to be mailed")
	}
	recECConfirm := doJSONReq(t, handler, http.MethodPost, "/v1/me/email-change/confirm", tok1.AccessToken, emailChangeConfirmPayload{
		Code: ecCode,
	}, nil)
	if recECConfirm.Code != http.StatusNoContent {
		t.Fatalf("POST /v1/me/email-change/confirm status = %d, body = %s", recECConfirm.Code, recECConfirm.Body.String())
	}

	// POST /v1/me/password -> 204.
	recChgPw := doJSONReq(t, handler, http.MethodPost, "/v1/me/password", tok1.AccessToken, passwordChangePayload{
		CurrentPassword: pass1,
		NewPassword:     pass2,
	}, nil)
	if recChgPw.Code != http.StatusNoContent {
		t.Fatalf("POST /v1/me/password status = %d, body = %s", recChgPw.Code, recChgPw.Body.String())
	}

	// Password forgot -> identical 202 for unknown and existing emails (no enumeration).
	recForgotUnknown := doJSONReq(t, handler, http.MethodPost, "/v1/auth/password/forgot", "", forgotPasswordPayload{
		Email:        "nobody@example.com",
		CaptchaToken: "tok-forgot-1",
	}, nil)
	recForgotKnown := doJSONReq(t, handler, http.MethodPost, "/v1/auth/password/forgot", "", forgotPasswordPayload{
		Email:        "acct-new@example.com",
		CaptchaToken: "tok-forgot-2",
	}, nil)
	if recForgotUnknown.Code != http.StatusAccepted || recForgotKnown.Code != http.StatusAccepted || recForgotUnknown.Body.String() != recForgotKnown.Body.String() {
		t.Fatalf("forgot mismatch: %d/%q vs %d/%q", recForgotUnknown.Code, recForgotUnknown.Body.String(), recForgotKnown.Code, recForgotKnown.Body.String())
	}
	resetToken := mailer.latestResetToken()
	if resetToken == "" {
		t.Fatal("expected password reset token")
	}

	// Enable MFA on the account -> password reset must require MFA step-up (401 mfa_required / 401 invalid_mfa_code).
	recEnr := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enroll", tok1.AccessToken, nil, nil)
	var enr mfaEnrollResponse
	_ = json.Unmarshal(recEnr.Body.Bytes(), &enr)
	secret := decodeBase32Secret(t, enr.ManualKey)
	if rec := doJSONReq(t, handler, http.MethodPost, "/v1/me/mfa/enable", tok1.AccessToken, mfaCodePayload{
		Code: totpNow(secret, clk.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("enable MFA status = %d", rec.Code)
	}

	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/auth/password/reset", "", resetPasswordPayload{
		Token:       resetToken,
		NewPassword: pass3,
	}, nil), http.StatusUnauthorized, httpx.CodeMFARequired)

	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/auth/password/reset", "", resetPasswordPayload{
		Token:       resetToken,
		NewPassword: pass3,
		MFACode:     "000000",
	}, nil), http.StatusUnauthorized, httpx.CodeInvalidMFACode)

	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/auth/password/reset", "", resetPasswordPayload{
		Token:       "invalid-reset-token-value",
		NewPassword: pass3,
	}, nil), http.StatusBadRequest, httpx.CodeInvalidInput)

	clk.Advance(30 * time.Second)
	recResetOK := doJSONReq(t, handler, http.MethodPost, "/v1/auth/password/reset", "", resetPasswordPayload{
		Token:       resetToken,
		NewPassword: pass3,
		MFACode:     totpNow(secret, clk.Now()),
	}, nil)
	if recResetOK.Code != http.StatusNoContent {
		t.Fatalf("POST /v1/auth/password/reset status = %d, body = %s", recResetOK.Code, recResetOK.Body.String())
	}

	// Reset revokes all active sessions immediately.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/me", tok1.AccessToken, nil, nil), http.StatusUnauthorized, httpx.CodeUnauthenticated)
	_ = mustLoginHTTP(t, handler, "acct-new@example.com", pass3, "198.51.100.93")
}

func TestAdminUsersAndContainmentHTTP(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
	_, handler, pwHasher, _ := newFullHTTPTestApp(t, db, clk)

	const samplePass = "test-passphrase-admin-contain"
	targetID := seedActiveUser(t, db, pwHasher, "contain-target@example.com", "Target User", samplePass, rbac.RoleMember)
	_ = seedActiveUser(t, db, pwHasher, "contain-admin@example.com", "Admin Op", samplePass, rbac.RoleMember, rbac.RoleAdmin)
	_ = seedActiveUser(t, db, pwHasher, "contain-so@example.com", "Security Op", samplePass, rbac.RoleMember, rbac.RoleSecurityOfficer)
	_ = seedActiveUser(t, db, pwHasher, "contain-aud@example.com", "Auditor Op", samplePass, rbac.RoleMember, rbac.RoleAuditor)

	targetTok := mustLoginHTTP(t, handler, "contain-target@example.com", samplePass, "198.51.100.100")
	admTok := mustLoginHTTP(t, handler, "contain-admin@example.com", samplePass, "198.51.100.101")
	soTok := mustLoginHTTP(t, handler, "contain-so@example.com", samplePass, "198.51.100.102")
	audTok := mustLoginHTTP(t, handler, "contain-aud@example.com", samplePass, "198.51.100.103")

	// Member denied on /v1/admin/users -> 403 forbidden.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/admin/users", targetTok.AccessToken, nil, nil), http.StatusForbidden, httpx.CodeForbidden)

	// Auditor can read /v1/admin/users & /v1/admin/users/{id}, but gets 403 forbidden on /disable.
	recAudList := doJSONReq(t, handler, http.MethodGet, "/v1/admin/users?status=active&q=Target", audTok.AccessToken, nil, nil)
	if recAudList.Code != http.StatusOK {
		t.Fatalf("auditor GET /v1/admin/users status = %d, body = %s", recAudList.Code, recAudList.Body.String())
	}
	var userPage adminUserPageResponse
	if err := json.Unmarshal(recAudList.Body.Bytes(), &userPage); err != nil || len(userPage.Items) != 1 || userPage.Items[0].ID != targetID {
		t.Fatalf("unexpected admin user list: err=%v page=%+v", err, userPage)
	}
	if recAudGet := doJSONReq(t, handler, http.MethodGet, "/v1/admin/users/"+targetID, audTok.AccessToken, nil, nil); recAudGet.Code != http.StatusOK {
		t.Fatalf("auditor GET /v1/admin/users/{id} status = %d", recAudGet.Code)
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/admin/users/"+targetID+"/disable", audTok.AccessToken, containPayload{
		Reason: "auditor should not be allowed to mutate",
	}, nil), http.StatusForbidden, httpx.CodeForbidden)

	// Admin force-logout kills target Bearer token on the very next request.
	recForce := doJSONReq(t, handler, http.MethodPost, "/v1/admin/users/"+targetID+"/force-logout", admTok.AccessToken, containPayload{
		Reason: "suspected credential leak",
	}, nil)
	if recForce.Code != http.StatusOK {
		t.Fatalf("POST /force-logout status = %d, body = %s", recForce.Code, recForce.Body.String())
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/me", targetTok.AccessToken, nil, nil), http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Target logs in again; security_officer disables target -> session killed immediately & status='disabled'.
	targetTok2 := mustLoginHTTP(t, handler, "contain-target@example.com", samplePass, "198.51.100.104")
	recDisable := doJSONReq(t, handler, http.MethodPost, "/v1/admin/users/"+targetID+"/disable", soTok.AccessToken, containPayload{
		Reason: "account compromised",
	}, nil)
	if recDisable.Code != http.StatusOK {
		t.Fatalf("POST /disable status = %d, body = %s", recDisable.Code, recDisable.Body.String())
	}
	var disabledUser adminUserResponse
	_ = json.Unmarshal(recDisable.Body.Bytes(), &disabledUser)
	if disabledUser.Status != "disabled" {
		t.Fatalf("status = %q, want disabled", disabledUser.Status)
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/me", targetTok2.AccessToken, nil, nil), http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Re-enable target -> status='active'; trigger account lockout, then admin /unlock restores login immediately.
	recEnable := doJSONReq(t, handler, http.MethodPost, "/v1/admin/users/"+targetID+"/enable", admTok.AccessToken, containPayload{
		Reason: "incident resolved",
	}, nil)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("POST /enable status = %d, body = %s", recEnable.Code, recEnable.Body.String())
	}
	for i := 0; i < 5; i++ {
		_ = doJSONReq(t, handler, http.MethodPost, "/v1/auth/login", "", loginRequest{
			Email:    "contain-target@example.com",
			Password: strings.Repeat("badpw-", 3),
		}, map[string]string{"X-Forwarded-For": "198.51.100.110"})
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/auth/login", "", loginRequest{
		Email:    "contain-target@example.com",
		Password: samplePass,
	}, map[string]string{"X-Forwarded-For": "198.51.100.111"}), http.StatusTooManyRequests, httpx.CodeTooManyAttempts)

	recUnlock := doJSONReq(t, handler, http.MethodPost, "/v1/admin/users/"+targetID+"/unlock", admTok.AccessToken, containPayload{
		Reason: "verified account holder via support",
	}, nil)
	if recUnlock.Code != http.StatusOK {
		t.Fatalf("POST /unlock status = %d, body = %s", recUnlock.Code, recUnlock.Body.String())
	}
	_ = mustLoginHTTP(t, handler, "contain-target@example.com", samplePass, "198.51.100.112")
}

func TestDemoStory4AuditLogVerifyExportAndTamperHTTP(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC))
	_, handler, pwHasher, _ := newFullHTTPTestApp(t, db, clk)

	const samplePass = "test-passphrase-demo-story4"
	_ = seedActiveUser(t, db, pwHasher, "audit-so@example.com", "Security Officer", samplePass, rbac.RoleMember, rbac.RoleSecurityOfficer)
	_ = seedActiveUser(t, db, pwHasher, "audit-aud@example.com", "Auditor", samplePass, rbac.RoleMember, rbac.RoleAuditor)
	_ = seedActiveUser(t, db, pwHasher, "audit-adm@example.com", "Admin", samplePass, rbac.RoleMember, rbac.RoleAdmin)
	_ = seedActiveUser(t, db, pwHasher, "audit-mem@example.com", "Member", samplePass, rbac.RoleMember)

	soTok := mustLoginHTTP(t, handler, "audit-so@example.com", samplePass, "198.51.100.120")
	audTok := mustLoginHTTP(t, handler, "audit-aud@example.com", samplePass, "198.51.100.121")
	admTok := mustLoginHTTP(t, handler, "audit-adm@example.com", samplePass, "198.51.100.122")
	memTok := mustLoginHTTP(t, handler, "audit-mem@example.com", samplePass, "198.51.100.123")

	// Separation of duties: admin and member are denied on audit read/verify/export (403 forbidden).
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/audit/events", admTok.AccessToken, nil, nil), http.StatusForbidden, httpx.CodeForbidden)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/audit/verify", admTok.AccessToken, nil, nil), http.StatusForbidden, httpx.CodeForbidden)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/audit/export", admTok.AccessToken, nil, nil), http.StatusForbidden, httpx.CodeForbidden)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/audit/events", memTok.AccessToken, nil, nil), http.StatusForbidden, httpx.CodeForbidden)

	// Security officer & auditor verify intact chain -> valid: true.
	for _, tok := range []string{soTok.AccessToken, audTok.AccessToken} {
		recV := doJSONReq(t, handler, http.MethodGet, "/v1/audit/verify", tok, nil, nil)
		if recV.Code != http.StatusOK {
			t.Fatalf("GET /v1/audit/verify status = %d, body = %s", recV.Code, recV.Body.String())
		}
		var v auditVerifyResponse
		if err := json.Unmarshal(recV.Body.Bytes(), &v); err != nil {
			t.Fatalf("decode AuditVerify: %v", err)
		}
		if !v.Valid || v.EventsChecked == 0 || v.FirstBrokenID != nil {
			t.Fatalf("expected valid audit verify response, got %+v", v)
		}
	}

	// Auditor reads paginated filtered audit events & NDJSON export.
	recEv := doJSONReq(t, handler, http.MethodGet, "/v1/audit/events?limit=2&action_prefix=auth.&outcome=success", audTok.AccessToken, nil, nil)
	if recEv.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit/events status = %d, body = %s", recEv.Code, recEv.Body.String())
	}
	var page auditEventPageResponse
	if err := json.Unmarshal(recEv.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode AuditEventPage: %v", err)
	}
	if len(page.Items) == 0 || page.Items[0].Hash == "" || page.Items[0].PrevHash == "" {
		t.Fatalf("expected hashed audit events, got %+v", page)
	}

	recExp := doJSONReq(t, handler, http.MethodGet, "/v1/audit/export", soTok.AccessToken, nil, nil)
	if recExp.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit/export status = %d", recExp.Code)
	}
	if !strings.Contains(recExp.Header().Get("Content-Type"), "application/x-ndjson") ||
		!strings.HasPrefix(recExp.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("unexpected export headers: ct=%q cd=%q", recExp.Header().Get("Content-Type"), recExp.Header().Get("Content-Disposition"))
	}
	lines := strings.Split(strings.TrimSpace(recExp.Body.String()), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected >= 3 NDJSON audit lines, got %d", len(lines))
	}

	// Tamper with one audit_events row directly via db.Admin and confirm GET /v1/audit/verify catches it!
	ctx := context.Background()
	var tamperID int64
	if err := db.Admin.QueryRow(ctx, `SELECT id FROM audit_events ORDER BY id ASC LIMIT 1`).Scan(&tamperID); err != nil {
		t.Fatalf("find tamper row: %v", err)
	}
	if _, err := db.Admin.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change`); err != nil {
		t.Fatalf("disable trigger: %v", err)
	}
	if _, err := db.Admin.Exec(ctx, `UPDATE audit_events SET resource = 'tampered-resource' WHERE id = $1`, tamperID); err != nil {
		t.Fatalf("tamper row: %v", err)
	}
	if _, err := db.Admin.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_change`); err != nil {
		t.Fatalf("re-enable trigger: %v", err)
	}

	recBroken := doJSONReq(t, handler, http.MethodGet, "/v1/audit/verify", soTok.AccessToken, nil, nil)
	if recBroken.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit/verify after tamper status = %d, body = %s", recBroken.Code, recBroken.Body.String())
	}
	var broken auditVerifyResponse
	if err := json.Unmarshal(recBroken.Body.Bytes(), &broken); err != nil {
		t.Fatalf("decode broken AuditVerify: %v", err)
	}
	if broken.Valid || broken.FirstBrokenID == nil || *broken.FirstBrokenID != tamperID {
		t.Fatalf("expected valid=false first_broken_id=%d, got %+v", tamperID, broken)
	}

	// Verify audit_chain_broken critical alert was created.
	var alertCount int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE rule = 'audit_chain_broken' AND severity = 'critical'`).Scan(&alertCount); err != nil {
		t.Fatalf("query alerts: %v", err)
	}
	if alertCount != 1 {
		t.Fatalf("expected 1 audit_chain_broken alert, got %d", alertCount)
	}
}
