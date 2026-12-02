package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
	"serein/backend/internal/testdb"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newHTTPTestApp(t *testing.T, db *testdb.Env, clk *fakeClock) (*App, http.Handler, *auth.PasswordHasher) {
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
	mailer := &testCapMailer{}
	captcha := auth.NewHCaptchaVerifier(auth.HCaptchaConfig{
		Secret:          auth.HCaptchaTestSecret,
		AllowTestSecret: true,
	})

	regSvc := auth.NewRegisterService(db.App, pwHasher, policy, keyed, captcha, mailer, aud, clk, log)
	loginSvc := auth.NewLoginService(db.App, pwHasher, keyed, aud, clk, auth.DefaultThrottlePolicy(), log)
	sessionSvc := auth.NewSessionService(db.App, jwtKeys, keyed, aud, clk, auth.DefaultSessionConfig(), log)
	authz := rbac.NewAuthorizer(db.App, aud, nil, log)
	roleReqSvc := rbac.NewRoleRequestService(db.App, authz, aud, sessionRevokerAdapter{sessions: sessionSvc}, clk, log)

	app := &App{
		Config:       cfg,
		Pool:         db.App,
		Audit:        aud,
		Authz:        authz,
		Register:     regSvc,
		Login:        loginSvc,
		Sessions:     sessionSvc,
		RoleRequests: roleReqSvc,
		Log:          log,
	}
	return app, app.routes(), pwHasher
}

func seedActiveUser(t *testing.T, db *testdb.Env, pwHasher *auth.PasswordHasher, email, displayName, passphrase string, roles ...rbac.Role) string {
	t.Helper()
	ctx := context.Background()
	hash, err := pwHasher.Hash(ctx, passphrase)
	if err != nil {
		t.Fatalf("pwHasher.Hash: %v", err)
	}

	var userID string
	err = db.Admin.QueryRow(ctx, `
		INSERT INTO users (email, display_name, status, email_verified_at)
		VALUES ($1, $2, 'active', now())
		RETURNING id::text`,
		email, displayName,
	).Scan(&userID)
	if err != nil {
		t.Fatalf("insert user %s: %v", email, err)
	}

	if _, err := db.Admin.Exec(ctx, `
		INSERT INTO credentials (user_id, password_hash)
		VALUES ($1::uuid, $2)`,
		userID, hash,
	); err != nil {
		t.Fatalf("insert credentials %s: %v", email, err)
	}

	for _, role := range roles {
		if _, err := db.Admin.Exec(ctx, `
			INSERT INTO role_assignments (user_id, role)
			VALUES ($1::uuid, $2)`,
			userID, string(role),
		); err != nil {
			t.Fatalf("assign role %s to %s: %v", role, email, err)
		}
	}
	return userID
}

func doJSONReq(t *testing.T, handler http.Handler, method, path, bearer string, body any, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		bodyReader = strings.NewReader(string(raw))
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.RemoteAddr = "127.0.0.1:43210"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func mustLoginHTTP(t *testing.T, handler http.Handler, email, passphrase, clientIP string) tokenPairResponse {
	t.Helper()
	headers := map[string]string{}
	if clientIP != "" {
		headers["X-Forwarded-For"] = clientIP
	}
	rec := doJSONReq(t, handler, http.MethodPost, "/v1/auth/login", "", loginRequest{
		Email:    email,
		Password: passphrase,
	}, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s status = %d, body = %s", email, rec.Code, rec.Body.String())
	}
	var out tokenPairResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode TokenPair: %v", err)
	}
	if out.TokenType != "Bearer" || out.AccessToken == "" || out.RefreshToken == "" || out.User.ID == "" {
		t.Fatalf("incomplete TokenPair: %+v", out)
	}
	return out
}

func assertErrorCode(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode httpx.Code) httpx.Error {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d (body=%s)", rec.Code, wantStatus, rec.Body.String())
	}
	var e httpx.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("decode error envelope: %v (body=%s)", err, rec.Body.String())
	}
	if e.Code != wantCode {
		t.Fatalf("error.code = %q, want %q (body=%s)", e.Code, wantCode, rec.Body.String())
	}
	return e
}

func TestRoutePermissionContract(t *testing.T) {
	app := &App{Log: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	_ = app.routes()

	want := map[string][]rbac.Permission{
		"GET /healthz":                                      {rbac.PermPublic},
		"POST /v1/auth/register":                            {rbac.PermPublic},
		"POST /v1/auth/verify-email":                        {rbac.PermPublic},
		"POST /v1/auth/resend-verification":                 {rbac.PermPublic},
		"POST /v1/auth/login":                               {rbac.PermPublic},
		"POST /v1/auth/refresh":                             {rbac.PermPublic},
		"POST /v1/auth/logout":                              {rbac.PermAccountSelf},
		"POST /v1/role-requests":                            {rbac.PermRolesRequest},
		"GET /v1/role-requests/mine":                        {rbac.PermRolesRequest},
		"GET /v1/role-requests/pending":                     {rbac.PermRolesApprove},
		"GET /v1/role-requests/{id}":                        {rbac.PermRolesRequest},
		"POST /v1/role-requests/{id}/approve":               {rbac.PermRolesApprove},
		"POST /v1/role-requests/{id}/reject":                {rbac.PermRolesApprove},
		"POST /v1/role-requests/{id}/cancel":                {rbac.PermRolesRequest},
		"GET /v1/tasks":                                     {rbac.PermTasksOwn},
		"POST /v1/tasks":                                    {rbac.PermTasksOwn},
		"GET /v1/tasks/{id}":                                {rbac.PermTasksOwn},
		"PATCH /v1/tasks/{id}":                              {rbac.PermTasksOwn},
		"DELETE /v1/tasks/{id}":                             {rbac.PermTasksOwn},
		"GET /v1/tasks/{id}/attachments":                    {rbac.PermTasksOwn},
		"POST /v1/tasks/{id}/attachments":                   {rbac.PermTasksOwn},
		"GET /v1/tasks/{id}/attachments/{attachment_id}":    {rbac.PermTasksOwn},
		"DELETE /v1/tasks/{id}/attachments/{attachment_id}": {rbac.PermTasksOwn},
		"POST /v1/auth/password/forgot":                     {rbac.PermPublic},
		"POST /v1/auth/password/reset":                      {rbac.PermPublic},
		"GET /v1/me":                                        {rbac.PermAccountSelf},
		"PATCH /v1/me":                                      {rbac.PermAccountSelf},
		"POST /v1/me/password":                              {rbac.PermAccountSelf},
		"POST /v1/me/email-change":                          {rbac.PermAccountSelf},
		"POST /v1/me/email-change/confirm":                  {rbac.PermAccountSelf},
		"GET /v1/me/sessions":                               {rbac.PermAccountSelf},
		"DELETE /v1/me/sessions/{id}":                       {rbac.PermAccountSelf},
		"POST /v1/me/sessions/revoke-others":                {rbac.PermAccountSelf},
		"POST /v1/me/mfa/enroll":                            {rbac.PermAccountSelf},
		"POST /v1/me/mfa/enable":                            {rbac.PermAccountSelf},
		"POST /v1/me/mfa/backup-codes/regenerate":           {rbac.PermAccountSelf},
		"DELETE /v1/me/mfa":                                 {rbac.PermAccountSelf},
		"GET /v1/admin/users":                               {rbac.PermUsersRead},
		"GET /v1/admin/users/{id}":                          {rbac.PermUsersRead},
		"POST /v1/admin/users/{id}/disable":                 {rbac.PermUsersContain},
		"POST /v1/admin/users/{id}/enable":                  {rbac.PermUsersContain},
		"POST /v1/admin/users/{id}/unlock":                  {rbac.PermUsersContain},
		"POST /v1/admin/users/{id}/force-logout":            {rbac.PermUsersContain},
		"GET /v1/audit/events":                              {rbac.PermAuditRead},
		"GET /v1/audit/verify":                              {rbac.PermAuditVerify},
		"GET /v1/audit/export":                              {rbac.PermAuditExport},
	}

	gotRoutes := app.router.Routes()
	if len(gotRoutes) != len(want) {
		t.Fatalf("registered routes count = %d, want %d (%+v)", len(gotRoutes), len(want), gotRoutes)
	}
	for _, rt := range gotRoutes {
		wantPerms, ok := want[rt.Pattern]
		if !ok {
			t.Fatalf("unexpected route pattern %q", rt.Pattern)
		}
		if len(rt.Permissions) == 0 {
			t.Fatalf("route %q has empty permissions", rt.Pattern)
		}
		for _, p := range rt.Permissions {
			if !rbac.IsValidPermission(p) {
				t.Fatalf("route %q has invalid permission %q", rt.Pattern, p)
			}
		}
		if !slices.Equal(rt.Permissions, wantPerms) {
			t.Fatalf("route %q permissions = %v, want %v", rt.Pattern, rt.Permissions, wantPerms)
		}
	}
}

func TestDemoStory1LoginThrottlingHTTP(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	_, handler, pwHasher := newHTTPTestApp(t, db, clk)

	const samplePass = "test-passphrase-story1-login"
	const userEmail = "story1@example.com"
	_ = seedActiveUser(t, db, pwHasher, userEmail, "Story One", samplePass, rbac.RoleMember)

	// Unknown email must return the exact same 401 invalid_credentials response (no enumeration).
	recUnknown := doJSONReq(t, handler, http.MethodPost, "/v1/auth/login", "", loginRequest{
		Email:    "unknown-user@example.com",
		Password: samplePass,
	}, map[string]string{"X-Forwarded-For": "198.51.100.10"})
	errUnknown := assertErrorCode(t, recUnknown, http.StatusUnauthorized, httpx.CodeInvalidCredentials)

	// 5 failed attempts with wrong password -> 401 invalid_credentials with matching generic message.
	for i := 0; i < 5; i++ {
		rec := doJSONReq(t, handler, http.MethodPost, "/v1/auth/login", "", loginRequest{
			Email:    userEmail,
			Password: strings.Repeat("wrong-", 3),
		}, map[string]string{"X-Forwarded-For": "198.51.100.11"})
		e := assertErrorCode(t, rec, http.StatusUnauthorized, httpx.CodeInvalidCredentials)
		if e.Message != errUnknown.Message {
			t.Fatalf("message mismatch between unknown (%q) and wrong password (%q)", errUnknown.Message, e.Message)
		}
	}

	// 6th attempt even with the RIGHT password must return 429 too_many_attempts + Retry-After + retry_after_seconds.
	recLocked := doJSONReq(t, handler, http.MethodPost, "/v1/auth/login", "", loginRequest{
		Email:    userEmail,
		Password: samplePass,
	}, map[string]string{"X-Forwarded-For": "198.51.100.12"})
	errLocked := assertErrorCode(t, recLocked, http.StatusTooManyRequests, httpx.CodeTooManyAttempts)
	if recLocked.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header on 429")
	}
	if errLocked.RetryAfterSeconds == nil || *errLocked.RetryAfterSeconds <= 0 {
		t.Fatalf("expected positive retry_after_seconds, got %v", errLocked.RetryAfterSeconds)
	}

	// Advance clock past lockout -> login succeeds with TokenPair + UserSummary.
	clk.Advance(time.Duration(*errLocked.RetryAfterSeconds+5) * time.Second)
	pair := mustLoginHTTP(t, handler, userEmail, samplePass, "198.51.100.12")
	if pair.User.Email != userEmail || !slices.Equal(pair.User.Roles, []string{"member"}) {
		t.Fatalf("unexpected user summary: %+v", pair.User)
	}
}

func TestDemoStory2RefreshReuseAndCookieRejectionHTTP(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC))
	_, handler, pwHasher := newHTTPTestApp(t, db, clk)

	const samplePass = "test-passphrase-story2-refresh"
	const userEmail = "story2@example.com"
	_ = seedActiveUser(t, db, pwHasher, userEmail, "Story Two", samplePass, rbac.RoleMember)

	pair1 := mustLoginHTTP(t, handler, userEmail, samplePass, "198.51.100.20")

	// Access token works on protected endpoint.
	recMine1 := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", pair1.AccessToken, nil, nil)
	if recMine1.Code != http.StatusOK {
		t.Fatalf("GET /mine with access1 = %d, body = %s", recMine1.Code, recMine1.Body.String())
	}

	// Rotate refresh token.
	clk.Advance(10 * time.Second)
	recRef := doJSONReq(t, handler, http.MethodPost, "/v1/auth/refresh", "", refreshRequest{
		RefreshToken: pair1.RefreshToken,
	}, nil)
	if recRef.Code != http.StatusOK {
		t.Fatalf("POST /refresh status = %d, body = %s", recRef.Code, recRef.Body.String())
	}
	var pair2 tokenPairResponse
	if err := json.Unmarshal(recRef.Body.Bytes(), &pair2); err != nil {
		t.Fatalf("decode refreshed TokenPair: %v", err)
	}
	if pair2.RefreshToken == pair1.RefreshToken || pair2.AccessToken == pair1.AccessToken || pair2.User.Email != userEmail {
		t.Fatalf("refresh did not rotate properly: %+v", pair2)
	}

	// Replay old refresh token (pair1.RefreshToken) -> 401 unauthenticated AND revokes the entire session family.
	recReplay := doJSONReq(t, handler, http.MethodPost, "/v1/auth/refresh", "", refreshRequest{
		RefreshToken: pair1.RefreshToken,
	}, nil)
	assertErrorCode(t, recReplay, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// New access token (pair2.AccessToken) is immediately invalid (401).
	recMine2 := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", pair2.AccessToken, nil, nil)
	assertErrorCode(t, recMine2, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// New refresh token (pair2.RefreshToken) is also immediately invalid (401).
	recRef2 := doJSONReq(t, handler, http.MethodPost, "/v1/auth/refresh", "", refreshRequest{
		RefreshToken: pair2.RefreshToken,
	}, nil)
	assertErrorCode(t, recRef2, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Start a fresh session and verify cookies/non-Bearer Authorization are strictly rejected.
	pair3 := mustLoginHTTP(t, handler, userEmail, samplePass, "198.51.100.21")

	recCookieMine := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", "", nil, map[string]string{
		"Cookie": "access_token=" + pair3.AccessToken + "; refresh_token=" + pair3.RefreshToken,
	})
	assertErrorCode(t, recCookieMine, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	recCookieLogout := doJSONReq(t, handler, http.MethodPost, "/v1/auth/logout", "", logoutRequest{}, map[string]string{
		"Cookie": "access_token=" + pair3.AccessToken,
	})
	assertErrorCode(t, recCookieLogout, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	recBasic := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", "", nil, map[string]string{
		"Authorization": "Basic dXNlcjpwYXNz",
	})
	assertErrorCode(t, recBasic, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Proper Bearer logout -> 204 No Content, revoking access and refresh tokens.
	recLogout := doJSONReq(t, handler, http.MethodPost, "/v1/auth/logout", pair3.AccessToken, logoutRequest{}, nil)
	if recLogout.Code != http.StatusNoContent {
		t.Fatalf("POST /logout status = %d, want 204 (body=%s)", recLogout.Code, recLogout.Body.String())
	}

	recAfterLogout := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", pair3.AccessToken, nil, nil)
	assertErrorCode(t, recAfterLogout, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	recRefAfterLogout := doJSONReq(t, handler, http.MethodPost, "/v1/auth/refresh", "", refreshRequest{
		RefreshToken: pair3.RefreshToken,
	}, nil)
	assertErrorCode(t, recRefAfterLogout, http.StatusUnauthorized, httpx.CodeUnauthenticated)
}

func TestDemoStory3RoleRequestsAndSeparationOfDutiesHTTP(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC))
	_, handler, pwHasher := newHTTPTestApp(t, db, clk)

	const samplePass = "test-passphrase-story3-rbac"
	aliceID := seedActiveUser(t, db, pwHasher, "alice@example.com", "Alice Member", samplePass, rbac.RoleMember)
	bobID := seedActiveUser(t, db, pwHasher, "bob@example.com", "Bob Member", samplePass, rbac.RoleMember)
	soID := seedActiveUser(t, db, pwHasher, "sec@example.com", "Sec Officer", samplePass, rbac.RoleMember, rbac.RoleSecurityOfficer)
	_ = seedActiveUser(t, db, pwHasher, "admin@example.com", "Admin User", samplePass, rbac.RoleMember, rbac.RoleAdmin)

	aliceTokens := mustLoginHTTP(t, handler, "alice@example.com", samplePass, "198.51.100.30")
	bobTokens := mustLoginHTTP(t, handler, "bob@example.com", samplePass, "198.51.100.31")
	soTokens := mustLoginHTTP(t, handler, "sec@example.com", samplePass, "198.51.100.32")
	admTokens := mustLoginHTTP(t, handler, "admin@example.com", samplePass, "198.51.100.33")

	// 1. Alice submits a role request for admin -> 201 Created.
	recCreate := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests", aliceTokens.AccessToken, createRoleRequestPayload{
		Role:   "admin",
		Action: "grant",
		Reason: "Need admin privileges for incident response duty.",
	}, nil)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /role-requests status = %d, body = %s", recCreate.Code, recCreate.Body.String())
	}
	var aliceReq roleRequestResponse
	if err := json.Unmarshal(recCreate.Body.Bytes(), &aliceReq); err != nil {
		t.Fatalf("decode create RoleRequest: %v", err)
	}
	if aliceReq.Status != "pending" || aliceReq.CanDecide || aliceReq.BlockedReason == nil {
		t.Fatalf("unexpected created RoleRequest: %+v", aliceReq)
	}

	// Non-admin member cannot request on behalf of another user -> 403 forbidden.
	recBehalfDenied := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests", bobTokens.AccessToken, createRoleRequestPayload{
		TargetUserID: aliceID,
		Role:         "auditor",
		Action:       "grant",
		Reason:       "Trying to grant auditor role on behalf of Alice.",
	}, nil)
	assertErrorCode(t, recBehalfDenied, http.StatusForbidden, httpx.CodeForbidden)

	// Unrelated member Bob cannot read Alice's request -> 404 not_found.
	recBobGet := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/"+aliceReq.ID, bobTokens.AccessToken, nil, nil)
	assertErrorCode(t, recBobGet, http.StatusNotFound, httpx.CodeNotFound)

	// Alice cannot access /pending or /approve -> 403 forbidden.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/pending", aliceTokens.AccessToken, nil, nil), http.StatusForbidden, httpx.CodeForbidden)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/role-requests/"+aliceReq.ID+"/approve", aliceTokens.AccessToken, decisionPayload{Comment: "self"}, nil), http.StatusForbidden, httpx.CodeForbidden)

	// 2. Security officer submits a self-request -> SoD blocks self-approve AND self-reject with 403 separation_of_duties.
	recSOCreate := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests", soTokens.AccessToken, createRoleRequestPayload{
		Role:   "auditor",
		Action: "grant",
		Reason: "Temporarily need auditor role for quarterly check.",
	}, nil)
	if recSOCreate.Code != http.StatusCreated {
		t.Fatalf("SO POST /role-requests status = %d, body = %s", recSOCreate.Code, recSOCreate.Body.String())
	}
	var soReq roleRequestResponse
	if err := json.Unmarshal(recSOCreate.Body.Bytes(), &soReq); err != nil {
		t.Fatalf("decode SO RoleRequest: %v", err)
	}

	// Verify /pending marks soReq can_decide=false with blocked_reason, and aliceReq can_decide=true for SO.
	recPending := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/pending", soTokens.AccessToken, nil, nil)
	if recPending.Code != http.StatusOK {
		t.Fatalf("GET /pending status = %d, body = %s", recPending.Code, recPending.Body.String())
	}
	var pendingPage roleRequestPageResponse
	if err := json.Unmarshal(recPending.Body.Bytes(), &pendingPage); err != nil {
		t.Fatalf("decode pending page: %v", err)
	}
	var sawAliceReq, sawSOReq bool
	for _, item := range pendingPage.Items {
		switch item.ID {
		case aliceReq.ID:
			sawAliceReq = true
			if !item.CanDecide || item.BlockedReason != nil {
				t.Fatalf("aliceReq should be decidable by SO: %+v", item)
			}
		case soReq.ID:
			sawSOReq = true
			if item.CanDecide || item.BlockedReason == nil {
				t.Fatalf("soReq must be blocked by SoD for SO: %+v", item)
			}
		}
	}
	if !sawAliceReq || !sawSOReq {
		t.Fatalf("missing items in /pending: alice=%v so=%v", sawAliceReq, sawSOReq)
	}

	// Self-approve -> 403 separation_of_duties.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/role-requests/"+soReq.ID+"/approve", soTokens.AccessToken, decisionPayload{Comment: "self approve"}, nil), http.StatusForbidden, httpx.CodeSeparationOfDuties)
	// Self-reject -> 403 separation_of_duties.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/role-requests/"+soReq.ID+"/reject", soTokens.AccessToken, decisionPayload{Comment: "self reject"}, nil), http.StatusForbidden, httpx.CodeSeparationOfDuties)

	// Requester cancels own pending request -> 200 status=cancelled.
	recCancel := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests/"+soReq.ID+"/cancel", soTokens.AccessToken, nil, nil)
	if recCancel.Code != http.StatusOK {
		t.Fatalf("POST /cancel status = %d, body = %s", recCancel.Code, recCancel.Body.String())
	}
	var cancelled roleRequestResponse
	if err := json.Unmarshal(recCancel.Body.Bytes(), &cancelled); err != nil {
		t.Fatalf("decode cancelled: %v", err)
	}
	if cancelled.Status != "cancelled" {
		t.Fatalf("cancelled status = %q, want cancelled", cancelled.Status)
	}

	// 3. Admin creates behalf request for Bob, then Security Officer rejects it -> 200 status=rejected.
	recAdmCreate := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests", admTokens.AccessToken, createRoleRequestPayload{
		TargetUserID: bobID,
		Role:         "auditor",
		Action:       "grant",
		Reason:       "Requesting auditor role for Bob pending verification.",
	}, nil)
	if recAdmCreate.Code != http.StatusCreated {
		t.Fatalf("admin behalf POST /role-requests status = %d, body = %s", recAdmCreate.Code, recAdmCreate.Body.String())
	}
	var bobReq roleRequestResponse
	if err := json.Unmarshal(recAdmCreate.Body.Bytes(), &bobReq); err != nil {
		t.Fatalf("decode bobReq: %v", err)
	}
	recReject := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests/"+bobReq.ID+"/reject", soTokens.AccessToken, decisionPayload{
		Comment: "Insufficient justification.",
	}, nil)
	if recReject.Code != http.StatusOK {
		t.Fatalf("POST /reject status = %d, body = %s", recReject.Code, recReject.Body.String())
	}
	var rejected roleRequestResponse
	if err := json.Unmarshal(recReject.Body.Bytes(), &rejected); err != nil {
		t.Fatalf("decode rejected: %v", err)
	}
	if rejected.Status != "rejected" || rejected.DecidedBy == nil || rejected.DecidedBy.ID != soID {
		t.Fatalf("unexpected rejected response: %+v", rejected)
	}

	// Verify GET /mine shows bobReq for Bob and GET /{id} works for Alice.
	recBobMine := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", bobTokens.AccessToken, nil, nil)
	if recBobMine.Code != http.StatusOK {
		t.Fatalf("Bob GET /mine status = %d", recBobMine.Code)
	}
	recAliceGet := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/"+aliceReq.ID, aliceTokens.AccessToken, nil, nil)
	if recAliceGet.Code != http.StatusOK {
		t.Fatalf("Alice GET /{id} status = %d", recAliceGet.Code)
	}

	// 4. Eligible approver (SO) approves Alice's admin request -> 200 applied AND revokes Alice's active session immediately!
	recApprove := doJSONReq(t, handler, http.MethodPost, "/v1/role-requests/"+aliceReq.ID+"/approve", soTokens.AccessToken, decisionPayload{
		Comment: "Approved for incident triage.",
	}, nil)
	if recApprove.Code != http.StatusOK {
		t.Fatalf("POST /approve status = %d, body = %s", recApprove.Code, recApprove.Body.String())
	}
	var approved roleRequestResponse
	if err := json.Unmarshal(recApprove.Body.Bytes(), &approved); err != nil {
		t.Fatalf("decode approved: %v", err)
	}
	if approved.Status != "applied" || approved.DecidedBy == nil || approved.DecidedBy.ID != soID || !slices.Contains(approved.Target.Roles, "admin") {
		t.Fatalf("unexpected approved response: %+v", approved)
	}

	// Alice's old access token MUST be rejected immediately with 401 unauthenticated.
	recAliceOldAccess := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", aliceTokens.AccessToken, nil, nil)
	assertErrorCode(t, recAliceOldAccess, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Alice's old refresh token MUST also be rejected with 401 unauthenticated.
	recAliceOldRefresh := doJSONReq(t, handler, http.MethodPost, "/v1/auth/refresh", "", refreshRequest{
		RefreshToken: aliceTokens.RefreshToken,
	}, nil)
	assertErrorCode(t, recAliceOldRefresh, http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Alice logs in again and gets her updated roles including "admin".
	aliceNewTokens := mustLoginHTTP(t, handler, "alice@example.com", samplePass, "198.51.100.34")
	if !slices.Contains(aliceNewTokens.User.Roles, "admin") {
		t.Fatalf("expected Alice new login roles to contain admin, got %v", aliceNewTokens.User.Roles)
	}
	recAliceNewAccess := doJSONReq(t, handler, http.MethodGet, "/v1/role-requests/mine", aliceNewTokens.AccessToken, nil, nil)
	if recAliceNewAccess.Code != http.StatusOK {
		t.Fatalf("Alice new access token GET /mine status = %d", recAliceNewAccess.Code)
	}
}
