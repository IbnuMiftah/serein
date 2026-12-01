package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"serein/backend/internal/audit"
	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

type sessionHarness struct {
	env     *testdb.Env
	svc     *SessionService
	clock   *FakeClock
	jwtKeys *config.JWTKeys
	hasher  *crypto.Hasher
	aud     *audit.Logger
	ring    *crypto.KeyRing
}

func randomBytes32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, crypto.KeySize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func newSessionHarness(t *testing.T, prevPubs ...[]byte) *sessionHarness {
	t.Helper()
	env := testdb.New(t)
	ring, err := crypto.NewKeyRing("k1", map[string][]byte{"k1": randomBytes32(t)})
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := crypto.NewHasher(randomBytes32(t))
	if err != nil {
		t.Fatal(err)
	}
	jwtKeys, err := config.NewJWTKeys(randomBytes32(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = prevPubs
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	aud := audit.New(env.App, ring, discard)
	// Fixed past date so any accidental use of SQL now() fails immediately.
	clock := NewFakeClock(time.Date(2020, 6, 15, 12, 0, 0, 0, time.UTC))
	svc := NewSessionService(env.App, jwtKeys, hasher, aud, clock, DefaultSessionConfig(), discard)
	return &sessionHarness{
		env:     env,
		svc:     svc,
		clock:   clock,
		jwtKeys: jwtKeys,
		hasher:  hasher,
		aud:     aud,
		ring:    ring,
	}
}

func insertUser(t *testing.T, admin *pgxpool.Pool, email, status string, now time.Time) string {
	t.Helper()
	var verifiedAt *time.Time
	if status == "active" {
		verifiedAt = &now
	}
	var id string
	err := admin.QueryRow(context.Background(), `
		INSERT INTO users (email, display_name, status, email_verified_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $5)
		RETURNING id::text`,
		email, "Test User", status, verifiedAt, now,
	).Scan(&id)
	if err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id
}

func signCustomJWT(t *testing.T, keys *config.JWTKeys, kid string, claims jwt.Claims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(jwtSigner{keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestJWTClaimsAndUniqueJTI(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	userID := insertUser(t, h.env.Admin, "claims@example.com", "active", h.clock.Now())

	pair, err := h.svc.Create(ctx, userID, SessionMeta{
		IP:        netip.MustParseAddr("192.0.2.10"),
		UserAgent: "serein-test/1.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(pair.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr["alg"] != "EdDSA" || hdr["typ"] != "JWT" || hdr["kid"] != h.jwtKeys.ActiveKID() || len(hdr) != 3 {
		t.Fatalf("unexpected JWT header: %v", hdr)
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payBytes, &payload); err != nil {
		t.Fatal(err)
	}
	wantKeys := map[string]bool{
		"iss": true, "aud": true, "sub": true, "sid": true,
		"jti": true, "iat": true, "nbf": true, "exp": true,
	}
	if len(payload) != len(wantKeys) {
		t.Fatalf("unexpected claim set (must contain only %v): got %v", wantKeys, payload)
	}
	for k := range payload {
		if !wantKeys[k] {
			t.Fatalf("unexpected claim %q in access token", k)
		}
	}
	if payload["iss"] != "serein" || payload["sub"] != userID {
		t.Fatalf("unexpected iss/sub: %v", payload)
	}
	audList, ok := payload["aud"].([]any)
	if !ok || len(audList) != 1 || audList[0] != "serein-api" {
		t.Fatalf("expected aud=[\"serein-api\"], got %#v", payload["aud"])
	}

	// 1000 issued tokens must have 1000 distinct jti values.
	claims, err := h.svc.Validate(ctx, pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]struct{}, 1000)
	for i := 0; i < 1000; i++ {
		tokStr, err := h.svc.issueAccessToken(userID, claims.SessionID, h.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		got, err := h.svc.parseAccessToken(tokStr)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[got.TokenID]; dup {
			t.Fatalf("duplicate jti %q after %d tokens", got.TokenID, i)
		}
		seen[got.TokenID] = struct{}{}
	}
}

func TestJWTAttackSet(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	t0 := h.clock.Now()
	userID := insertUser(t, h.env.Admin, "victim@example.com", "active", t0)

	pair, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	validClaims, err := h.svc.Validate(ctx, pair.AccessToken)
	if err != nil {
		t.Fatalf("baseline token failed Validate: %v", err)
	}
	sid := validClaims.SessionID

	baseMap := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss": "serein",
			"aud": []string{"serein-api"},
			"sub": userID,
			"sid": sid,
			"jti": "jti-attack-test-1234567890",
			"iat": t0.Unix(),
			"nbf": t0.Unix(),
			"exp": t0.Add(10 * time.Minute).Unix(),
		}
	}

	// 1. alg:none with empty signature
	noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, baseMap())
	noneTok.Header["kid"] = h.jwtKeys.ActiveKID()
	algNoneStr, err := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}

	// 2. HS256 algorithm confusion signed with Ed25519 public key bytes
	pub, ok := h.jwtKeys.PublicKey(h.jwtKeys.ActiveKID())
	if !ok {
		t.Fatal("missing active pub key")
	}
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, baseMap())
	hsTok.Header["kid"] = h.jwtKeys.ActiveKID()
	hs256Str, err := hsTok.SignedString([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}

	// 3. RS256 header
	rsHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"` + h.jwtKeys.ActiveKID() + `"}`))
	validParts := strings.Split(pair.AccessToken, ".")
	rs256Str := rsHdr + "." + validParts[1] + "." + validParts[2]

	// 4. Wrong iss
	wrongIss := baseMap()
	wrongIss["iss"] = "evil-issuer"
	wrongIssStr := signCustomJWT(t, h.jwtKeys, h.jwtKeys.ActiveKID(), wrongIss)

	// 5. Wrong aud
	wrongAud := baseMap()
	wrongAud["aud"] = []string{"other-api"}
	wrongAudStr := signCustomJWT(t, h.jwtKeys, h.jwtKeys.ActiveKID(), wrongAud)

	// 6. nbf in the future (beyond 5s leeway)
	futureNBF := baseMap()
	futureNBF["nbf"] = t0.Add(time.Minute).Unix()
	futureNBFStr := signCustomJWT(t, h.jwtKeys, h.jwtKeys.ActiveKID(), futureNBF)

	// 7. Missing exp
	noExp := baseMap()
	delete(noExp, "exp")
	noExpStr := signCustomJWT(t, h.jwtKeys, h.jwtKeys.ActiveKID(), noExp)

	// 8. Payload tampered (flip one char)
	flipChar := func(s string) string {
		b := []byte(s)
		idx := len(b) / 2
		if b[idx] == 'a' {
			b[idx] = 'b'
		} else {
			b[idx] = 'a'
		}
		return string(b)
	}
	tamperedPayload := validParts[0] + "." + flipChar(validParts[1]) + "." + validParts[2]

	// 9. Signature tampered
	tamperedSig := validParts[0] + "." + validParts[1] + "." + flipChar(validParts[2])

	// 10. Unknown kid
	unknownKidStr := signCustomJWT(t, h.jwtKeys, "deadbeefcafebabe", baseMap())

	// 11. Right kid, signed by a different Ed25519 key
	otherKeys, err := config.NewJWTKeys(randomBytes32(t))
	if err != nil {
		t.Fatal(err)
	}
	wrongSignerStr := signCustomJWT(t, otherKeys, h.jwtKeys.ActiveKID(), baseMap())

	// 12. Over 4 KiB token
	oversizedStr := pair.AccessToken + strings.Repeat("a", maxAccessTokenBytes)

	cases := []struct {
		name  string
		token string
	}{
		{"alg none", algNoneStr},
		{"HS256 algorithm confusion", hs256Str},
		{"RS256 header", rs256Str},
		{"wrong iss", wrongIssStr},
		{"wrong aud", wrongAudStr},
		{"nbf in future", futureNBFStr},
		{"missing exp", noExpStr},
		{"tampered payload", tamperedPayload},
		{"tampered signature", tamperedSig},
		{"unknown kid", unknownKidStr},
		{"missing kid", signCustomJWT(t, h.jwtKeys, "", baseMap())},
		{"right kid wrong key", wrongSignerStr},
		{"over 4 KiB", oversizedStr},
		{"empty", ""},
		{"garbage", "not-a-jwt"},
		{"two parts", "abc.def"},
		{"empty parts", ".."},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := h.svc.Validate(ctx, tc.token); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("%s: expected ErrInvalidToken, got %v", tc.name, err)
			}
		})
	}

	// Expiry boundary with 5s leeway: valid at +9m59s, invalid after +10m05s.
	h.clock.Set(t0.Add(9*time.Minute + 59*time.Second))
	if _, err := h.svc.Validate(ctx, pair.AccessToken); err != nil {
		t.Fatalf("token must still be valid at +9m59s: %v", err)
	}
	h.clock.Set(t0.Add(10*time.Minute + 6*time.Second))
	if _, err := h.svc.Validate(ctx, pair.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token must be invalid after +10m05s: got %v", err)
	}

	// Reset clock for DB-backed revocation & user status checks.
	h.clock.Set(t0.Add(time.Minute))
	if _, err := h.svc.Validate(ctx, pair.AccessToken); err != nil {
		t.Fatalf("expected valid token before logout: %v", err)
	}

	// After Logout, Validate fails immediately on the very next request.
	if err := h.svc.Logout(ctx, sid); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Validate(ctx, pair.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token after Logout must fail with ErrInvalidToken, got %v", err)
	}

	// New session: revoke directly in DB -> Validate fails.
	pair2, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := h.svc.Validate(ctx, pair2.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.Admin.Exec(ctx, `UPDATE sessions SET revoked_at = $2, revoked_reason = 'admin_force_logout' WHERE id = $1::uuid`, c2.SessionID, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Validate(ctx, pair2.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked session token must fail with ErrInvalidToken, got %v", err)
	}

	// New session: disable user -> Validate fails.
	pair3, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.Admin.Exec(ctx, `UPDATE users SET status = 'disabled', disabled_at = $2 WHERE id = $1::uuid`, userID, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Validate(ctx, pair3.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("disabled user token must fail with ErrInvalidToken, got %v", err)
	}
}

func TestJWTKeyRotationVerification(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	userID := insertUser(t, h.env.Admin, "rotate@example.com", "active", h.clock.Now())

	pair, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}

	// Rotate to a new active signing key while keeping the old public key for verification.
	oldPub, ok := h.jwtKeys.PublicKey(h.jwtKeys.ActiveKID())
	if !ok {
		t.Fatal("missing old public key")
	}
	rotatedKeys, err := config.NewJWTKeys(randomBytes32(t), oldPub)
	if err != nil {
		t.Fatal(err)
	}
	rotatedSvc := NewSessionService(h.env.App, rotatedKeys, h.hasher, h.aud, h.clock, DefaultSessionConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	if _, err := rotatedSvc.Validate(ctx, pair.AccessToken); err != nil {
		t.Fatalf("rotated service must accept token signed by previous key: %v", err)
	}
}
