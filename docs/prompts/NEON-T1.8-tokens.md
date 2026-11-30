# NEON-T1.8: access tokens, refresh rotation and sessions

Paste after `NEON-00-context.md`. It can start **in parallel with T1.6**. Spec IDs: **1.4.1** (token auth), **1.4.3** (short expiry, refresh rotation), **1.4.4** (revocation, logout), **1.4.5** (idle and absolute timeout), **1.4.6** (new token family on login/privilege change; no cookie auth).
This is the most attack-prone code in the project. The reviewer will try forged, replayed, downgraded and raced tokens.

## Goal
Issue short-lived signed access tokens (JWT, EdDSA) and single-use rotating refresh tokens bound to a database session; detect refresh-token **reuse** and revoke the whole session; enforce idle and absolute timeouts; make revocation take effect on the very next request.

## Files
`backend/internal/config/jwt.go` + changes in `config.go` + updated tests (config part, below); `backend/internal/auth/jwt.go`, `sessions.go`, `jwt_test.go`, `sessions_test.go`.
New dependency allowed: `github.com/golang-jwt/jwt/v5` (`go get github.com/golang-jwt/jwt/v5`).

## Part A: config (package `config`)
New required environment variable **`SEREIN_JWT_KEY`**: base64 of a 32-byte Ed25519 **seed** (secret; supports `_FILE` like the others). Optional **`SEREIN_JWT_PREVIOUS_PUBLIC_KEYS`**: comma-separated base64 32-byte Ed25519 public keys accepted for **verification only** (key rotation).
```go
type JWTKeys struct { /* unexported: ed25519.PrivateKey, activeKID, map[kid]ed25519.PublicKey */ }
func (k *JWTKeys) ActiveKID() string
func (k *JWTKeys) Sign(msg []byte) []byte                  // signs with the active key
func (k *JWTKeys) PublicKey(kid string) (ed25519.PublicKey, bool)
// Config gains:  JWT *JWTKeys
```
Rules: `kid` = lower-case hex of the first 8 bytes of SHA-256 of the public key. The seed passes `crypto.CheckKeyMaterial(seed, 32)`, and must differ from every KEK and from the HMAC key. `JWTKeys` implements `String()`, `GoString()` and `LogValue()` that print only the kids (the existing `KeyRing` is the model: **no key bytes ever printable**; it needs no exported field holding private material). Missing or invalid values are `Problem`s in the existing `ValidationError` (variable name only, never a value). Update the existing `goodEnv()` in `config_test.go` so existing tests keep passing, and add tests: missing key, wrong length, not base64, weak seed, equals KEK/HMAC, bad previous key, rotation accepts an old public key, formatting/logging/JSON never reveal the seed or private key (use `%v %+v %#v %s`, `slog` JSON, `json.Marshal`).

## Part B: tokens and sessions (package `auth`)
`Clock`, `SystemClock`, `FakeClock` (`NewFakeClock`, `Advance`, `Set`) and the `DB` interface **already exist** in `auth/clock.go` and `auth/db.go`. Use them; do not redefine them. This task does **not** depend on T1.6 or T1.7 and can start now.
```go
type SessionConfig struct{ AccessTTL, IdleTimeout, AbsoluteTTL time.Duration }   // defaults 10m, 30m, 12h
func DefaultSessionConfig() SessionConfig
type TokenPair struct { TokenType, AccessToken, RefreshToken string; AccessExpiresIn, RefreshExpiresIn int /*seconds*/ }
type Claims struct { UserID, SessionID, TokenID string; IssuedAt, ExpiresAt time.Time }
type SessionMeta struct { IP netip.Addr; UserAgent string }
type RevokeReason string   // constants for EXACTLY the values allowed by the sessions CHECK constraint in the schema
var ErrInvalidToken, ErrTokenReuse error
func NewSessionService(db DB, jwt *config.JWTKeys, keyed *crypto.Hasher, aud *audit.Logger, clock Clock, cfg SessionConfig, log *slog.Logger) *SessionService
func (s *SessionService) Create(ctx context.Context, userID string, meta SessionMeta) (TokenPair, error)
func (s *SessionService) Refresh(ctx context.Context, refreshToken string, meta SessionMeta) (TokenPair, error)
func (s *SessionService) Validate(ctx context.Context, accessToken string) (Claims, error)
func (s *SessionService) Logout(ctx context.Context, sessionID string) error
func (s *SessionService) RevokeAll(ctx context.Context, userID string, reason RevokeReason) (int, error)
func (s *SessionService) RevokeOthers(ctx context.Context, userID, keepSessionID string) (int, error)
```

### Access token (JWT)
1. Header `{"alg":"EdDSA","typ":"JWT","kid":<active kid>}`. Claims **exactly**: `iss="serein"`, `aud=["serein-api"]`, `sub`=user id, `sid`=session id, `jti`=`crypto.RandomToken(16)`, `iat`, `nbf`, `exp`=now+AccessTTL. **No e-mail, no roles, no personal data** in the token (authorisation reads the database, so role changes apply immediately).
2. Verify with `jwt.NewParser(jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithIssuer("serein"), jwt.WithAudience("serein-api"), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(5*time.Second), jwt.WithTimeFunc(clock.Now))`. The key function selects the public key **by `kid`** (unknown `kid` is an error) and also checks the signing method is `*jwt.SigningMethodEd25519`. Reject tokens longer than 4 KiB before parsing.
3. `Validate` then checks the database: the session exists with `user_id` equal to `sub`, `revoked_at IS NULL`, `absolute_expires_at > now`, and the user `status = 'active'`. Any failure returns the **single** `ErrInvalidToken` (never say which check failed).

### Refresh tokens and sessions
4. Refresh token = `crypto.NewSessionToken()`; only `keyed.Sum(crypto.PurposeRefreshToken, token)` is stored (`refresh_tokens.token_hash`). The token itself is never stored or logged.
5. `Create`: in **one transaction** insert the session (`absolute_expires_at = now+AbsoluteTTL`, ip, user agent truncated to 300 chars) and the first refresh token (`expires_at = min(now+IdleTimeout, absolute_expires_at)`), commit, audit `auth.session.create`, return the pair. `RefreshExpiresIn` is the seconds until that expiry.
6. `Refresh` (one transaction, locking the rows: `SELECT ... FROM refresh_tokens rt JOIN sessions s ... JOIN users u ... WHERE rt.token_hash = $1 FOR UPDATE OF rt, s`):
   - unknown token -> `ErrInvalidToken` (audit `auth.token.refresh`, outcome `denied`, no actor).
   - `used_at IS NOT NULL` -> **reuse**: revoke the session with reason `refresh_reuse` **and commit that revocation even though the call returns an error** (do not roll it back), audit `auth.refresh.reuse_detected` (outcome `denied`, actor = the user, details = the session id), return `ErrTokenReuse`.
   - session revoked, `absolute_expires_at <= now`, token `expires_at <= now`, `now - last_seen_at > IdleTimeout`, or user not `active` -> `ErrInvalidToken` (when the absolute limit has passed also revoke the session with reason `expired`).
   - otherwise: insert a new refresh token (expiry as in 5), set the old token's `used_at = now` and `replaced_by`, set the session's `last_seen_at = now`, commit, return a new pair for the same `sid`, audit `auth.token.refresh` (success).
7. Two simultaneous refreshes of the same token: exactly one succeeds; the loser sees `used_at` set, which is a reuse (strict policy; the client must not refresh concurrently).
8. `Logout`/`RevokeAll`/`RevokeOthers` set `revoked_at` and `revoked_reason` (the CHECK constraint requires both or neither) only on sessions that are not already revoked, and audit each; `RevokeAll` returns the count. Access tokens of a revoked session fail at the next `Validate`.
9. All time comes from the injected `Clock`, passed to SQL as parameters (never `now()`).
10. Error messages and logs never contain tokens, token hashes or keys.

## Required tests (real database, `FakeClock`)
**JWT attack set** (every one must be rejected with `ErrInvalidToken`): `alg:none` (empty signature); HS256 signed with the **public key bytes as the HMAC secret** (algorithm confusion); `RS256` header; wrong `iss`; wrong `aud`; expired (valid at +9m59s, invalid after +10m05s given 5 s leeway); `nbf` in the future; missing `exp`; payload tampered (flip one character); signature tampered; unknown `kid`; right `kid` but signed by a different Ed25519 key; token over 4 KiB; empty/garbage strings; a token whose session is revoked; whose user is `disabled`; after `Logout`.
**Claims**: the decoded payload contains exactly the claim names listed in 1 (no email/roles); 1000 tokens have 1000 distinct `jti`.
**Lifecycle**: Create -> Validate ok -> Refresh -> the new access token validates -> the **old refresh token is reuse**: `ErrTokenReuse`, session revoked with `refresh_reuse`, the **new** refresh token and **both** access tokens are unusable, an audit event `auth.refresh.reuse_detected` exists.
**Concurrency**: 10 goroutines refresh the same token: exactly one succeeds, the session ends revoked with `refresh_reuse`.
**Timeouts**: refresh at +29m succeeds and extends; at +31m idle fails; keep refreshing every 20m: fails once `AbsoluteTTL` (12h) is reached and the session is marked `expired`.
**Storage**: no plaintext refresh token or JWT appears in any column of any table (scan all `text` and `bytea` columns via `db.Admin`); `token_hash` is 32 bytes; the `replaced_by` chain has length n after n refreshes.
**RevokeAll/RevokeOthers**: counts correct, already-revoked sessions untouched, reasons valid.
**Config tests** from Part A.

## Reviewer will sabotage (make your tests catch these)
Accept any algorithm; skip the `kid` check; skip `aud`/`iss`; allow no `exp`; skip the database session check in `Validate`; roll back the reuse revocation; treat a used token as merely invalid; store the token in clear; skip `FOR UPDATE`; use SQL `now()`; embed roles/e-mail in the token; accept tokens of disabled users; leak a key through `%v` on `JWTKeys`.

## Out of scope
HTTP middleware that reads `Authorization: Bearer`, rate limiting, MFA, "new family on privilege change" wiring (later tasks call `RevokeAll(role_change)`), cookies (never).

## Commands to include in your answer
```powershell
cd backend
go get github.com/golang-jwt/jwt/v5
go mod tidy
gofmt -l .
go vet ./...
go test ./internal/config/ ./internal/auth/ -count=1 -v
```
