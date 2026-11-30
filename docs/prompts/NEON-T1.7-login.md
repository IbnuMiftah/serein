# NEON-T1.7: login, lockout and throttling

Paste after `NEON-00-context.md`, **after T1.6 is reviewed and merged** (it uses `PasswordHasher`).
Spec IDs: **1.3.3** (lockout, uniform errors), **1.3.6** (rate limiting login), **2.1.1/2.1.2** (audit auth events), **1.5.1** (hook for a second factor, later).

## Goal
`LoginService.Login` verifies credentials and enforces throttling and lockout, **identically for existing and non-existing accounts**, and writes the audit trail. It does not issue tokens (T1.8) and has no HTTP.

## Files
`backend/internal/auth/login.go`, `throttle.go`, `login_test.go`, `throttle_test.go`.
`Clock`, `SystemClock`, `FakeClock` (with `Advance` and `Set`) and the `DB` interface **already exist** in `auth/clock.go` and `auth/db.go`. Use them; do not redefine them.

## API
```go
// Already provided (do not write): type Clock interface{ Now() time.Time }; SystemClock; FakeClock via NewFakeClock(t) with Advance(d) and Set(t); type DB interface (Exec/Query/QueryRow of pgx)

// login.go
type LoginInput struct { Email, Password string; IP netip.Addr; UserAgent, CorrelationID string }
type Authenticated struct { UserID, Email, DisplayName string; Roles []string }
var ErrInvalidInput, ErrInvalidCredentials error
type TooManyAttemptsError struct{ RetryAfter time.Duration }     // implements error; callers use errors.As
type ThrottlePolicy struct { AccountMaxFailures, IPMaxFailures int; Window time.Duration; LockDurations []time.Duration }
func DefaultThrottlePolicy() ThrottlePolicy    // 5, 20, 15m, {15m, 30m, 1h, 2h, 4h, 8h, 24h} (the last value repeats)
func NewLoginService(db DB, hasher *PasswordHasher, keyed *crypto.Hasher, aud *audit.Logger, clock Clock, pol ThrottlePolicy, log *slog.Logger) *LoginService
func (s *LoginService) Login(ctx context.Context, in LoginInput) (*Authenticated, error)
```

## Behaviour (numbered; the reviewer tests each)
1. **Input**: trim and lower-case the e-mail; it must be 3..254 chars and contain `@`; password 1..256 bytes. Otherwise `ErrInvalidInput`, **before any database access, and without counting as a failure**.
2. **Throttle keys** (never store raw e-mail or IP): account key = `keyed.Sum(crypto.PurposeLoginThrottle, "account:"+email)`; ip key = `keyed.Sum(..., "ip:"+ipString)` where IPv4 is used as is, IPv6 is masked to its /64, and an invalid IP uses `"unknown"`. Rows live in `login_throttle(kind, key_hash, ...)` with `kind` `'account'` / `'ip'`.
3. **Pre-check, first thing**: read both rows. If either has `locked_until > now`: audit `auth.login.blocked` (outcome `denied`, details `{"scope":"account"|"ip","retry_after_s":N}`, **no user lookup**, no Argon2) and return `*TooManyAttemptsError{RetryAfter}` where `RetryAfter` = the longest remaining lock, **rounded up to whole seconds**. This happens even if the supplied password is correct.
4. **Lookup**: `users` joined to `credentials` on e-mail with `deleted_at IS NULL`. Treat these as failure reason (and still do exactly one Argon2 computation, `DummyVerify` where there is no hash): no user (`unknown_user`), `status != 'active'` (`inactive`), no credential row (`no_credential`), wrong password (`bad_password`), malformed stored hash (`bad_hash`, also log an error without the hash).
5. **On failure**: increment the account row **and** the ip row, then audit `auth.login.failed` (outcome `failure`; `ActorID` = user id only when the user exists; `ActorName` = display name or `"unknown"`; details `{"reason":..., "identifier":"<first 8 hex chars of the account key>"}`; **never the raw e-mail of an unknown user**). Return the single sentinel `ErrInvalidCredentials` for every failure reason (same value, same message).
6. **Atomic increments**: one SQL statement per key (`INSERT ... ON CONFLICT (kind, key_hash) DO UPDATE ...`), **no read-modify-write in Go**, and **time comes from the injected `Clock` passed as a parameter, never SQL `now()`**. Semantics: if `window_started_at + Window <= now` then `failures = 1` and the window restarts; otherwise `failures + 1`. When `failures` reaches the maximum: `locked_until = now + LockDurations[min(lock_count, len-1)]`, `lock_count = lock_count + 1`, and `failures` resets to 0 with a fresh window. **While a key is currently locked, further increments are ignored** (so in-flight parallel attempts cannot inflate `lock_count`).
7. The failing attempt that reaches the threshold still returns `ErrInvalidCredentials`; the **next** attempt is blocked, **even with the correct password**.
8. **On success**: delete the account throttle row (the ip row is left alone); if `needsRehash`, hash again and `UPDATE credentials SET password_hash` (leave `password_changed_at`); a rehash failure is logged and **ignored**; load active roles (`role_assignments` where `revoked_at IS NULL`), sorted; audit `auth.login` (outcome `success`). **If that audit write fails, the login fails closed** (return a wrapped internal error, no `Authenticated`). On the failure and blocked paths an audit write error is logged but does not change the returned error.
9. Variants `" Alice@Example.COM "` and `"alice@example.com"` share one bucket.
10. No sleeping or artificial delays. Equal work is achieved by always doing one Argon2 on the credential path and none on the blocked path.

## Required tests (real database via `testdb`, injected `FakeClock`)
1. Success returns the right user and roles; audit has `auth.login` with the IP and no password.
2. 5 wrong passwords: the 5th returns `ErrInvalidCredentials`; the 6th with the **correct** password returns `*TooManyAttemptsError` with `RetryAfter` between 14m59s and 15m; after `Advance(15m+1s)` the correct password works.
3. **Enumeration**: run the same scripted sequence against an existing and a non-existing e-mail: errors are the same values at every step; the 429 `RetryAfter` values are equal; the throttle rows have identical shape.
4. **Equal work**: wrap `argon2IDKey` with a counter: unknown user = 1, inactive = 1, wrong password = 1, blocked = 0, success = 1 (2 when it rehashes).
5. Escalation: the second lock lasts 30m, the third 1h; the table is capped at 24h.
6. Window: 4 failures, `Advance(16m)`, 4 failures: not locked. Success after 4 failures resets the counter.
7. IP throttle: 20 failures from one IP across 20 different e-mails; the 21st attempt (valid credentials of an unrelated user) is blocked. A different IP is unaffected.
8. Statuses `pending`, `disabled`, `locked`, `deleted` with the correct password: `ErrInvalidCredentials`, counted as failures.
9. **Concurrency**: 50 goroutines fail against one account: `lock_count == 1`, `locked_until` about now+15m, `failures` between 0 and 4, never negative.
10. Privacy: after a mixed run, scan `login_throttle` and every decrypted audit event (use `audit.Logger.List`) for the raw unknown e-mail and the passwords used: none appear anywhere. Throttle keys are 32-byte values.
11. Rehash: a stored hash with weaker params is upgraded on success; if the `UPDATE` fails (wrap `DB` to error on `UPDATE credentials`) the login still succeeds.
12. Audit failure: a `DB` that fails inserts into `audit_events` makes a **successful** login return an error and no `Authenticated`, but a failed login still returns `ErrInvalidCredentials`.
13. Input validation cases (empty, no `@`, 255-char e-mail, 257-byte password) return `ErrInvalidInput` and leave `login_throttle` empty.
14. The audit event sequence for a scripted run is exactly `auth.login.failed` x5, `auth.login.blocked`, `auth.login`.

## Reviewer will sabotage (make your tests catch these)
Drop the pre-check; use SQL `now()`; non-atomic read/modify/write; skip `DummyVerify`; return a different error for unknown users; log the e-mail; keep counting while locked; stop resetting on lock; ignore the IP key; reveal lock state to a correct password; pick the wrong `LockDurations` index.

## Out of scope
Token issuance (T1.8), HTTP and `Retry-After` header (HTTP layer), unlock-by-e-mail link (T2.8), MFA branch (T2.4).

## Commands to include in your answer
```powershell
cd backend
go vet ./...
go test ./internal/auth/ -count=1 -v        # with SEREIN_TEST_ADMIN_URL set, see docs/briefs/T1.2-T1.3-apply.md
```
