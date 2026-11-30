# NEON-T1.6: password hashing, policy and breach checking

Paste after `NEON-00-context.md`. Spec IDs: **1.3.1** (policy: length, complexity, breached list, guidance), **1.3.2** (Argon2id, salted, never plaintext).

## Goal
A package-internal toolkit in `serein/backend/internal/auth` that (1) hashes and verifies passwords with Argon2id, (2) enforces the password policy, and (3) checks passwords against breached-password data **without ever sending the password or its full hash anywhere**.

## Files to produce
`backend/internal/auth/password.go`, `password_test.go`, `policy.go`, `policy_test.go`, `breach.go`, `breach_test.go`, `commonpasswords.txt` (embedded), and update `backend/internal/auth/doc.go` if you want (package comment only).

## 1. Hashing (`password.go`)
```go
type Argon2Params struct { MemoryKiB, Iterations uint32; Parallelism uint8; SaltLen, KeyLen uint32 }
var DefaultArgon2 = Argon2Params{MemoryKiB: 47104, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32} // OWASP first-choice profile

func NewPasswordHasher(p Argon2Params, maxConcurrent int) *PasswordHasher      // maxConcurrent >= 1
func (h *PasswordHasher) Hash(ctx context.Context, password string) (phc string, err error)
func (h *PasswordHasher) Verify(ctx context.Context, password, phc string) (ok, needsRehash bool, err error)
func (h *PasswordHasher) DummyVerify(ctx context.Context, password string)      // same cost as a real Verify; for unknown users
var ErrPasswordTooLong, ErrBusy error
```
Rules:
1. `Hash` returns a PHC string exactly like `$argon2id$v=19$m=47104,t=1,p=1$<salt b64 raw-std>$<hash b64 raw-std>` (the database CHECK requires the prefix `$argon2id$`). Salt from `crypto/rand`, 16 bytes, fresh per call.
2. Use `golang.org/x/crypto/argon2` `IDKey`. Call it through a package variable `var argon2IDKey = argon2.IDKey` so tests can wrap it.
3. A **semaphore of `maxConcurrent`** bounds simultaneous Argon2 computations (each uses ~46 MiB; unlimited concurrency is a memory-exhaustion DoS). Acquire respects `ctx` (return `ctx.Err()` if cancelled while waiting).
4. Inputs longer than **256 bytes**: `Hash` returns `ErrPasswordTooLong`; `Verify` returns `ok=false, err=nil` (no oracle).
5. `Verify` parses the PHC string **strictly**: algorithm must be exactly `argon2id`, version exactly 19, params `m,t,p` present and within bounds (`8 <= m <= 262144` KiB, `1 <= t <= 10`, `1 <= p <= 16`), salt 8..64 bytes, hash 16..64 bytes. Anything else (bcrypt, argon2i, argon2d, garbage, truncated, empty) returns `ok=false` and **no panic**; return `err` only for malformed input so callers can log it. Compare derived key with `crypto.Equal`.
6. `needsRehash` is true when the stored params/lengths differ from the hasher's current params (so weaker hashes are upgraded at next login). Only meaningful when `ok` is true.
7. `DummyVerify` computes one full Argon2id with the current params against a fixed dummy salt, so the unknown-user path costs the same as the known-user path.

## 2. Policy (`policy.go`)
```go
type PolicyInput struct { Password, Email, DisplayName string }
type Violation string
const ( ViolationTooShort, ViolationTooLong, ViolationControlChars, ViolationContainsPersonalInfo, ViolationRepetitive, ViolationBreached Violation ) // string values: "too_short", "too_long", "control_chars", "contains_personal_info", "repetitive", "breached"
type PasswordPolicy struct { MinLen, MaxLen int /*12, 128, counted in Unicode code points*/; Breach BreachChecker }
func (p *PasswordPolicy) Check(ctx context.Context, in PolicyInput) ([]Violation, error) // empty slice = acceptable
```
Rules: length counts **runes** (not bytes); reject control characters (any `unicode.IsControl`); reject if the password (case-insensitive) contains the e-mail local part or any display-name word when that part/word is >= 4 characters; reject "repetitive" passwords (a single rune repeated, or a short block of 1..4 runes repeated to fill the string, or a strictly ascending/descending run such as `123456789012`, `abcdefghijkl`); then, only if no other violation, ask `Breach.Breached` and add `ViolationBreached` when count > 0. Return **all** violations found (the app shows a checklist). The returned `error` is only for infrastructure problems that the caller should log; a down breach service must **not** turn into an error (see fallback below). Complexity rules (must contain digit/symbol) are deliberately NOT required (NIST 800-63B); say so in a comment.

## 3. Breach checking (`breach.go`)
```go
type BreachChecker interface { Breached(ctx context.Context, password string) (count int, err error) }
type HIBPChecker struct { BaseURL string /*default https://api.pwnedpasswords.com*/; Client *http.Client; Timeout time.Duration /*default 2s*/ }
type OfflineChecker struct{ ... }  func NewOfflineChecker() *OfflineChecker   // embedded commonpasswords.txt via go:embed
type FallbackChecker struct { Primary, Fallback BreachChecker; Log *slog.Logger }
```
Rules:
1. **HIBP k-anonymity**: SHA-1 of the password (uppercase hex), send **only the first 5 hex characters**: `GET {BaseURL}/range/{PREFIX}` with headers `Add-Padding: true` and `User-Agent: serein-course-project`. Response lines are `SUFFIX:COUNT`; match the remaining 35 characters in constant-time-agnostic fashion (it is public data), **ignore padding entries (count 0)**, tolerate `\r\n`, skip malformed lines, cap the body at 1 MiB (`io.LimitReader`), reject non-200. Known vector: `password` -> SHA-1 `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`, prefix `5BAA6`.
2. The full password, full hash and suffix are **never** put in a URL, header, log line or error.
3. `OfflineChecker` loads `commonpasswords.txt` (one lowercase password per line, at least **600 entries, of which at least 300 are 12+ characters long**, because shorter ones are already rejected by length; use realistic patterns such as `password1234`, `qwertyuiop12`, `iloveyou1234`). Match case-insensitively after trimming. Return count 1 on a hit.
4. `FallbackChecker`: try `Primary`; on **any** error (timeout, non-200, network) log one warning (no password data) and use `Fallback`; never return the primary's error.

## Required tests (each must be able to fail)
Hashing: round trip; same password twice gives different PHC strings; PHC regex; wrong password false; one flipped character anywhere in the stored hash fails (loop over positions); `bcrypt`/`argon2i`/`argon2d`/empty/truncated/`m=999999999`/`v=18` strings return `ok=false` without panic; `needsRehash` true for weaker stored params and false for current; >256 byte input; ctx cancelled while waiting for the semaphore; **concurrency cap**: wrap `argon2IDKey` with an atomic counter and run 12 concurrent `Verify` with `maxConcurrent=3`: peak must be exactly <= 3 and > 1; `DummyVerify` calls `argon2IDKey` exactly once.
Policy: 11 vs 12 vs 128 vs 129 runes; multibyte (12 `é` is 12 runes, 24 bytes); control chars; e-mail local part and name words; repetitive/sequence cases; all violations reported together; breach checked only when nothing else failed; breach infrastructure failure does not produce an error.
Breach: `httptest.Server` fake HIBP asserting the request path is `/range/5BAA6` (exactly 5 chars), the padding header is sent, the password and the 35-char suffix never appear in the request (path, query, headers); padded zero-count lines ignored; `\r\n` handled; malformed lines skipped; 500 and timeout lead the fallback to the offline list; body over 1 MiB is capped; offline list contains the required counts.
Database: insert a hash from `Hash` into `credentials(user_id, password_hash)` through `testdb` (must satisfy the DB CHECK), read it back, `Verify` ok. Also assert the DB **rejects** a non-argon2id value (`$2a$...`) with a check violation.

## Reviewer will check (so you can pre-empt it)
No `==` on secrets; no password/hash in any log or error; Argon2 params bounded on parse; semaphore released on every path (including panics in the key function via `defer`); unknown-user path cost equals known-user path; HIBP request leaks nothing but 5 hex chars; tests fail when I sabotage: remove the semaphore, drop the version check, skip `Add-Padding`, make fallback return the primary error, count bytes instead of runes, send the full hash.

## Out of scope
Rate limiting, login, sessions, HTTP handlers, pepper (documented as not implemented).

## Commands to include in your answer
```powershell
cd backend
go get golang.org/x/crypto/argon2
go mod tidy
gofmt -l .
go vet ./...
go test ./internal/auth/ -count=1 -v
```
