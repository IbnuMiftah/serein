# Implementation Plan: Serein

> **Status:** DRAFT v0.2 · 2026-11-19 · Phase 2 (Plan). Follows `SPEC.md` v0.3. **Freeze: Dec 4 · Deadline: Dec 7.** *Re-baselined on 2026-11-19 (see below).*
> **Gate:** review this plan; once approved, work proceeds one task at a time, with a checkpoint after each phase.

## Overview

Build **Serein** (Kotlin/Compose Android app + Go/PostgreSQL API) in **vertical slices**: each task delivers something that works end-to-end and is tested. High-risk and security-critical work comes first so failures show up early. Every task lists the spec requirement IDs it satisfies (from `SPEC.md` Appendix A) and the evidence to keep.

### Who does what

| Code | Owner | Used for |
|---|---|---|
| **C** | Claude (this chat) | Designs and writes security-critical code (crypto, tokens, audit chain, RBAC invariants, MFA); reviews flash-model output; Impeccable design review; docs review |
| **F** | Flash model (Gemini 3.8 Flash in Antigravity as main; DeepSeek V4.1 Flash in OpenCode as fallback/second reviewer) | Bulk implementation from a task brief: screens, CRUD, scripts, CI YAML, config, doc drafts |
| **U** | You | Setup, running builds on your PC and phone, device tests, screenshots/evidence, final decisions, report |
| **R** | Claude review gate | Mandatory after any **F** task marked *R*. Paste the diff; I review before merge |

**Rule of thumb:** *if a bug here would be a security vulnerability, C writes it or reviews it.*

### Sizes
XS 1 file · S 1–2 · M 3–5 · L 5–8 (split if possible). Everything below is S or M unless noted.

## Re-baseline (2026-11-19)

**What happened:** the first version of this plan was dated from Nov 7. Today is Nov 19, so the real calendar is **Nov 19 → freeze Dec 4 (15 days) → deadline Dec 7**. Phase dates above are the corrected ones.

### New calendar

| Dates | Work | Gate |
|---|---|---|
| Nov 19–21 | T0.2 scaffold, T0.4 theme, T0.3 part B (**you + flash model, in parallel**) · T1.1 schema, T1.2 crypto, T1.3 audit core (**Claude**) | Checkpoint 0, Sat Nov 21 |
| Nov 22–25 | T1.4–T1.10: register, verify, passwords, login, lockout, tokens, auth screens | Checkpoint 1, Wed Nov 25 |
| Nov 25–30 | T2.x: RBAC, SoD workflow, MFA, tasks, recovery, biometrics, containment | Checkpoint 2, Mon Nov 30 |
| Nov 30–Dec 3 | Reduced Phase 3, pen test and fixes; **report written alongside** | Checkpoint 3, Thu Dec 3 |
| **Dec 4** | **Feature freeze** | |
| Dec 5–7 | Final APK, clean-checkout run, report polish, submit | Submit by Dec 7 |

### Why the demo survives: the stories are mostly API-level
Five of the six demo stories are scripts against the API or the database (brute force, token replay, tamper check, restore, injection payloads). Only story 3 (self-approval blocked) and story 4 (tamper banner) benefit from screens. So **API security first, Android screens only where they carry a story or a Must flow.**

### Proposed cuts, applied unless you object
Each stays in the report as documented design / future work, with its matrix row marked *partial* or *D*. This is a trade-off: a few Should-tier rows will be weaker, and the examiner may notice.

| # | Cut | Spec rows affected |
|---|---|---|
| 1 | *Spot-the-phish* exercise and any simulated phishing → document only | 6.3.2 |
| 2 | mTLS → written justification only | 4.5.3 |
| 3 | Redundant infrastructure → design document only | 6.2.3 |
| 4 | Loki/Grafana and the in-app overview → stretch. Central logging = structured JSON logs + DB audit/system events + documented SIEM design | 2.4.1, 2.4.2, 2.4.3 (partial) |
| 5 | File attachments → validation design documented; build only if time remains | 4.1.4 → D |
| 6 | Access review: scheduled job + API + doc, **no Android screen** | 1.1.7 |
| 7 | Backups: encrypted full backup + **tested restore with chain verification** + crypto-shred demo. WAL incremental, MinIO object lock and a true 3-2-1 → documented design plus a second local copy | 3.1, 3.3 partial |
| 8 | Deploy/DR: backup-freshness gate + rollback doc + timed restore drill only | 5.3.1, 5.3.3, 6.2.2 reduced |
| 9 | Training: three short static lessons + completion record + *Report suspicious activity*; no quiz UI beyond that | 6.3.1 reduced |
| 10 | Security-config change approval (T3.10): only if Checkpoint 2 is met on time | 8.5 |
| 11 | Android screens limited to: auth, MFA, tasks, security hub, role requests/approvals, audit viewer + alerts, admin users. Incidents, access reviews, settings changes and training reports are API + scripts only | UI only |

**Never cut:** audit chain, tokens/rotation, RBAC + SoD, MFA, lockout/rate limit, tested restore, CI scans.

### Status check: Saturday Nov 21 (Checkpoint 0 day; 13 days to the Dec 4 freeze)

| Done | Remaining for CP0 |
|---|---|
| T0.1 environment · T0.2 scaffold (reviewed) · T0.3 part A (phone over HTTPS) · T0.4 theme (code reviewed) · T0.5 API contract · T1.1 database (68 checks, concurrency, rollback) | T0.3 part B (app trusts dev CA, blocks cleartext) · T1.2 crypto/config (Claude) · T1.3 audit core in Go (Claude) · T0.4 screenshots (you) · **run the dev stack and confirm all four services are healthy (you)** |

CP0 is **not fully met today**, but the gap is small, and the critical path (T1.2 → T1.3 → T1.5 → T1.7 → T1.8) is on my side and unblocked. Phase 1 (Nov 22–25) is the tight one: if it slips a day, trim Android UI first, never the security controls.

## Architecture decisions

1. **Contract-first.** `openapi.yaml` is written before API or app code (T0.5), so backend and Android tasks can run in parallel.
2. **Monorepo on Windows** at `C:\dev\serein` (one clone). Go runs natively on Windows; Docker Desktop (WSL2 backend) runs Postgres, Mailpit, Caddy, and the S-tier services. Ops scripts are POSIX `sh` and **run inside containers**, never on the Windows host. `.gitattributes` forces LF line endings.
3. **`go test -race` needs a C compiler on Windows**, so race tests run **in CI only** (the Go image is too large to download on your connection); local day-to-day uses `go test ./...`.
4. **Phone connectivity:** USB debugging + `adb reverse tcp:8443 tcp:8443`; the app calls `https://localhost:8443`. The debug build trusts the dev CA (mkcert); the release build pins the certificate public key.
5. **Tokens:** short-lived signed JWT access token + opaque refresh token (hashed in DB) with rotation and reuse detection (1.4.x).
6. **Audit log first.** The hash-chained audit table is built in Phase 1, before most features, so every later slice logs from day one.
7. **No offline mode** (future work). Server is the source of truth.
8. **Dependencies minimal.** Go stdlib routing/middleware; `pgx`, `x/crypto`, a TOTP lib, a migration tool; nothing else without asking.

## Dependency graph

```
T0.1 env ──► T0.2 scaffold ──► T0.3 phone↔HTTPS ──────────────┐
                │                                              │
                ├─► T0.5 API contract ──┬─► Backend: T1.1 schema ─► T1.2 crypto ─► T1.3 audit ─► T1.4 middleware
                │                       │                                             │
                │                       │        T1.5 register ◄─────────────────────┤
                │                       │        T1.6 passwords ─► T1.7 login ─► T1.8 tokens ─► T2.1 RBAC ─► T2.6 roles
                │                       │                                        │                 │
                │                       └─► Android: T1.9 net+storage ─► T1.10 auth screens ─► T2.3 tasks UI
                └─► T0.4 theme ────────────────────────────────────────────────┘
T1.8 ─► T2.4 MFA ─► T2.5 MFA UI      T2.1 ─► T2.2 tasks API      T2.8 recovery/profile      T2.9 biometrics
Phase 3 builds on the audit chain (T1.3) and RBAC (T2.1): viewer, alerts, logging, backups, CI.
```

**Parallel-safe once the contract exists:** Android screens (F) alongside backend slices (C), docs drafts (F), CI YAML (F). **Strictly sequential:** migrations, token/session code, RBAC invariants.

---

## Phase 0: Foundation (Nov 19–21)

### T0.1 — Windows dev environment · Owner: **U** · Size: S · ✅ done 2026-11-19
**Description:** Install the toolchain. Everything later assumes it.
**Acceptance criteria**
- [ ] Git, Go (latest stable), Android Studio (with SDK + platform-tools), Docker Desktop (WSL2 backend), and `mkcert` installed
- [ ] Phone: Developer options + **USB debugging** on; `adb devices` lists the phone
- [ ] GitHub repo `serein` created; local clone at `C:\dev\serein`
**Verification:** `go version`, `docker run hello-world`, `adb devices`, `mkcert -version` all succeed. Paste the outputs to me.
**Dependencies:** none · **Reqs:** — (enabler)

### T0.2 — Repo scaffold, CI skeleton, secrets hygiene · Owner: **F** (R) · Size: M · ✅ reviewed 2026-11-21: approved with a patch (`.env` location, CI cache/race/permissions, T1.1 wiring); **you still need to run the stack and confirm** (see Status check)
**Description:** *(Start from the T0.3 kit: `ops/compose.yml`, `ops/Caddyfile`, `backend/Dockerfile`, `.gitignore`, `.gitattributes` and the tested `cmd/api` skeleton already exist; extend them, do not recreate them.)* Create the monorepo layout from `SPEC.md` §4: Go module with `cmd/api` health endpoint, empty Android Compose project, `ops/compose.yml` (`dev` profile: Postgres, Mailpit, Caddy TLS proxy), `.gitattributes` (LF), `.gitignore` (keys, `.env`, keystores), `.env.example`, PR template with a security checklist, GitHub Actions skeleton (build + test + `gitleaks`).
**Acceptance criteria**
- [ ] `docker compose -f ops/compose.yml --profile dev up -d` starts Postgres, Mailpit, Caddy
- [ ] `go build ./...` and `go test ./...` pass; `./gradlew assembleDebug` passes
- [ ] `gitleaks` runs in CI and in a pre-commit hook; no secret files tracked
**Verification:** CI run is green; `git ls-files | findstr /i ".env keystore"` returns only `.env.example`.
**Dependencies:** T0.1 · **Files:** `backend/`, `android/`, `ops/compose.yml`, `.github/workflows/ci.yml`, `.gitattributes`, `.github/pull_request_template.md`
**Reqs:** 5.1.3, 5.1.2 (PR template), 5.2.4 (skeleton)

### T0.3 — Phone ↔ API over HTTPS (risk spike) · Owner: **C + U** · Size: S · ✅ **Part A passed 2026-11-19** (phone Chrome showed `{"status":"ok"}` over HTTPS via `adb reverse`; guide `docs/T0.3-phone-https.md`). **Part B** (app trusts the dev CA, blocks cleartext) is still open
**Description:** Prove the riskiest plumbing early: the phone calls the Go API over TLS with no cleartext. I provide the mkcert/Caddy config, `network_security_config.xml` (debug trusts the dev CA; release pins), and `adb reverse` steps; you run them.
**Acceptance criteria**
- [ ] `GET https://localhost:8443/healthz` works from the phone's app and from the PC browser
- [ ] The release build config has `cleartextTrafficPermitted="false"` and a pin placeholder
- [ ] Plain `http://` call from the app fails
**Verification:** screenshot of the app showing the health response; a failing-HTTP log line.
**Dependencies:** T0.2 · **Reqs:** 1.3.4, 4.4.1

### T0.4 — Compose theme from `DESIGN.md` + component gallery · Owner: **F** (R) · Size: M · 🟡 code reviewed 2026-11-21 (50/50 design colours present, Material rules followed, no raw hex or dp in the gallery); **needs your light / dark / 2.0× font screenshots**
**Description:** Implement `SereinTheme`: every `ColorScheme` role (light + dark, **tertiary mapped to secondary, `surfaceTint` transparent, Dynamic Color off**), full `Typography`, `Shapes`, spacing tokens, status colours. Add a debug-only *Gallery* screen that shows buttons, text fields (incl. error), badge, card, task row + checkbox, snackbar, sheet, dialog, password-strength meter, OTP field, status badges, in light/dark.
**Acceptance criteria**
- [ ] No raw hex or hand-picked `sp`/`dp` outside the theme package
- [ ] Gallery renders light and dark; text readable at font scale 1.3× and 2.0×
- [ ] All interactive components ≥ 48 dp
**Verification:** screenshots (light, dark, 2.0× font) sent to me; Claude checks against `DESIGN.md`.
**Dependencies:** T0.2 · **Files:** `android/.../ui/theme/*`, `.../ui/gallery/GalleryScreen.kt`
**Reqs:** — (UI foundation; supports 6.3.1, 1.3.1 guidance UI)

### T0.5 — API contract v0 (`openapi.yaml`) · Owner: **C** · Size: M · ✅ drafted and validated (69 operations); decisions in its hand-off still open for your OK
**Description:** Define auth, MFA, tasks, roles, audit, and admin endpoints; permission per route; the error envelope `{code, message, correlation_id}`; standard headers; rate-limit responses.
**Acceptance criteria**
- [ ] Every route declares an auth requirement and a required permission
- [ ] Error and pagination schemas defined once and reused
- [x] Spec validates as OpenAPI 3.1 (`openapi-spec-validator`) and passes the generator's rule checks (every route has permission, rate class and security; mutating/admin/audit routes name an audit event)
**Verification:** validator passes ✓; every screen in `SPEC.md` Appendix C maps to endpoints ✓ (Claude); **you read the summary and confirm** the decisions listed in the T0.5 hand-off.
**Files:** `backend/openapi.yaml` (generated), `backend/tools/gen_openapi.py` (source of truth for the contract; regenerate after any change)
**Dependencies:** T0.2 · **Reqs:** 4.5.4, 4.2.1

### ✅ Checkpoint 0 (Sat Nov 21)
- [ ] Compose stack runs; phone reaches the API over HTTPS; theme gallery looks right
- [ ] CI green; contract approved
- [ ] **Study session 0** with `/metacognitive-tutor`: Kotlin/Compose basics + the project layout

---

## Phase 1: Trust foundation, audit and sign-in (Nov 20–25)

### T1.1 — Database schema v1 + migrations · Owner: **C** · Size: M · ✅ done 2026-11-19 (68 DB checks + concurrency + full rollback/re-apply pass on PostgreSQL 18.7; wiring brief: `docs/briefs/T1.1-db-wiring.md`)
**Description:** Tables: `users`, `credentials`, `verification_codes`, `sessions` (refresh-token families), `roles`, `role_assignments`, `policy_acceptances`, `audit_events` (+ checkpoint table). Roles seeded. **Audit: separate DB role with INSERT only; triggers raise on UPDATE/DELETE.** Parameterized access only (`pgx`).
**Acceptance criteria**
- [ ] Migrations apply and roll back cleanly on a fresh DB
- [ ] As the app DB role, `UPDATE`/`DELETE` on `audit_events` fails
- [ ] Seed contains `member`, `admin`, `security_officer`, `auditor`
**Verification:** integration test against real Postgres; transcript of the failing UPDATE.
**Dependencies:** T0.5 · **Files:** `backend/migrations/*`, `backend/internal/db/*`
**Reqs:** 1.1.1, 2.3.2

### T1.2 — Crypto and config packages · Owner: **C** · Size: S
**Description:** `crypto`: AES-256-GCM envelope (key id + wrapped data key), constant-time compare, random token generator, SHA-256 token hashing. `config`: env-only, **fails closed** (refuses to start without required secrets). No hand-rolled primitives.
**Acceptance criteria**
- [ ] Encrypt/decrypt round-trips; tampered ciphertext fails; nonce never reused (test)
- [ ] Service refuses to start with missing/weak secrets
**Verification:** `go test ./internal/crypto/... ./internal/config/...` (+ fuzz on decrypt).
**Dependencies:** T0.2 · **Reqs:** 2.3.1, 4.4.1, 5.1.3

### T1.3 — Audit log core · Owner: **C** · Size: M
**Description:** `audit.Record(ctx, event)` appends a row with `prev_hash`/`hash` (SHA-256 over canonical fields), `details` encrypted (T1.2); `Verify()` walks the chain; daily checkpoint hash; access rules stubbed (finalised with RBAC in T2.1).
**Acceptance criteria**
- [ ] Concurrent writes keep a single valid chain
- [ ] Editing any column directly in the DB makes `Verify()` report the first broken row
- [ ] No plaintext secrets in stored details
**Verification:** tamper test (demo story 4 prep); DB dump shows ciphertext.
**Dependencies:** T1.1, T1.2 · **Reqs:** 2.1.1, 2.3.1, 2.3.2

### T1.4 — HTTP middleware chain · Owner: **F** (R) · Size: M
**Description:** Request ID/correlation, panic recovery (generic error envelope), security headers (HSTS, CSP `default-src 'none'`, nosniff, X-Frame-Options, Referrer-Policy, `no-store` on auth), body-size limits, server timeouts, strict JSON decoding, **log redaction** (passwords/tokens), structured JSON logs, lifecycle logging (startup/shutdown/config hash) as system events.
**Acceptance criteria**
- [ ] A forced panic returns the envelope with no stack/path; full detail is only in logs, keyed by correlation id
- [ ] Oversized and unknown-field bodies are rejected
- [ ] Test greps logs for a planted password/token and finds nothing
**Verification:** `go test ./internal/httpx/...`; header assertions.
**Dependencies:** T0.5, T1.3 · **Reqs:** 4.1.1, 4.2.1, 4.2.2, 4.3.1, 4.5.2, 1.3.4, 2.1.2 (hook), 2.2.1

### T1.5 — Registration, email verification, CAPTCHA, policy acceptance · Owner: **F** (R) · Size: M
**Description:** `POST /auth/register` (email, display name, password, policy version, hCaptcha token) → account `pending`; 6-digit OTP emailed via SMTP (hashed, 10 min, attempt-limited); `POST /auth/verify`. hCaptcha verified server-side (replay rejected; test keys in dev). Records policy acceptance. Uses T1.6 password check once it lands (stub validator until then).
**Acceptance criteria**
- [ ] Unverified accounts cannot log in; OTP expires and locks after N attempts
- [ ] Missing/replayed CAPTCHA token → rejected; response identical for existing vs new email
- [ ] OTP visible in Mailpit; not stored in plaintext
**Verification:** integration tests; Mailpit screenshot.
**Dependencies:** T1.1, T1.3, T1.4 · **Reqs:** 1.2.1, 1.2.2, 1.2.3, 8.2 (acceptance record), 4.1.2

### T1.6 — Password policy, breach check, Argon2id · Owner: **C** · Size: S
**Description:** ≥12 chars (max 128), rejects breached passwords via HIBP range API (k-anonymity; offline top-N fallback if unreachable), rejects passwords containing email/name; Argon2id with per-user salt and documented parameters, optional pepper, rehash-on-login; dummy-verify for timing equalisation.
**Acceptance criteria**
- [ ] Known-breached and too-short passwords rejected; only a 5-character hash prefix leaves the server
- [ ] Hash format and parameters inspectable; no plaintext anywhere
**Verification:** unit tests + a recorded HIBP-offline fallback test.
**Dependencies:** T1.2 · **Reqs:** 1.3.1, 1.3.2

### T1.7 — Login, lockout, rate limiting · Owner: **C** · Size: M
**Description:** `POST /auth/login` with uniform error, lockout (5 failures → 15 min, escalating; emailed unlock link), per-IP and per-account token buckets (`429` + `Retry-After`), MFA-required branch stubbed for T2.4. All outcomes audited.
**Acceptance criteria**
- [ ] 6th bad attempt is locked even with the correct password; unlock works by timeout and by link
- [ ] Unknown email and wrong password are indistinguishable (body and timing within tolerance)
- [ ] Rate limit trips under scripted brute force
**Verification:** fake-clock tests; **demo story 1** script.
**Dependencies:** T1.5, T1.6 · **Reqs:** 1.3.3, 1.3.6, 1.5.1 (challenge hook)

### T1.8 — Sessions and tokens · Owner: **C** · Size: M
**Description:** JWT access (≈10 min; `sid`, `jti`); opaque refresh token (hashed, rotated each use, family id); **reuse of a rotated token revokes the family and raises an alert**; logout; admin revoke-all; idle (server) and absolute timeouts; new family on login/privilege change; cookies rejected (bearer only; CORS closed).
**Acceptance criteria**
- [ ] Replaying an old refresh token revokes all tokens in its family
- [ ] Expired/idle sessions refused using a fake clock
- [ ] A request carrying cookies but no bearer token gets 401
**Verification:** tests; **demo story 2** script.
**Dependencies:** T1.7 · **Reqs:** 1.4.1, 1.4.3, 1.4.4, 1.4.5, 1.4.6

### T1.9 — Android networking, pinning, secure token storage · Owner: **C spec → F implement → U test** (R) · Size: M
**Description:** OkHttp/Retrofit client with certificate pinning (release) and dev-CA trust (debug only); token store using an Android Keystore AES-GCM key (refresh token encrypted; access token in memory); `allowBackup=false`; automatic refresh with single-flight rotation; nothing sensitive logged.
**Acceptance criteria**
- [ ] After a force-stop and relaunch, the session restores from encrypted storage
- [ ] `adb shell run-as` / backup extraction shows no plaintext tokens
- [ ] Wrong pin → request fails closed
**Verification:** device test on your phone; MobSF scan later (T3.8).
**Dependencies:** T0.3, T1.8 · **Reqs:** 1.4.2, 1.3.4

### T1.10 — Android auth screens · Owner: **F** (R) · Size: M
**Description:** Welcome, Sign up (hCaptcha SDK, password meter + checklist), Verify email (OTP field), Sign in, Account locked. Built from the theme/gallery only; generic error copy per `DESIGN.md`.
**Acceptance criteria**
- [ ] Register → verify (code from Mailpit) → sign in works on the phone
- [ ] Errors are calm and generic; all targets ≥ 48 dp; TalkBack reads each field
**Verification:** screen recording from the phone; Claude design review against `DESIGN.md`.
**Dependencies:** T0.4, T1.9, T1.5, T1.7 · **Reqs:** 1.2.1, 1.2.3, 1.3.1 (guidance UI)

### ✅ Checkpoint 1 (Wed Nov 25)
- [ ] Register → verify → login works on your phone over pinned/trusted TLS
- [ ] Demo stories **1** and **2** run; audit chain verifies
- [ ] `go test ./...` and CI green
- [ ] **Study session 1** (tutor): the request flow, coroutines/StateFlow, how tokens are stored

---

## Phase 2: Access control and the product (Nov 25–30)

### T2.1 — RBAC core, deny-by-default routes · Owner: **C** · Size: M
**Description:** Permission registry; router wrapper that **requires every route to declare a permission**; authz decision logging; admin routes under `/admin/*` (optional IP allow-list); audit read access limited to `security_officer` and `auditor`.
**Acceptance criteria**
- [ ] A test enumerates all registered routes and fails if any lacks a permission
- [ ] Table-driven test: every route × every role gives the expected 200/403
- [ ] Admin cannot read the audit log; reads are themselves audited
**Verification:** `go test ./internal/rbac/...`
**Dependencies:** T1.8 · **Reqs:** 1.1.2, 4.5.1, 2.1.2, 2.1.3, 2.3.3, 4.5.4 (admin restriction)

### T2.2 — Tasks API with owner authorization · Owner: **F** (R) · Size: M
**Description:** CRUD for tasks (title, notes, due date, done); every query scoped to the authenticated owner; all changes audited (no secret content); pagination.
**Acceptance criteria**
- [ ] IDOR tests: user B cannot read/update/delete user A's task by id (always 404/403, never leaks existence)
- [ ] Parameterized SQL only; `gosec` clean
**Verification:** integration tests incl. negative cases.
**Dependencies:** T2.1 · **Reqs:** 4.1.1, 4.1.2, 2.1.2

### T2.3 — Android task screens · Owner: **F** · Size: M
**Description:** Task list (All / Today / Done), New-task bottom sheet, Task detail/edit; task row + checkbox per `DESIGN.md`; empty/loading/error states.
**Acceptance criteria**
- [ ] Create, complete, edit, delete work against the API; states match the design
- [ ] Light/dark and 1.3× font checked
**Verification:** screen recording; Claude design review.
**Dependencies:** T1.10, T2.2 · **Reqs:** — (product feature)

### T2.4 — MFA: TOTP and backup codes (API) · Owner: **C** · Size: M
**Description:** Enrol (secret generated, encrypted at rest, shown once as QR/key), confirm with a code before enabling; verify with ±1 step window and replay protection; 10 hashed one-time backup codes; mandatory for `admin`, `security_officer`, `auditor`; lost-device path = backup code or admin-assisted reset (goes through the approval flow in T2.6).
**Acceptance criteria**
- [ ] Passes RFC 6238 test vectors; reusing a code in the same step is rejected
- [ ] Privileged roles cannot get a token without MFA
- [ ] Backup code works exactly once
**Verification:** `go test ./internal/mfa/...`
**Dependencies:** T1.8 · **Reqs:** 1.5.1, 1.5.2, 1.5.3

### T2.5 — Android MFA screens · Owner: **F** (R) · Size: M
**Description:** MFA challenge, enrolment (QR card + manual key + copy), backup-codes grid; **`FLAG_SECURE`** on enrolment/backup screens; OTP field per `DESIGN.md`.
**Acceptance criteria**
- [ ] Enrol with an authenticator app on your phone, then log in with it
- [ ] Screenshots/screen-recording of the secret screens are blocked
**Verification:** device test + recording of the allowed screens.
**Dependencies:** T1.10, T2.4 · **Reqs:** 1.5.3

### T2.6 — Role assignment, requests, approval, separation of duties · Owner: **C** · Size: M
**Description:** `role_change_requests` state machine (pending → approved/rejected/expired → applied); approver ∉ {requester, target}, with the `security_officer`/`admin` rule from `SPEC.md` Appendix B; enforced in the service **and** by a DB constraint; every transition audited; auto-expiry after 72 h; session/token family reset on privilege change.
**Acceptance criteria**
- [ ] Self-approval → 403, audited, alert raised (**demo story 3**)
- [ ] Direct SQL attempt to violate the invariant is rejected by the DB
- [ ] Revoke takes effect on the next request
**Verification:** tests incl. negative cases; state diagram exported for the report.
**Dependencies:** T2.1, T1.3 · **Reqs:** 1.1.3, 1.1.4, 1.1.5, 1.1.6

### T2.7 — Android role workflow screens · Owner: **F** (R) · Size: M
**Description:** Request a role, My requests, Pending approvals (approval card; buttons disabled with the reason when SoD blocks).
**Acceptance criteria**
- [ ] Two accounts on two sessions can request/approve; blocked case explains itself
**Verification:** screen recording.
**Dependencies:** T2.6, T0.4 · **Reqs:** 1.1.4, 1.1.5 (UI)

### T2.8 — Recovery, password change, profile, sessions list · Owner: **C (backend) + F (UI)** (R) · Size: M
**Description:** Reset-request (generic response) → emailed single-use token (hashed, 15 min) + MFA challenge when enrolled → new password (policy applies) → revoke all sessions. Change password (current password + MFA step-up). Profile edit; email change = re-auth + verify new address. Active-sessions list with sign-out.
**Acceptance criteria**
- [ ] Reset flow works end-to-end in Mailpit; old sessions die; token single-use
- [ ] Reset response identical for existing/unknown emails
- [ ] Email change not effective until the new address is verified
**Verification:** tests incl. enumeration check; screen recording.
**Dependencies:** T1.8, T2.4 · **Reqs:** 1.2.4, 1.2.6, 1.3.5

### T2.9 — Biometric unlock and idle app lock · Owner: **C design → F implement → U test** (R) · Size: S
**Description:** `BiometricPrompt` with a Keystore key (CryptoObject) for unlock/step-up; password fallback; idle 15 min → lock screen; background → lock.
**Acceptance criteria**
- [ ] Fingerprint/face unlock works; cancel/lockout falls back to password
- [ ] Idle timeout locks the app; tokens are not usable until unlocked
**Verification:** your phone; short recording.
**Dependencies:** T1.9 · **Reqs:** 1.2.5, 1.4.5

### T2.10 — Admin: users and containment · Owner: **F** (R) · Size: M
**Description:** Users list/status; disable/enable, unlock account, force logout, revoke all tokens (admin and `security_officer`); all actions audited and permission-gated.
**Acceptance criteria**
- [ ] Containing a user kills their sessions immediately (verified with a second session)
- [ ] `auditor` sees the list read-only
**Verification:** tests + screen recording.
**Dependencies:** T2.1, T2.6 · **Reqs:** 6.1.2, 2.1.3

### ✅ Checkpoint 2 (Mon Nov 30)
- [ ] Demo stories **1, 2, 3** run from a clean state
- [ ] All Phase 1–2 tests green; CI green; no high findings from `gosec`/`govulncheck`
- [ ] M-tier rows for sections 1 are demonstrable
- [ ] **Study session 2** (tutor): RBAC and SoD design, MFA flow, biometrics

---

## Phase 3: Visibility, resilience, pipeline: reduced scope (Nov 30–Dec 3)

### T3.1 — Audit log viewer and integrity banner · Owner: **F** (R) · Size: M
**Description:** `GET /audit` (filters, pagination), `GET /audit/verify`; Android viewer with expandable rows and the **Chain Verified / Chain Broken** banner.
**Acceptance criteria** [ ] Tampering with a row in the DB flips the banner within one refresh (**demo story 4**) · [ ] `admin` is denied
**Verification:** recording of the tamper demo. **Dependencies:** T1.3, T2.1 · **Reqs:** 2.3.2, 2.3.3

### T3.2 — Alerts and escalation · Owner: **C rules → F UI** (R) · Size: M
**Description:** Rule engine: repeated failures, refresh-token reuse, privilege-escalation attempt, chain-verify failure, config change, bulk data access → `alerts`; notify `security_officer` (email + in-app); **unacknowledged after 15 min → escalate to `admin`**.
**Acceptance criteria** [ ] One test per rule · [ ] Escalation verified with a fake clock · [ ] Ack stops escalation
**Dependencies:** T1.7, T1.8, T2.6 · **Reqs:** 2.5.1, 2.5.2

### T3.3 — Central logging, dashboards, retention · Owner: **F** (R) · Size: M · ⚠ reduced scope (see Re-baseline)
**Description:** Add Loki + Grafana (compose `staging` profile) with a log shipper; dashboards (failed logins, lockouts, 4xx/5xx, role changes); retention config + archive job (audit 12 mo, system 90 d, debug 14 d); in-app security overview (counts).
**Acceptance criteria** [ ] Failed-login burst visible on a dashboard within a minute · [ ] Retention config documented and applied
**Verification:** Grafana screenshots. **Dependencies:** T1.4 · **Reqs:** 2.2.1, 2.4.1, 2.4.2, 2.4.3

### T3.4 — Attachments (file upload) · Owner: **F** (R) · Size: M · ⚠ reduced scope (see Re-baseline)
**Description:** Upload to a task: allow-list (png/jpg/pdf/txt), ≤ 2 MB, magic-byte sniffing, random names, stored outside any public path, `Content-Disposition: attachment`, owner-only access.
**Acceptance criteria** [ ] Polyglot, oversized, double-extension, and wrong-type files rejected · [ ] Cross-user download denied
**Verification:** negative-test suite. **Dependencies:** T2.2 · **Reqs:** 4.1.4, 4.1.3

### T3.5 — Data protection: classification, encryption, retention, export/delete, masking · Owner: **F + C review** · Size: M
**Description:** Classification registry mapped to columns/controls; field-level encryption for restricted data; retention jobs (soft-deleted tasks 30 d, unverified accounts 7 d, expired sessions); **account deletion erases PII and crypto-shreds the user's key**; data export; masking script for staging seed.
**Acceptance criteria** [ ] Deleted account's encrypted fields are unrecoverable (test) · [ ] Masked dump contains no real PII
**Verification:** tests + script output. **Dependencies:** T2.2, T1.2 · **Reqs:** 4.4.1, 4.4.2, 4.4.3, 4.4.4

### T3.6 — Backups and restore · Owner: **F scripts, C review** · Size: L → split in two PRs · ⚠ reduced scope (see Re-baseline)
**Description:** (a) Nightly `pg_dump` full + WAL archiving (incremental), encrypted repo, local second disk copy; (b) MinIO bucket with **object lock** as the immutable "offsite" copy; credentials separated from the app; every operation emits system events; restore script restores to a scratch DB, verifies row counts and **audit-chain integrity**, and records the time (RTO); crypto-shred demo.
**Acceptance criteria** [ ] Delete attempt on the locked object is denied · [ ] Restore from nothing works and `Verify()` passes · [ ] Backup without the key is unreadable
**Verification:** restore report with timings (**demo story 5**). **Dependencies:** T3.3 (system events), T1.3 · **Reqs:** 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7

### T3.7 — Access review · Owner: **F** (R) · Size: M · ⚠ reduced scope (see Re-baseline)
**Description:** Scheduled job opens a quarterly review listing assignments older than 90 days or unused; reviewer (`security_officer`, not for their own) certifies or revokes; audited.
**Acceptance criteria** [ ] Fake-clock test creates the campaign · [ ] Revoke removes the role · [ ] Cannot review own assignment
**Dependencies:** T2.6 · **Reqs:** 1.1.7, 8.3

### T3.8 — CI security pipeline · Owner: **F** (R) · Size: M
**Description:** GitHub Actions: `staticcheck`, `gosec`, `govulncheck`, CodeQL, `gitleaks`, OSV-Scanner/Dependabot, Trivy (images), detekt + Android Lint, optional MobSF on the APK, **OWASP ZAP baseline against the staging compose**, `go test -race`, OpenAPI ↔ routes contract check. Reports saved as artifacts.
**Acceptance criteria** [ ] Pipeline blocks merges on high findings · [ ] ZAP report archived · [ ] Reproducible-build check (build twice, compare)
**Dependencies:** T0.2, T3.3 · **Reqs:** 5.2.1, 5.2.2, 5.2.4, 5.3.2, 4.1.2 (gosec), 4.5.4 (contract check)

### T3.9 — Staging profile, deploy/rollback, DR drill · Owner: **F** (R) · Size: M · ⚠ reduced scope (see Re-baseline)
**Description:** Compose `staging` mirrors prod topology; deploy script refuses without a verified backup < 24 h; reversible migrations + rollback script; DR drill script (rebuild stack from backup, timed).
**Acceptance criteria** [ ] Deploy aborts when the backup is stale · [ ] Rollback restores the previous version · [ ] Drill report produced
**Dependencies:** T3.6 · **Reqs:** 5.3.1, 5.3.3, 6.2.2

### T3.10 — Security-config change approval · Owner: **C** · Size: S · ⚠ reduced scope (see Re-baseline)
**Description:** Lockout/timeout/retention settings change only via a request/approval flow (reuses T2.6); config changes emit system events and an alert.
**Acceptance criteria** [ ] Admin requests, `security_officer` approves; self-approval blocked · [ ] Change appears in the audit log and system events
**Dependencies:** T2.6, T3.2 · **Reqs:** 8.5, 2.2.1

### ✅ Checkpoint 3 (Thu Dec 3)
- [ ] All **M** rows implemented with tests; all **S** rows have evidence or are on the cut list below
- [ ] Demo stories **1–5** run end-to-end
- [ ] CI green incl. ZAP baseline
- [ ] **Study session 3** (tutor): audit chain, crypto envelope, backup/restore logic

---

## Phase 4: Verify, document, ship (Dec 1–7; report drafted from Nov 26)

### T4.1 — Security awareness, report-suspicious, spot-the-phish · Owner: **F** (R) · Size: M · ⚠ reduced scope (see Re-baseline)
**Description:** In-app lessons (phishing, password hygiene, MFA, incident reporting) + quiz, tracked completion; *Report suspicious activity* button creates an incident record; *spot the phish* exercise; any simulated phishing email only to consenting test accounts.
**Acceptance criteria** [ ] Completion stored and visible to `security_officer` · [ ] Report creates an alert/incident **Reqs:** 6.3.1, 6.3.2

### T4.2 — Self pen-test and fixes · Owner: **C + U + F** · Size: M
**Description:** OWASP WSTG/MASTG checklist against **our own stack only**: ZAP active scan, manual cases (IDOR, token replay, SQLi/XSS, upload abuse, rate-limit bypass, enumeration), APK review (MobSF). Findings → fixes → risk register.
**Acceptance criteria** [ ] Report with findings, severity, fix, and retest result · [ ] No open high findings **Reqs:** 5.2.3, 8.4, 4.1.x (retest)

### T4.3 — UI review with Impeccable · Owner: **C** · Size: M
**Description:** `critique`, native `audit`, `polish`, `harden`, `onboard` over the finished screens; accessibility pass (TalkBack, 2.0× font, contrast, touch targets); fix list handed to F.
**Acceptance criteria** [ ] Every screen checked in light/dark and large font · [ ] Audit findings resolved or logged **Reqs:** — (quality)

### T4.4 — Policies, IR, DR, compliance documents · Owner: **F draft → C review → U finalise** · Size: M
**Description:** `docs/policies/`: security policy, acceptable-use policy; incident response plan (roles, 5 stages, contacts, escalation); BCP/DR (RPO/RTO table, runbook, HA design); compliance (Ethiopia PDPP No. 1321/2024 after checking the primary text, localisation and cross-border notes); risk register; change-management and review calendar; **ASVS/MASVS checklist**; mTLS applicability note; media-disposal procedure; peer-review record.
**Acceptance criteria** [ ] Each document exists and is referenced from the matrix · [ ] Contact table and escalation consistent with T3.2
**Reqs:** 6.1.1, 6.1.3, 6.2.1, 6.2.3, 8.1, 8.2, 8.3, 8.4, 4.5.3, 3.7, 5.1.1, 5.1.2

### T4.5 — Finalise the traceability matrix and evidence · Owner: **C + U** · Size: S
**Description:** Fill every row of `SPEC.md` Appendix A with the test name, screenshot, log, or document path. Save evidence under `docs/evidence/<req-id>/`.
**Acceptance criteria** [ ] No empty evidence cell · [ ] Each M row names ≥ 1 passing test

### T4.6 — Report · Owner: **U with C** · Size: L (U writes, C edits)
**Description:** Chapters mirror the spec (`SPEC.md` §1 outline); code excerpts and evidence from T4.5; threat model; limitations and future work (offline mode, SIEM, hardware MFA).

### T4.7 — Release, clean-checkout test, submit · Owner: **U** · Size: S
**Description:** Release-signed APK (keystore **never** committed), clean-clone run of all demo stories, final checklist from `SPEC.md` §8, submission package (APK, report, repo link).

### ✅ Freeze Dec 4 → buffer Dec 5–7
- [ ] All `SPEC.md` §8 success criteria checked · [ ] Only bug fixes after freeze

---

## Cut line (if behind schedule)

Check at **Checkpoint 1 (Nov 25)** and **Checkpoint 2 (Nov 30)**. Drop in this order; each remains documented as future work in the report:

1. 6.3.2 *spot-the-phish* exercise (keep the lessons)
2. 4.5.3 mTLS (keep the written justification)
3. 6.2.3 redundancy (documentation only, already planned)
4. 2.4.3 in-app security overview (keep Grafana dashboards)
5. 4.1.4 attachments (keep validation tests for any other input)
6. 1.1.7 access-review screen (keep the job + doc)
7. 3.3 Loki/Grafana (keep structured logs + DB audit as the source)

**Never cut:** audit chain, tokens/rotation, RBAC + SoD, MFA, lockout/rate limit, backup + tested restore, CI scans. These carry the six demo stories.

## Definition of done (every task)

- [ ] Acceptance criteria met; verification steps run and output kept
- [ ] Tests added/updated and passing; linters clean
- [ ] No secrets, tokens, or personal data in code, logs, fixtures, or prompts
- [ ] Requirement IDs in the commit message and the matrix row updated
- [ ] *R* tasks: Claude review done and findings resolved
- [ ] Evidence saved in `docs/evidence/<req-id>/`

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| 45 Must items in ~2 weeks, solo | **Very high** | Vertical slices; cut line above; security-critical code written by C, bulk by F in parallel |
| Phone ↔ API over HTTPS fails on Windows/WSL | High | Early spike T0.3; `adb reverse` avoids LAN; fallback: LAN with dev CA installed on the phone |
| Flash model writes insecure or wrong crypto/auth code | High | C owns crypto/tokens/audit/RBAC; mandatory *R* gates; negative tests per control |
| Android build errors I cannot reproduce (no Android SDK in my sandbox; Go 1.27 and PostgreSQL 18 **do** run there, so backend and DB code is tested before you get it) | Med | You paste the Gradle error; tasks stay small so fixes are quick; pin versions in T0.2 |
| Free-tier rate limits on Gemini/DeepSeek | Med | Switch model; keep task briefs small; commit often |
| `go test -race` unavailable on Windows | Low | Run in CI and in a Linux container |
| hCaptcha/HIBP external calls fail offline | Low | Test keys in dev; offline top-N password list fallback |
| Loki/MinIO/ZAP configuration time sink | Med | S-tier, on the cut list; budget 1 day each |
| Data-localisation concern for offsite backup | Low | Keep copies local/encrypted; document the analysis in 8.1 |
| Keystore/biometric behaviour differs by device | Low | Tested on your real phone; fallback to password always present |

## Open questions

1. **Report format/template** (page count, language): share when known.
2. **Peer review:** can a classmate review one PR? (turns 5.1.2 from D into a real review)
3. **Cloud allowed?** Assumed none.
4. **Instructor updates** to the assignment: share and I will update the spec and this plan.
