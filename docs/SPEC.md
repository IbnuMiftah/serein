# Spec: Serein — a hardened, role-based task manager

> **Status:** DRAFT v0.3 · 2026-11-19 · Phase 1 (Specify) of spec → plan → tasks → implement.
> **Gate:** nothing is built until you approve this file. Changes after approval are made *here first*.
> **Deadline:** 2026-12-07 (Computer System Security, Project One, Software Engineering, Addis Ababa Science and Technology University). **Team:** solo.
> **Title:** **Serein** (chosen by the user). The assignment requires a title no other student uses; if a classmate also picks "Serein", add a suffix.
>
> **v0.3 (2026-11-19): schedule corrected.** Earlier drafts were dated from Nov 7 by mistake. Real time left: **15 days to the Dec 4 freeze, 18 to the Dec 7 deadline.** See `PLAN.md` → *Re-baseline*.
>
> **v0.2 changes:** title set (first Jarvis, now **Serein**) · demo format deferred · hCaptcha confirmed · section 7 confirmed not missing · Android phone confirmed (no emulator) · Docker made *recommended, not required* (assumption 4).

---

## 0. Assumptions I'm making (correct me now or I proceed with these)

1. **Deliverables:** an installable **APK**, a written **report**, and a **demo**. The demo format is **deferred by the user**; the six demo stories below stay scripted so any format works later.
2. **Client:** native Android, **Kotlin + Jetpack Compose + Material 3**, online-only (no offline sync; tasks live on the server).
3. **Server:** **Go** REST/JSON API + **PostgreSQL**. Single tenant.
4. **Everything runs locally; no paid cloud.** Docker Compose (dev / staging profiles) is the **recommended** way to run PostgreSQL, Mailpit, Loki/Grafana and MinIO, but it is **not required for M-tier work**: Postgres, Mailpit and a TLS proxy also run as plain native programs. The user has no Docker yet; decision pending (see Open questions). "Production" topology is *documented*; staging is the closest runnable stand-in.
5. **TLS everywhere**, including dev (local CA, e.g. mkcert, in front of the API) so the emulator/device uses HTTPS and the app can pin.
6. **Email** goes to **Mailpit** (local SMTP sink) in dev. SMS is out of scope: the spec says "email **or** mobile phone".
7. **CAPTCHA:** the spec says "e.g. reCAPTCHA v3". **hCaptcha** is confirmed (has an Android SDK, free tier, documented test keys). Same server-side verification pattern.
8. **MFA:** **TOTP** + one-time backup codes. **Biometrics** (`BiometricPrompt`, Keystore-bound key) is used for app unlock / step-up, with the account password as the fallback. It is not a standalone server-side login factor.
9. **Roles:** `member`, `admin`, `security_officer`, `auditor` (Appendix B).
10. **Scope tiers** (because only about two weeks of build time remain, solo): **M** = must (code + automated test + shown in demo/report); **S** = should (script/config/pipeline with evidence); **D** = document-led (design/procedure written up, with a small in-app feature where cheap). Every one of the 85 spec lines is mapped in Appendix A. Nothing is silently dropped.
11. **Legal context:** project is run from Ethiopia, so Ethiopia's Personal Data Protection Proclamation No. 1321/2024 is treated as the primary applicable law. I will verify the primary text before the compliance document relies on it.
12. **Test device:** a physical Android phone (no emulator). The dev loop uses USB debugging with `adb reverse`, so the phone reaches the API on the PC over HTTPS without Wi-Fi/LAN certificate trouble. Biometric and Keystore behaviour is therefore tested on real hardware.
13. **Versions are not pinned here.** Go, Kotlin, AGP, Compose BOM, Postgres and library versions are resolved at scaffold time from official docs (`source-driven-development`), not from memory.

---

## 1. Objective

**What:** a personal task manager (lists, due dates, notes, attachments) whose real purpose is to demonstrate every control in the course's *Security Features Specification*: access control, audit trails, backups, application/data security, secure development, incident response, and governance.

**Who:** (a) the *instructor/examiner*, who needs to see each control working and traceable to the spec; (b) *end users* (members) who want a simple, calm to-do app; (c) *operators* (admin, security officer, auditor) who run the system.

**Success looks like:** the examiner can pick any line of the spec, find its row in Appendix A, and see (1) where it is implemented and (2) evidence that it works.

### Demo: six security stories (these drive priorities)

| # | Story | Controls shown |
|---|---|---|
| 1 | Brute-force a login → account locks, rate limit trips, alert fires | 1.3.3, 1.3.6, 2.5.1 |
| 2 | Replay a stolen refresh token → whole token family revoked, alert raised | 1.4.3, 1.4.4, 2.5.1 |
| 3 | Admin tries to approve their own privilege request → blocked and logged | 1.1.4, 1.1.5, 1.1.6 |
| 4 | Edit an audit row directly in the DB → integrity check fails | 2.3.2, 2.3.3 |
| 5 | Wipe the database → restore from encrypted, immutable backup; chain verifies; RTO measured | 3.x, 6.2.2 |
| 6 | Send injection/XSS/oversized/upload payloads → generic errors, nothing leaks | 4.1.x, 4.2.x, 4.3.1 |

### Report (outline, mirrors the spec)
1 Introduction & threat model · 2 Architecture · 3–10 one chapter per spec section (design, code excerpts, test evidence) · 11 Traceability matrix (Appendix A, finalised) · 12 Pen-test results & risk register · 13 Limitations & future work.

---

## 2. Tech stack (versions resolved at scaffold)

| Layer | Choice | Why |
|---|---|---|
| Android app | Kotlin, Jetpack Compose, Material 3, Navigation Compose, Hilt, kotlinx.serialization, OkHttp/Retrofit (cert pinning), `androidx.biometric`, Android Keystore (+ Tink AEAD *or* direct AES-GCM) | Native Material 3 per `DESIGN.md`; Keystore-backed secrets |
| API | Go, stdlib `net/http` (1.22+ pattern routing) + small middleware chain | Few dependencies = smaller attack surface and easier to study |
| DB access | `pgx` (parameterized only) + SQL migrations (`goose` or `golang-migrate`, chosen in PLAN) | No ORM string-building |
| Crypto | `golang.org/x/crypto/argon2` (Argon2id), stdlib `crypto/aes` + GCM, `crypto/ed25519` or ES256 for JWT, TOTP via a vetted lib (e.g. `pquerna/otp`) | **Never hand-roll primitives** |
| Database | PostgreSQL | INSERT-only audit role, triggers, row-level constraints |
| Email | SMTP → Mailpit (dev/staging) | No real mail needed |
| CAPTCHA | hCaptcha (server-side verify) | See assumption 7 |
| Logs | JSON to stdout → Loki + Grafana | Central logging, dashboards (S) |
| Backups | `pg_dump` (full) + WAL archiving (incremental) → `restic`/`age`-encrypted repo → MinIO with **object lock** + second local copy | 3-2-1 with an immutable copy |
| CI | GitHub Actions: `gosec`, `staticcheck`, `govulncheck`, CodeQL, `gitleaks`, Trivy, OSV-Scanner, detekt, Android Lint, OWASP ZAP baseline | SAST/DAST/deps/secrets |

---

## 3. Commands (proposed; confirmed when scaffolded)

```
# Backend
cd backend
go build ./...
go test ./... -race -count=1 -cover
go vet ./... && staticcheck ./... && gosec ./...
govulncheck ./...

# Stack (Docker recommended; native fallback documented in PLAN)
docker compose -f ops/compose.yml --profile dev up -d        # api + postgres + mailpit + tls proxy
docker compose -f ops/compose.yml --profile staging up -d    # + loki/grafana/minio/backup agent
ops/backup/run-backup.sh && ops/backup/verify-restore.sh     # S-tier backup + restore test

# Android
cd android
./gradlew assembleDebug testDebugUnitTest lintDebug detekt
./gradlew connectedDebugAndroidTest                           # needs emulator/device
```

## 4. Project structure

```
serein/
├─ backend/                 Go API
│  ├─ cmd/api/              main, wiring, graceful shutdown (logs startup/shutdown)
│  ├─ internal/
│  │  ├─ auth/ mfa/ rbac/ audit/ tasks/ users/ alerts/ backup/ jobs/
│  │  ├─ httpx/             middleware: authn, authz, ratelimit, headers, redact, recover
│  │  ├─ crypto/            AEAD envelope, hashing wrappers (thin, vetted libs only)
│  │  └─ config/            env-based, fail-closed defaults
│  ├─ migrations/           SQL
│  └─ openapi.yaml          documented endpoints (4.5.4)
├─ android/                 Compose app (feature-sliced: auth, tasks, account, admin, audit)
├─ ops/                     compose.yml (dev/staging), backup/, monitoring/, tls/, mask/
├─ docs/                    SPEC.md DESIGN.md PRODUCT.md PLAN.md AGENTS.md  policies/  report/
└─ .github/workflows/       CI gates
```

## 5. Code style (one real snippet beats three paragraphs)

```go
// ctx first, errors wrapped with %w, generic outward errors, no secrets in logs.
func (s *Service) Login(ctx context.Context, in LoginInput) (Session, error) {
	if err := in.Validate(); err != nil {
		return Session{}, ErrInvalidInput
	}
	u, err := s.users.ByEmail(ctx, strings.ToLower(in.Email)) // SQL: WHERE email = $1
	if err != nil {
		s.hasher.DummyVerify(in.Password) // equalise timing for unknown emails
		return Session{}, ErrInvalidCredentials // never reveal which part failed
	}
	if s.lockout.IsLocked(ctx, u.ID) {
		s.audit.Record(ctx, audit.LoginBlocked(u.ID, clientIP(ctx)))
		return Session{}, ErrInvalidCredentials
	}
	// ... verify, MFA branch, rotate token family, audit
}
```

```kotlin
// UI reads ONLY theme roles (no raw hex, no hand-picked sp). State flows down, events flow up.
@Composable
fun TaskRow(task: Task, onToggle: (Boolean) -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier.heightIn(min = 48.dp).padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TaskCheckbox(checked = task.done, onCheckedChange = onToggle)
        Text(task.title, style = MaterialTheme.typography.bodyLarge,
             color = MaterialTheme.colorScheme.onSurface)
    }
}
```

Conventions: Go `gofmt` + `staticcheck` clean; Kotlin `detekt` clean; commits `type(scope): subject [req-id]` (e.g. `feat(auth): argon2id hashing [1.3.2]`); one branch per slice.

## 6. Testing strategy

| Level | Tooling | Rule |
|---|---|---|
| Unit | Go table-driven tests, fake clock injected for timeouts/lockout; Kotlin JUnit for validators/ViewModels | every M row has ≥1 named test |
| Integration | Go tests against a real PostgreSQL (compose), incl. migrations and INSERT-only audit role | no DB mocks for security logic |
| Negative/security | one *attack-shaped* test per control (replay token, self-approve, tamper log, oversized body, polyglot upload) | these double as demo scripts |
| Fuzz | `go test -fuzz` on validators and parsers | |
| UI | Compose UI tests for auth + task flows; instrumented tests for Keystore/biometric where a device exists | |
| Contract | `openapi.yaml` ↔ registered routes checked in CI | 4.5.4 |
| DAST | OWASP ZAP baseline against staging | S |
| Coverage | ≥80% on `auth`, `rbac`, `audit`, `crypto`, `mfa` | |

## 7. Boundaries

- **Always:** run tests and linters before committing · validate on the server · parameterized SQL only · log security-relevant events · cite the requirement ID in commits · update this spec before changing scope · check official docs before using a library API.
- **Ask first:** adding a dependency · schema migrations · changing token lifetimes or crypto parameters · touching audit-chain code · CI changes · sending any data to a third party (hCaptcha, HIBP).
- **Never:** commit secrets, keystores or `.env` · hand-roll crypto primitives · disable TLS verification or allow cleartext "temporarily" · store or log tokens/passwords in plaintext · delete or weaken a failing test · paste real personal data or secrets into AI tools · copy Cultured Code's logo, icons, screenshots or wording · scan or attack anything except our own stack.

## 8. Success criteria

- [ ] All **M** rows in Appendix A have passing automated tests, listed by ID.
- [ ] All **S** rows have an evidence artifact (log, screenshot, CI run, or report) linked in the matrix.
- [ ] All **D** rows have a written document or procedure in `docs/`.
- [ ] The six demo stories run end-to-end from a clean checkout in under 10 minutes.
- [ ] `./gradlew assembleDebug` produces an APK that installs and talks to the staging stack over pinned TLS.
- [ ] CI is green: no high/critical findings from `govulncheck`, `gosec`, Trivy; ZAP baseline has no high alerts (or each is in the risk register).
- [ ] No plaintext password, token, TOTP secret or backup code appears in any log or DB dump (checked by script).
- [ ] The report's chapters match the spec's sections and reference this matrix.

### Phasing preview (re-baselined 2026-11-19; detailed in PLAN.md)

| Window | Focus |
|---|---|
| Nov 19–21 | Scaffold (repo, compose, Android project), theme, phone→HTTPS app check · DB schema, crypto, audit core |
| Nov 22–25 | Registration, verification, passwords, login, lockout, tokens + Android auth screens · **Checkpoint 1 Nov 25** |
| Nov 25–30 | RBAC + approval workflow, MFA, tasks, recovery, biometrics, admin containment · **Checkpoint 2 Nov 30** |
| Nov 30–Dec 3 | Audit viewer, alerts, backup + restore test, CI scans, pen test and fixes; report written alongside |
| **Dec 4** | **Feature freeze** |
| Dec 5–7 | Final APK, clean-checkout run, report, submit |


---

## Appendix A — Traceability matrix

Every line of *Project One → Security Features Specification* appears here. **Tier:** M = must · S = should · D = document-led. **Layer:** API (Go) · APP (Android) · DB · OPS (compose/scripts) · CI · JOB (scheduled) · DOC.


### 1.1 Role-Based Access Control (RBAC)

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 1.1.1 | Define roles from job responsibilities and hierarchy | M | DB·API | Roles `member`, `admin`, `security_officer`, `auditor`; hierarchy and duties in Appendix B; seeded by migration | Role matrix + seed migration |
| 1.1.2 | Least-privilege permissions per role | M | API | Permission strings per route; deny-by-default authz middleware (see 4.5.1) | Table-driven test: every route × every role |
| 1.1.3 | Assign, modify and revoke roles | M | API·APP | `role_assignments` with `granted_at/revoked_at`; admin screens; every change audited | Integration tests; screenshots |
| 1.1.4 | Dynamic role-change requests with a documented approval workflow | M | API·APP·DOC | `role_change_requests` state machine: pending → approved/rejected/expired → applied; written workflow | State diagram in report; tests |
| 1.1.5 | Separation of duties: nobody requests and approves a privileged change | M | API·DB | Approver ∉ {requester, target}; enforced in service **and** by DB CHECK/trigger | Negative test: self-approval → 403 + audit row (demo story 3) |
| 1.1.6 | Audit trail for all role assignments and changes | M | API | Every request/decision/grant/revoke written to the hash-chained audit log (2.3.2) | Audit query shows full chain of a role change |
| 1.1.7 | Periodic (e.g. quarterly) review of role assignments | S | API·APP·JOB | `access_reviews` campaign created by scheduled job; flags assignments >90 days old or unused; reviewer certifies/revokes (cannot review own). *Re-baselined (cut 6): job + API + doc, no screen* | Job test with fake clock; screenshot |

### 1.2 Identification and Registration

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 1.2.1 | Secure registration form collecting only necessary data | M | APP·API | Email, display name, password only; server-side validation; data-minimisation note | Tests; form screenshot |
| 1.2.2 | Email or phone verification before activation | M | API·OPS | 6-digit OTP (stored hashed, 10 min expiry, attempt-limited) via SMTP/Mailpit; account stays `pending` until verified | E2E test; Mailpit screenshot |
| 1.2.3 | CAPTCHA against automated fake accounts | M | APP·API | hCaptcha token verified server-side on register and reset-request; replay rejected | Test with test keys; replay test |
| 1.2.4 | Secure profile update and management | M | APP·API | Name edit; email change needs re-auth + verification of the new address; all changes audited | Tests |
| 1.2.5 | Biometric authentication with secure fallback | M | APP | `BiometricPrompt` bound to a Keystore key (CryptoObject) for app unlock/step-up; fallback = account password | Instrumented test or recorded demo |
| 1.2.6 | Secure account recovery with identity verification before reset | M | API·APP | Single-use emailed token (hashed, 15 min) + MFA challenge if enrolled; generic responses (no enumeration); success revokes all sessions | Tests incl. enumeration timing |

### 1.3 Password Authentication

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 1.3.1 | Password policy: length ≥12, complexity, breached/common-password check, user guidance | M | API·APP | ≥12 chars (max 128); reject breached via HIBP k-anonymity range API with offline top-N fallback; reject if it contains email/name; live strength guidance in the app | Unit tests; known-breached sample rejected |
| 1.3.2 | Salted modern hashing (Argon2id/bcrypt/scrypt); never plaintext | M | API | Argon2id, random per-user salt, parameters documented (≥ OWASP minimums), optional pepper from secret store, rehash-on-login when parameters change | Unit tests; DB-dump inspection |
| 1.3.3 | Account lockout after N failed attempts, with duration and unlock procedure | M | API | 5 failures → 15-min lock (escalating on repeats); unlock by timeout or emailed link; uniform error messages | Test + demo story 1 |
| 1.3.4 | HTTPS/TLS for auth traffic; no passwords in URLs or logs | M | OPS·API·APP | TLS only; `network_security_config` blocks cleartext; passwords only in POST bodies; log-redaction middleware | TLS scan; script greps logs for secrets |
| 1.3.5 | Secure password change and reset with identity verification | M | API·APP | Change needs current password (+MFA step-up); reset per 1.2.6; both revoke other sessions | Tests |
| 1.3.6 | Rate limiting on login and password-reset endpoints | M | API | Token buckets per IP and per account; `429` + `Retry-After` | Tests; ZAP; demo story 1 |

### 1.4 Token-Based Authentication and Session Management

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 1.4.1 | Token-based authentication (JWT or opaque) | M | API | Short-lived signed JWT access token (`sid`, `jti`) + opaque refresh token | Tests |
| 1.4.2 | Secure token storage (HttpOnly/Secure cookies; avoid localStorage) | M | APP | Android equivalent: access token in memory only; refresh token encrypted with a Keystore key; `allowBackup=false`; never logged. (Cookies are a web concept — rationale documented.) | Code review; MobSF |
| 1.4.3 | Short expiry; refresh tokens with rotation | M | API | Access ≈10 min; refresh rotates on every use; reuse of a rotated token revokes the whole family | Replay test (demo story 2) |
| 1.4.4 | Token revocation and secure logout | M | API·APP | `sessions` table; logout revokes family; admin/security_officer can revoke all sessions of a user | Tests |
| 1.4.5 | Session timeout and idle timeout | M | API·APP | Idle 15 min → app lock (biometric/password); server idle + absolute limits enforced from `last_seen` | Fake-clock tests |
| 1.4.6 | Protect against session fixation and CSRF | M | API | New token family on login and on privilege change; CSRF not applicable to bearer-token API with no cookie auth — rejected if cookies sent; CORS closed; rationale in report | Design note + test |

### 1.5 Multi-Factor Authentication (MFA)

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 1.5.1 | Username/password as first factor | M | API | Login returns an MFA challenge when a second factor is enrolled | Tests |
| 1.5.2 | At least one additional factor (TOTP, push, hardware token, biometrics) | M | API·APP | TOTP (RFC 6238); secret encrypted at rest; replay protection; **mandatory** for admin, security_officer, auditor | RFC test vectors |
| 1.5.3 | Secure MFA enrollment, backup codes, recovery | M | API·APP | QR + manual key, confirm with a code before enabling; 10 one-time backup codes (hashed); lost device → backup code or admin-assisted reset under SoD approval | Tests; FLAG_SECURE on screens |

### 2.1 User Activity Logging

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 2.1.1 | Log username, timestamp, IP address and action | M | API | `audit_events(ts, actor, ip, user_agent, action, resource, outcome, correlation_id, details_enc)` | Tests |
| 2.1.2 | Log authentication events, authorization decisions, data changes | M | API | Authn/authz middleware records allow/deny; repositories record create/update/delete (no secrets) | Tests |
| 2.1.3 | Log access to sensitive resources and administrative actions | M | API | Admin and classified-resource routes always audited | Tests |

### 2.2 System Event Logging

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 2.2.1 | Log startup, shutdown, config changes, service failures, security alerts | S | API·OPS | Separate `system_events` stream: lifecycle hooks, config-hash change detection, health failures, alert emissions | Log samples |

### 2.3 Log Protection and Integrity

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 2.3.1 | Encrypt stored logs | M | API·DB | AES-256-GCM on the `details` field with envelope (key id + wrapped DEK); log volume encryption documented | Test decrypts; DB dump shows ciphertext |
| 2.3.2 | Tamper-evident logging (append-only, hashing, or write-once) | M | API·DB | Hash chain (`prev_hash`, `hash`); app DB role has INSERT only; triggers block UPDATE/DELETE; `/audit/verify`; daily checkpoint exported | Demo story 4 |
| 2.3.3 | Restrict log access to authorized personnel | M | API | Only `security_officer` and `auditor` read; `admin` cannot; log reads are themselves logged | Authz tests |

### 2.4 Centralized Logging and Monitoring

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 2.4.1 | Aggregate logs in a centralized system (e.g. SIEM) | D | OPS·DOC | *Re-baselined (cut 4):* structured JSON logs + DB audit and system events are the source of truth; Loki/Grafana and a commercial SIEM are a documented design (Loki only as a stretch) | Design section + log samples |
| 2.4.2 | Define log retention policies | S | OPS·DOC | Policy table (audit 12 months, system 90 days, debug 14 days) + retention job (Loki config only if Loki is built) | Config + policy doc |
| 2.4.3 | Monitor dashboards for security trends | D | DOC·API | *Re-baselined (cut 4):* dashboards designed in the report; counts available from `/v1/security/overview`; no live Grafana or in-app screen | Design section + API output |

### 2.5 Alerting Mechanisms

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 2.5.1 | Alerts for critical events and anomalies | S | API | Rules: repeated failed logins, refresh-token reuse, privilege escalation, chain-verify failure, config change, bulk data access → `alerts` table | One test per rule |
| 2.5.2 | Route alerts to responsible teams with escalation procedures | S | API·APP | Alert → `security_officer` (email + in-app); unacknowledged after 15 min escalates to `admin` | Fake-clock test |

### 3 Data Backups

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 3.1 | Scheduled full + incremental backups per RPO/RTO | S | OPS | `pg_dump` full backups + restic snapshots (incremental, deduplicated); targets RPO ≤15 min, RTO ≤1 h. *Re-baselined (cut 7): WAL archiving is documented design only* | Job logs |
| 3.2 | Encrypt backups at rest and in transit | S | OPS | Encrypted repository (restic/age); TLS to object store | Restore fails without key |
| 3.3 | Offsite and immutable copies; 3-2-1 rule | S | OPS | Live DB + encrypted local repo on a separate disk + MinIO bucket with object lock (stands in for offsite); *offsite location must respect data-localisation rules (see 8.1)*. *Re-baselined (cut 7): partial; second local copy built, MinIO object lock and a true off-site copy are documented design / stretch* | Delete attempt denied (screenshot) |
| 3.4 | Restrict backup access to authorized administrators | S | OPS | Separate backup credentials and least-privilege DB role; keys kept out of the app environment | Config + doc |
| 3.5 | Periodically test restoration | S | OPS·CI | Scripted restore into a scratch DB with integrity checks (row counts, audit-chain verify); timing recorded | Restore report (demo story 5) |
| 3.6 | Audit-log all backup and restore operations | S | OPS·API | Scripts emit `system_events` for backup/restore start, success, failure | Log lines |
| 3.7 | Securely wipe or destroy backup media at end of life | D | DOC·OPS | Disposal procedure + **crypto-shredding** (destroy repository key) demo script | Doc + script output |

### 4.1 Input Validation and Output Encoding

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 4.1.1 | Validate all input on the server | M | API | Central validators, strict JSON decoding (reject unknown fields), size limits | Tests + fuzz |
| 4.1.2 | Parameterized queries against SQL injection | M | API | `pgx` with `$n` placeholders only; `gosec` G201/G202 enforced | gosec + injection tests (ZAP) |
| 4.1.3 | Output encoding against XSS | M | API·APP | JSON + `nosniff`; Compose `Text` is not HTML; no WebView; email templates use auto-escaping `html/template` | Payload tests |
| 4.1.4 | Allow-lists for file uploads (type, size, content) | D | API·DOC | Task attachments: png/jpg/pdf/txt, ≤2 MB, magic-byte sniffing, random names, stored outside any public path. *Re-baselined (cut 5):* validation design documented; built (API + tests, no UI) only if time remains | Design + tests if built |

### 4.2 Secure Error Handling

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 4.2.1 | Generic error messages; no stack traces, DB errors or paths | M | API | Error envelope `{code, message, correlation_id}`; panic-recovery middleware | Tests; demo story 6 |
| 4.2.2 | Log detailed errors internally | M | API | Full error + stack in system log keyed by correlation id | Log sample |

### 4.3 Security Headers

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 4.3.1 | HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy | M | API | All five set on every response (CSP `default-src 'none'; frame-ancestors 'none'`), `Cache-Control: no-store` on auth responses | Header test + ZAP |

### 4.4 Data Protection

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 4.4.1 | Encrypt sensitive data at rest and in transit (TLS 1.2+, prefer 1.3) | M | API·OPS | TLS 1.3 preferred, 1.2 minimum; field-level AES-GCM for TOTP secrets and other restricted fields; disk encryption documented | TLS scan; DB-dump check |
| 4.4.2 | Classify data (public/internal/confidential/restricted) and apply controls | S | DOC·API | Classification table mapped to columns and controls; enforced via a column registry | Table in report |
| 4.4.3 | Mask or pseudonymise personal data in non-production | S | OPS | Masking script builds the staging seed from synthetic/pseudonymised data | Script output |
| 4.4.4 | Data retention and secure deletion policies | S | API·OPS·DOC | Retention jobs (soft-deleted tasks, unverified accounts, expired sessions); account deletion erases PII and crypto-shreds the user's key | Tests + policy |

### 4.5 API and Endpoint Security

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 4.5.1 | Authenticate and authorize every API request | M | API | Router wrapper requires every route to declare a permission; unauthenticated by default is impossible | Test enumerates all routes |
| 4.5.2 | Rate limiting and input size limits | M | API | Global + per-route limits, `MaxBytesReader`, server timeouts | Tests |
| 4.5.3 | mTLS for service-to-service where appropriate | D | OPS·DOC | With one API service, mTLS applies to API ↔ log shipper/backup agent; implemented in compose if time, otherwise justified as not applicable | Config or justification |
| 4.5.4 | Document and restrict exposed endpoints | M | API·DOC | `openapi.yaml` kept in sync (CI check); `/admin/*` needs role (+ optional IP allow-list); no debug/pprof in staging/prod | CI contract check |

### 5.1 Secure Coding Practices

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 5.1.1 | Follow secure coding standards (OWASP ASVS, Top 10) | M | DOC | Checklist mapping ASVS L1 (+ selected L2), Top 10, and Mobile (MASVS/Mobile Top 10) to code and tests | Appendix in report |
| 5.1.2 | Peer code reviews with a security focus | D | CI·DOC | Solo project: PR template with security checklist; self-review gate; second-model AI review recorded; classmate review if available | PR records |
| 5.1.3 | No hard-coded credentials or insecure defaults | M | CI | Secrets via env/secret files; `gitleaks` pre-commit + CI; config fails closed | gitleaks clean |

### 5.2 Security Testing

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 5.2.1 | SAST and DAST | S | CI | SAST: `gosec`, `staticcheck`, CodeQL, detekt; DAST: OWASP ZAP baseline/API scan against staging | CI reports |
| 5.2.2 | Dependency scanning for known vulnerabilities | S | CI | `govulncheck`, OSV-Scanner/Dependabot, Gradle dependency check, Trivy on images | CI reports |
| 5.2.3 | Penetration testing before major releases | S | DOC | Self-pen-test following OWASP WSTG/MASTG with ZAP + manual cases (own stack only); findings feed the risk register | Pen-test report |
| 5.2.4 | Integrate security checks into CI/CD | S | CI | GitHub Actions gates merges on the scans above | Workflow runs |

### 5.3 Secure Deployment

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 5.3.1 | Staging environment before production | S | OPS | Compose `staging` profile mirrors prod topology. *Re-baselined (cut 8): reduced* | Compose files |
| 5.3.2 | Version control and reproducible builds | S | CI | Git tags; Go module checksums, `-trimpath`; Gradle dependency verification/lockfiles; pinned image digests | Build-twice comparison |
| 5.3.3 | Rollback procedures and verified backups before deploy | S | OPS | Deploy script refuses to run without a verified backup <24 h old; reversible migrations. *Re-baselined (cut 8): rollback is a documented procedure* | Dry-run logs |

### 6.1 Incident Response Plan

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 6.1.1 | Define roles and responsibilities for incident handling | D | DOC | IR plan mapping IR roles to app roles (and to the single human operator) | IR plan |
| 6.1.2 | Procedures: detection, containment, eradication, recovery, post-incident review | D | DOC·API·APP | Runbooks + in-app incident register and **containment actions** (force logout, disable account, revoke tokens) for `security_officer` | Doc + demo |
| 6.1.3 | Maintain contact lists and escalation paths | D | DOC·API | Contact/escalation table in the plan; escalation behaviour per 2.5.2 | Doc |

### 6.2 Business Continuity and Disaster Recovery

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 6.2.1 | Define RPO and RTO for critical systems | D | DOC | Per-component table (DB, API, audit log, backups) | Doc |
| 6.2.2 | Document and test disaster-recovery procedures | S | DOC·OPS | DR runbook + timed restore drill (reuses 3.5). *Re-baselined (cut 8): reduced* | Drill report |
| 6.2.3 | Maintain redundant infrastructure where required | D | DOC | HA design documented (Postgres replica, 2× API behind a load balancer); implemented only as a stretch | Design doc |

### 6.3 Security Awareness Training

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 6.3.1 | Train users on phishing, password hygiene, MFA, incident reporting | S | APP·API | Three short static lessons + completion record; one-tap *Report suspicious activity*. *Re-baselined (cut 9): no quiz UI beyond this* | Screens |
| 6.3.2 | Periodic awareness campaigns and simulated phishing tests | D | DOC·APP | Campaign calendar in the training doc. *Re-baselined (cut 1): document only, no in-app exercise*; any simulated phishing goes only to consenting test accounts | Doc + demo |

### 8 Compliance and Governance

| ID | Requirement (assignment wording, shortened) | Tier | Layer | How we satisfy it | Evidence |
|---|---|:-:|---|---|---|
| 8.1 | Identify applicable legal and regulatory requirements | D | DOC | Ethiopia PDPP No. 1321/2024 (localisation, consent, transfers, breach duties) after checking the primary text; plus standards used (ASVS, MASVS) | Compliance doc |
| 8.2 | Maintain security and acceptable-use policies | D | DOC·APP | Policy documents; versioned policy acceptance recorded at registration | Docs + screen |
| 8.3 | Periodic security reviews and audits | D | DOC | Review calendar + checklist; uses 1.1.7 and `/audit/verify` | Doc |
| 8.4 | Track and remediate risks with a risk register | D | DOC | Likelihood × impact register with owner/status, fed by pen-test and CI findings | Register |
| 8.5 | Document change-management for security-relevant changes | D | DOC·API | Procedure + security-config changes use the same two-person approval flow as roles (reuses 1.1.4). *Re-baselined (cut 10): built only if Checkpoint 2 is met on time* | Doc + test if built |

**Totals:** 85 requirement lines — M: 45 · S: 23 · D: 17.

> Note: the assignment's numbering skips section **7** (6.3 → 8). The user confirmed nothing is missing; if the instructor shares an update, add it here.


---

## Appendix B — Roles and permissions (least privilege)

Every signed-in person can manage **their own** tasks, profile, MFA and sessions. Roles add *operator capabilities*; **nobody** (including admin) can read another user's tasks.

| Capability | member | admin | security_officer | auditor |
|---|:-:|:-:|:-:|:-:|
| Own tasks, attachments, profile, MFA, sessions | ✓ | ✓ | ✓ | ✓ |
| Read other users' tasks | ✗ | ✗ | ✗ | ✗ |
| List users and account status | ✗ | ✓ | ✓ | read-only |
| Disable / unlock account, force logout, revoke tokens | ✗ | ✓ | ✓ (containment) | ✗ |
| Request a role change (for self) | ✓ | ✓ | ✓ | ✓ |
| Request a role change on behalf of someone | ✗ | ✓ | ✗ | ✗ |
| Approve a role change | ✗ | ✓ only when a `security_officer` is the requester or target (never their own) | ✓ (never their own) | ✗ |
| Read audit log, run `/audit/verify`, export | ✗ | ✗ | ✓ | ✓ |
| View and acknowledge alerts, manage incidents | ✗ | escalated alerts only (2.5.2) | ✓ | read-only |
| Run / certify access reviews | ✗ | read-only | ✓ | read-only |
| View system health summary | ✗ | ✓ | ✓ | ✓ |
| Change security configuration (lockout, timeouts, retention) | ✗ | request | approve | ✗ |
| Run backup / restore | operator CLI only (outside the app) | | | |

**Approval rule (single invariant):** the approver must hold `roles:approve` and must be **neither the requester nor the target**. Granting or revoking any privileged role (`admin`, `security_officer`, `auditor`) is approved by a `security_officer`; if the requester or target *is* a `security_officer`, an `admin` approves instead. Requests expire after 72 h.

The invariant is enforced in code *and* by a DB constraint, tested with negative cases, and shown in demo story 3.

## Appendix C — Screen inventory (feeds Impeccable `shape`)

**Priority A** = needed for the demo and for M-tier controls. **B** = S/D-tier or if time allows.

| Area | Screens | Pri |
|---|---|:-:|
| Entry | Welcome · Sign up (with CAPTCHA) · Verify email (OTP) · Sign in · MFA challenge · Account locked · Recovery request / reset · App lock (biometric) | A |
| Tasks | Task list (All / Today / Done) · New task sheet · Task detail (notes, due date, attachments) | A |
| Account | Profile · Security hub (change password, MFA, backup codes, active sessions, biometric toggle) · Privacy & data (export, delete, policy acceptance) | A |
| Role workflow | Request a role · My requests · Pending approvals (with SoD explanation when blocked) | A |
| Oversight | Audit log viewer with integrity banner · Alerts (ack / escalation countdown) · Users (status, contain) | A |
| Extras | Access review · Incident register · Security overview · Security awareness (lessons, quiz, *spot the phish*) · Report suspicious activity | B |

## Appendix D — Data classification (draft)

| Class | Examples | Controls |
|---|---|---|
| Public | App name, policy text | none beyond integrity |
| Internal | Alert rules, system health | authenticated, role-gated |
| Confidential | Task titles/notes/attachments, email, display name | authz per owner, TLS, masked in non-prod, deleted on account erase |
| Restricted | Password hashes, TOTP secrets, backup codes, refresh tokens, audit details | field-level encryption or one-way hashing, never logged, shortest retention |

## Open questions

Resolved in v0.2: demo format (deferred) · title (**Serein**) · hCaptcha (confirmed) · section 7 (nothing missing) · test device (physical phone).

1. **Docker or native?** Docker Desktop (or Engine on Linux) is recommended but optional. Decide after we know your OS and RAM; PLAN.md will contain both paths.
2. **Report format:** any required template, page count or language? (Share it when you have it.)
3. **Cloud allowed?** Assumed none. If a free VPS/bucket is allowed, the 3-2-1 "offsite" copy becomes more realistic, but see 8.1 on data localisation.
4. **Peer review:** can a classmate review a PR or two? It would turn 5.1.2 from D into a real review.
