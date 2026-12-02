# OWASP ASVS 4.0 / MASVS & OWASP Top 10 Compliance Checklist (Serein)

* **Version:** `1.0`
* **Spec Coverage:** 5.1.1

## 1. OWASP Top 10 (2021) Mapping
| Category | Serein Control | Verification |
| --- | --- | --- |
| **A01 Broken Access Control** | Deny-by-default `rbac.Router`, 3-layer SoD, strict `owner_id` task/session scoping returning `404`, `admin` excluded from audit log. | `TestRolePermissionMatrixEveryRouteAndRole`, `TestDemoStory3*`, `TestTasksHTTPCRUDPaginationAndIDOR` |
| **A02 Cryptographic Failures** | Argon2id (`46 MiB`), AES-256-GCM envelope (`KeyRing` with AAD), HKDF-derived keyed HMAC-SHA256, Ed25519 JWT, TLS 1.2+/1.3, Android Keystore AES-GCM. | `internal/crypto/*_test.go`, `PasswordHasher`, `TokenStoreTest` |
| **A03 Injection** | 100% parameterized `pgx/v5` queries (`$1, $2`), strict JSON decoding (`DisallowUnknownFields`), SMTP CR/LF header injection rejection. | `internal/auth`, `internal/tasks`, `TestSMTPMailerRejectsHeaderInjectionAndLogsNoOTPOnFailure` |
| **A04 Insecure Design** | Contract-first `openapi.yaml`, fail-closed config, Separation of Duties enforced in Go + DB triggers, k-anonymity breach checks. | `config_test.go`, `requests_test.go`, `settings_test.go` |
| **A05 Security Misconfiguration** | Security headers (`HSTS`, `CSP`, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `no-store`), non-root read-only Docker containers (`cap_drop: ALL`), `allowBackup="false"`. | `httpx_test.go`, `ops/compose.yml`, `AndroidManifest.xml` |
| **A06 Vulnerable & Outdated Components** | Minimal dependency set (`pgx`, `x/crypto`, `golang-jwt`), automated `govulncheck` and dependency checks in CI. | `backend/go.mod`, `.github/workflows/ci.yml` |
| **A07 Identification & Auth Failures** | 12+ rune NIST 800-63B password policy + HIBP, uniform errors + `DummyVerify`, atomic lockout + IP throttling, TOTP MFA with replay protection, refresh reuse family revocation. | `login_test.go`, `sessions_test.go`, `mfa_test.go` |
| **A08 Software & Data Integrity Failures** | Hash-chained append-only `audit_events`, signed EdDSA JWTs, upload magic-byte verification, reproducible builds. | `audit_test.go`, `jwt_test.go`, `TestAttachmentsValidationStorageAndHostileRejections` |
| **A09 Security Logging & Monitoring Failures** | Encrypted structured audit log, lifecycle `system_event` logs, secret redaction, 6 alert rules with 15-min escalation. | `audit_test.go`, `redact_test.go`, `alerts_test.go` |
| **A10 Server-Side Request Forgery (SSRF)** | Outbound HTTP strictly pinned to configured HIBP / hCaptcha base URLs with short timeouts and body caps (`1 MiB` / `64 KiB`); no user-controlled URLs fetched. | `breach_test.go`, `captcha_test.go` |

## 2. OWASP ASVS / MASVS Verification Summary
* **ASVS V2 (Authentication):** Passwords (`1.3.1`, `1.3.2`), lockout (`1.3.3`), MFA (`1.5.1`–`1.5.3`), recovery (`1.2.6`) — **Verified**.
* **ASVS V3 (Session Management):** Short-lived EdDSA JWT, rotating refresh tokens with reuse detection, idle/absolute timeouts, no cookie auth — **Verified**.
* **ASVS V4 (Access Control):** Deny-by-default route contract (`46` routes), live DB role lookup, SoD — **Verified**.
* **ASVS V5 / V12 (Validation & Files):** Strict JSON, body caps, upload allow-list + magic-byte sniffing + `os.OpenRoot` — **Verified**.
* **ASVS V7 (Errors & Logging):** Generic envelopes, correlation IDs, log redaction, tamper-evident hash chain — **Verified**.
* **MASVS-STORAGE & MASVS-NETWORK:** `allowBackup="false"`, `cleartextTrafficPermitted="false"`, Keystore AES-256-GCM refresh token storage, memory-only access token, TLS `MODERN_TLS`, single-flight refresh, `FLAG_SECURE` on MFA screens — **Verified (Wave 1 complete; Wave 2 MFA/biometrics next)**.
