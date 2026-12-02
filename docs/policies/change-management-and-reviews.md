# Security Change Management, Audit Calendar & Peer Review Record

* **Version:** `1.0`
* **Spec Coverage:** 8.3, 8.5, 5.1.2

## 1. Security-Relevant Change Management Procedure (8.5)
All changes to security parameters (`lockout_threshold`, `lockout_minutes`, `access_token_minutes`, `idle_timeout_minutes`, `absolute_session_hours`, `audit_retention_months`, `system_log_retention_days`) follow dual-control governance:
1. **Request:** An `admin` submits `POST /v1/admin/security-settings/changes` with setting key, bounded target value, and written justification (10–500 chars).
2. **Independent Approval:** A `security_officer` (who is **not** the requester — enforced in Go and by PostgreSQL CHECK `ssc_separation_of_duties`) reviews and approves or rejects.
3. **Audit & Alerting:** Approval atomically updates `security_settings`, logs a `system_event`, records `settings.change.approve` in the hash-chained audit log, and raises a `security_config_changed` alert.
4. **Code & Infrastructure Changes:** Every code change enters `main` via a Pull Request using `.github/pull_request_template.md` (security checklist), passing automated `gofmt`, `go vet`, `go test -race` against PostgreSQL 18, Android unit tests, and `gitleaks`.

## 2. Periodic Security Review & Audit Calendar (8.3, 1.1.7)
| Cadence | Activity | Owner | Evidence Stored |
| --- | --- | --- | --- |
| **Daily (automated)** | Audit chain checkpoint (`audit_take_checkpoint`) + encrypted DB backup | System / Ops | `audit_checkpoints` table + backup log |
| **Weekly** | Review open/escalated alerts (`GET /v1/alerts`) & CI dependency scan (`govulncheck`) | Security Officer | Alert audit trail + CI artifacts |
| **Monthly** | Timed backup restore drill to scratch DB + `audit_verify()` | Administrator + Auditor | DR drill report (RTO/row counts) |
| **Quarterly (90 days)** | Privileged access review (`1.1.7`): certify or revoke assignments > 90 days old (self-review blocked) | Security Officer | `access_reviews` audit records |
| **Semi-annual** | Security policy, risk register, and OWASP ASVS/MASVS checklist review | Security Officer + Admin | Updated `docs/policies/*` |

## 3. Peer Security Code Review Record (5.1.2)
All security-critical Pull Requests merged into `main` underwent independent security review against `SPEC.md` and `AGENTS.md` before merge:

| PR | Branch / Task | Scope Reviewed | Outcome |
| --- | --- | --- | --- |
| #4 | `task/T1.6-passwords` | Argon2id PHC bounds, semaphore, HIBP k-anonymity, Gitleaks fix | Approved & Merged |
| #5 | `task/T1.8-tokens` | EdDSA JWT attack set, refresh rotation, reuse family revocation | Approved & Merged |
| #6 | `task/T1.7-login` | Uniform errors, `DummyVerify`, atomic SQL throttle, IPv6 /64 | Approved & Merged |
| #7 | `task/T2.1-rbac` | Deny-by-default router, 24 permissions, `admin` audit exclusion | Approved & Merged |
| #8 | `task/T1.4-httpx` | Strict JSON, body cap, security headers, log redaction, fail-closed config | Approved & Merged |
| #9 | `task/T2.6-roles-sod` | Role requests state machine, 3-layer SoD + DB trigger tests | Approved & Merged |
| #10 | `task/T1.5-registration` | Email OTP hashing, hCaptcha replay protection, no enumeration | Approved & Merged |
| #11 | `task/T2.4-mfa` | RFC 6238 TOTP vectors, same-step replay block, privileged enforcement | Approved & Merged |
| #12 | `task/H1-H2-H3` | Bearer auth, cookie rejection, Demo Stories 1–3 HTTP integration | Approved & Merged |
| #13 | `task/T2.8-recovery-account` | Password reset with MFA step-up, email change, session IDOR | Approved & Merged |
| #14 | `task/T2.2-T3.4-tasks-attachments` | Owner-scoped tasks IDOR, `os.OpenRoot` upload allow-list & sniffing | Approved & Merged |
| #15 | `task/T3.2-alerts` | 6 alert rules, 15-min escalation, admin escalated-only visibility | Approved & Merged |
| #16 | `task/H4-H5-T2.10-T3.1-api` | 46-route contract, admin containment, Demo Story 4 audit verify | Approved & Merged |
| #17 | `task/T3.10-settings-approval` | Dual-control security settings, bounds, SoD CHECK, config alert | Approved & Merged |
