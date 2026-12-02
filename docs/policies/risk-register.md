# Serein Security Risk Register

* **Version:** `1.0`
* **Last Reviewed:** 2026-12-02
* **Owner:** Security Officer
* **Spec Coverage:** 8.4

| ID | Threat / Risk | Asset Affected | Likelihood | Impact | Inherent Risk | Mitigating Controls Implemented | Residual Risk | Status |
| --- | --- | --- | :---: | :---: | :---: | --- | :---: | --- |
| **R-01** | Credential stuffing & brute-force login | User accounts | High | High | Critical | Argon2id (`46 MiB`), per-account (5) & per-IP (20) atomic SQL throttling with escalating lockout up to 24h, HIBP k-anonymity + offline breach check, uniform errors + `DummyVerify`. | Low | Mitigated (`T1.6`, `T1.7`) |
| **R-02** | Stolen refresh token replay / session hijacking | Active sessions | Medium | High | High | Short-lived EdDSA JWT (10m), opaque hashed refresh tokens with single-use rotation, `FOR UPDATE` race lock, automatic family revocation + critical alert on reuse, Keystore AES-GCM on Android. | Low | Mitigated (`T1.8`, `T1.9`) |
| **R-03** | Insider privilege escalation / self-approval | Privileged roles & settings | Medium | Critical | Critical | 3-layer Separation of Duties (Go service + `rcr_separation_of_duties` CHECK + `rcr_guard`/`ra_guard` DB triggers), immediate session reset on role change, `admin` barred from audit log. | Low | Mitigated (`T2.1`, `T2.6`, `T3.10`) |
| **R-04** | Audit log tampering to hide compromise | `audit_events` | Low | Critical | High | `serein_app` has INSERT/SELECT only (no UPDATE/DELETE), DB trigger blocks mutations, SHA-256 hash chain + daily checkpoints, `GET /v1/audit/verify` raises `audit_chain_broken` alert. | Low | Mitigated (`T1.3`, `T3.1`) |
| **R-05** | Cross-user data exposure (IDOR) | Tasks & attachments | Medium | High | High | Every query scoped `WHERE owner_id = $user_id`, returns uniform `404 not_found` even to `admin`, negative IDOR integration tests in CI. | Low | Mitigated (`T2.2`) |
| **R-06** | Malicious file upload (RCE / XSS / DoS) | Upload storage & clients | Medium | High | High | Strict allow-list (`.png`/`.jpg`/`.pdf`/`.txt`), 2 MiB cap, magic-byte sniffing, double-extension/polyglot rejection, `os.OpenRoot` CSPRNG filenames, `Content-Disposition: attachment` + `nosniff`. | Low | Mitigated (`T3.4`) |
| **R-07** | Account takeover of privileged operator | Admin / Officer / Auditor | Medium | Critical | Critical | Mandatory TOTP MFA with ±1 step monotonic replay protection, encrypted secrets (AAD-bound to `user_id`), privileged roles blocked from disabling MFA. | Low | Mitigated (`T2.4`) |
| **R-08** | Ransomware / total database loss | PostgreSQL data | Low | Critical | High | Encrypted full backups separated from runtime role, immutable secondary copy, tested restore drill with `audit_verify()` and measured RTO. | Low | In Progress (`T3.6`) |
| **R-09** | Hard-coded secrets leaked to Git | Keys & DB passwords | Medium | Critical | High | Fail-closed env-only config (`Secret` redacts in logs), `.gitignore` excludes `.env`/keystores, Gitleaks enforced in GitHub Actions on every push/PR. | Low | Mitigated (`T0.2`, `T1.2`) |
| **R-10** | Memory-exhaustion DoS via concurrent Argon2id | API availability | Medium | Medium | Medium | Bounded concurrency semaphore (`maxConcurrent`) in `PasswordHasher` with `ctx` cancellation + panic-safe release, 64 KiB default request body limit. | Low | Mitigated (`T1.4`, `T1.6`) |
