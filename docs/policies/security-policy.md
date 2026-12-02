# Information Security & Acceptable Use Policy (Serein)

* **Version:** `2026-11-v1`
* **Effective Date:** 2026-12-01
* **Owner:** Security Officer
* **Review Cycle:** Semi-annual (every 6 months) or after any P1/P2 security incident
* **Spec Coverage:** 8.2, 4.4.2, 1.1.1, 1.3.1

## 1. Purpose and Scope
This policy governs all users, operators, developers, and infrastructure supporting the **Serein** task-management platform (Go/PostgreSQL API and Kotlin/Compose Android client). Users must explicitly accept the active policy version (`2026-11-v1`) during registration; acceptance timestamps and source IP addresses are recorded in `policy_acceptances`.

## 2. Data Classification & Handling (4.4.2)
| Class | Examples | Required Controls |
| --- | --- | --- |
| **Public** | Application name, policy text, `/healthz` status | Integrity via TLS and version control. |
| **Internal** | Alert rules, system health metrics, role definitions | Authenticated access, role-gated endpoints. |
| **Confidential** | Task titles/notes/attachments, user emails, display names | Strict owner-only authorization (even `admin` denied), TLS 1.2+/1.3 in transit, pseudonymized/masked in non-production environments, deleted on account erasure. |
| **Restricted** | Argon2id password hashes, TOTP secrets, backup codes, refresh-token digests, audit event details, encryption keys | AES-256-GCM envelope encryption or keyed HMAC-SHA256/Argon2id hashing, never logged or returned after creation, shortest operational retention. |

## 3. Access Control & Authentication Policy
1. **Least Privilege:** Every user starts with `member`. Elevated roles (`admin`, `security_officer`, `auditor`) require a documented request and independent approval (Separation of Duties: requester != target != approver).
2. **Passwords:** Minimum 12 Unicode code points (max 128), screened against breached password lists (HIBP k-anonymity + embedded offline list), no arbitrary symbol-composition rules (NIST SP 800-63B). Stored exclusively with salted Argon2id.
3. **MFA:** Mandatory TOTP MFA for all privileged roles (`admin`, `security_officer`, `auditor`); strongly recommended for `member`. Privileged users cannot disable MFA.
4. **Sessions:** Short-lived EdDSA JWT access tokens (10 min), rotating opaque refresh tokens (30 min idle / 12 h absolute) with automatic family revocation on reuse. Cookie-based authentication is prohibited.

## 4. Acceptable Use Policy (AUP)
Users and operators **must**:
* Protect their credentials, MFA authenticator device, and backup codes; report lost devices or suspected compromise immediately via *Report suspicious activity*.
* Upload only benign task attachments (`.png`, `.jpg`, `.pdf`, `.txt`, <= 2 MiB) that they are authorized to store.
* Use administrative and oversight functions strictly for legitimate operational or audit purposes.

Users and operators **must not**:
* Share accounts, bypass MFA, or attempt to approve their own role or security-setting requests.
* Probe, scan, or attempt unauthorized access to other users' tasks, sessions, or the audit database outside authorized penetration-testing windows.
* Commit secrets, `.env` files, private keys, or keystores to version control.

## 5. Enforcement
Violations may result in immediate session revocation, account containment (`disabled`), role revocation, and incident investigation logged in the tamper-evident audit chain.
