# Legal & Regulatory Compliance Assessment (Ethiopia PDPP No. 1321/2024)

* **Version:** `1.0`
* **Spec Coverage:** 8.1, 4.4.1–4.4.4, 8.2

## 1. Applicable Legal Framework
Serein operates in Addis Ababa, Ethiopia and processes personal data (names, email addresses, IP addresses, device metadata, and user-authored tasks). The primary applicable statute is the **Personal Data Protection Proclamation No. 1321/2024** of the Federal Democratic Republic of Ethiopia.

## 2. Principle-by-Principle Technical Mapping
| PDPP No. 1321/2024 Obligation | Serein Technical & Procedural Control |
| --- | --- |
| **Lawfulness, Fairness & Consent** | Explicit acceptance of versioned Privacy & Security Policy (`2026-11-v1`) during registration, stored with timestamp and IP in `policy_acceptances`. |
| **Data Minimization** | Registration collects only `email` and `display_name` (no phone, address, national ID, or unnecessary attributes). |
| **Purpose Limitation & Access Restriction** | Strict owner-only authorization (`owner_id = $user_id`) on all tasks and attachments; even `admin` cannot read users' tasks. |
| **Security of Processing (Technical Safeguards)** | TLS 1.2+/1.3 in transit, Argon2id password hashing, AES-256-GCM encryption for TOTP secrets and audit details, tamper-evident hash-chained audit logs, Android Keystore hardware-backed refresh-token encryption. |
| **Data Subject Rights (Access, Portability, Erasure)** | Self-service profile view/update (`GET`/`PATCH /v1/me`), data export (`GET /v1/me/export`), and account deletion (`DELETE /v1/me`) erasing PII and crypto-shredding user keys/records. |
| **Storage Limitation & Retention** | Automated retention policy: soft-deleted tasks purged after 30 days, unverified pending accounts purged after 7 days, expired sessions purged after 30 days, audit logs retained 12 months, system logs 90 days. |
| **Data Localization & Cross-Border Transfers** | All primary data and encrypted backups remain on local/domestic infrastructure. External calls are strictly limited to: (a) **HIBP k-anonymity range API**, which transmits only a 5-hex-character SHA-1 prefix (never a password, full hash, or PII), and (b) **hCaptcha** verification token + IP. No personal task data or user profiles leave the host. |
| **Breach Notification & Accountability** | Automated P1 alerting (`internal/alerts`) with 15-minute escalation and a documented 5-stage Incident Response Plan (`incident-response-plan.md`) to support timely notification to the Ethiopian Communications Authority (ECA) and affected data subjects. |
