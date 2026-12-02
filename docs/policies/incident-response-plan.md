# Incident Response Plan (Serein)

* **Version:** `1.0`
* **Spec Coverage:** 6.1.1, 6.1.2, 6.1.3, 2.5.1, 2.5.2

## 1. Roles and Responsibilities (6.1.1)
| Role | Primary Responsibilities |
| --- | --- |
| **Security Officer (Incident Commander)** | Leads triage, severity classification, containment authorization, forensic audit review (`GET /v1/audit/events`, `/v1/audit/verify`), and post-incident review. |
| **Administrator (Operations Lead)** | Executes account containment (`/disable`, `/force-logout`, `/unlock`), infrastructure isolation, backup restoration, and key rotation. Cannot read the audit log (Separation of Duties). |
| **Auditor (Independent Reviewer)** | Verifies audit-chain integrity (`GET /v1/audit/verify`) and reviews post-incident evidence for completeness. Read-only. |
| **Developer / Maintainer** | Produces root-cause patches, regression tests, and reproducible builds for emergency deployment. |

## 2. Severity Classification & Escalation SLA (6.1.3, 2.5.2)
| Severity | Examples | Initial Notification | Escalation Path |
| --- | --- | --- | --- |
| **P1 — Critical** | Audit chain tamper (`audit_chain_broken`), refresh token reuse (`refresh_token_reuse`), privilege escalation / SoD violation (`privilege_escalation_attempt`), suspected key compromise | Immediate alert to `security_officer` | **Unacknowledged after 15 minutes -> automatic escalation to `admin`** (`alerts.Service.EscalateDue`). |
| **P2 — High** | Sustained brute-force / credential stuffing (`repeated_login_failures`), unusual bulk data access (`bulk_data_access`), unapproved config change (`security_config_changed`) | Alert to `security_officer` | Escalates to `admin` after 15 minutes if unacknowledged. |
| **P3 — Medium / Low** | User-reported phishing or suspicious login (`POST /v1/incidents/report`), single-user lockout | Logged in incident queue | Reviewed within 24 hours by `security_officer`. |

## 3. Contact Directory (Course / Local Deployment)
| Function | Role Account / Channel | Escalation SLA |
| --- | --- | --- |
| Primary On-Call | `security_officer` (`sec-ops@serein.local`) | 15 minutes |
| Secondary Escalation | `admin` (`admin-ops@serein.local`) | Immediate upon 15-min breach |
| Independent Oversight | `auditor` (`audit@serein.local`) | Within 4 hours for P1/P2 |

## 4. Five-Stage Incident Response Procedure (6.1.2)
1. **Detection & Triage:**
   * Signals arrive from automated alert rules (`internal/alerts`), `GET /v1/audit/verify` integrity checks, CI security scans, or user reports.
   * Acknowledge the alert (`POST /v1/alerts/{id}/ack`) within 15 minutes and classify severity (P1–P3).
2. **Containment:**
   * **Compromised user account:** Call `POST /v1/admin/users/{id}/force-logout` and `POST /v1/admin/users/{id}/disable` (kills all Bearer tokens on the very next request).
   * **Token replay:** Automatic session-family revocation (`refresh_reuse`) fires immediately; inspect related IP and actor events.
   * **Key compromise:** Rotate `SEREIN_JWT_KEY` (moving compromised key out of active signing), rotate `SEREIN_KEK_*` / `SEREIN_HMAC_KEY`, and force-logout all sessions.
   * **Audit tampering:** Freeze affected DB snapshots, preserve forensic copy, and prepare restore from last verified immutable backup.
3. **Eradication:**
   * Patch root cause in code/configuration, add a negative regression test proving the attack fails, and verify CI (`gosec`, `govulncheck`, `go test -race`, `gitleaks`).
4. **Recovery:**
   * Deploy patched build after backup-freshness verification, re-enable verified accounts with mandatory password reset + MFA re-verification, and confirm `GET /v1/audit/verify` returns `valid: true`.
5. **Post-Incident Review (Lessons Learned):**
   * Conducted within 5 business days of P1/P2 closure. Document timeline, root cause, detection gap, containment duration, and risk-register updates (`docs/policies/risk-register.md`).
