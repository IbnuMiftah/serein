# Business Continuity & Disaster Recovery Plan (Serein)

* **Version:** `1.0`
* **Spec Coverage:** 6.2.1, 6.2.2, 6.2.3, 3.1–3.6, 5.3.3

## 1. Recovery Objectives (RPO / RTO) (6.2.1)
| System Component | RPO (Max Data Loss) | RTO (Max Downtime) | Recovery Strategy |
| --- | --- | --- | --- |
| **PostgreSQL 18 (`serein` DB)** | **24 hours** (nightly encrypted full backup) / **15 minutes** (with WAL archiving enabled in staging/prod) | **30 minutes** | Restore latest encrypted backup into clean PostgreSQL 18 instance, run `audit_verify()`, verify row counts, switch API traffic. |
| **Go API (`serein-api`)** | **0** (stateless container) | **5 minutes** | Rebuild/redeploy immutable container image from version-controlled tag. |
| **Caddy TLS Reverse Proxy** | **0** (config in Git) | **5 minutes** | Redeploy container with mounted TLS certificates. |
| **Task Attachments Storage** | **24 hours** | **30 minutes** | Restore encrypted attachment archive matching DB snapshot. |

## 2. Backup Architecture & 3-2-1 Strategy (3.1–3.5)
* **3 Copies:** (1) Live PostgreSQL volume, (2) Encrypted local backup repository (`ops/backups/`), (3) Secondary immutable copy (local read-only / WORM copy in dev; S3/MinIO bucket with Object Lock in production).
* **Encryption:** Backups are encrypted at rest with AES-256 (age / OpenSSL AES-256-GCM using a backup key separated from the runtime `serein_app` DB role) and transferred over TLS in transit.
* **Access Control:** Backup credentials are isolated from the application container (`serein_app` has no backup/restore privileges).
* **Audit Logging:** Every backup and restore operation emits structured `system_event` logs recording timestamp, backup checksum, size, and verification status.

## 3. Disaster Recovery Runbook (6.2.2)
1. **Verify Backup Integrity & Freshness:** Confirm the target backup archive is < 24 hours old and verify its SHA-256 checksum.
2. **Provision Scratch / Replacement DB:** Start a clean PostgreSQL 18 container (`docker compose -f ops/compose.yml --profile dev up -d postgres`).
3. **Decrypt & Restore:** Run the restore script (`ops/scripts/restore-verify.sh` / `ops/restore-drill.ps1`) with the offline backup decryption key into a fresh database.
4. **Verify Cryptographic Audit Chain:** Run `SELECT * FROM audit_verify();` and confirm `valid = true` with expected event count (Demo Story 5).
5. **Verify Application Health:** Start `api` and `caddy`, confirm `GET https://localhost:8443/healthz` returns `200 {"status":"ok"}`, and record measured RTO in the DR drill log.

## 4. Redundant / High-Availability Production Design (6.2.3)
While the university course deployment runs on a single Docker host, production continuity is designed for:
* **Active-Active API Replicas:** Stateless Go API instances behind a TLS load balancer (no in-memory session state; all tokens/sessions/throttles live in PostgreSQL).
* **Primary + Synchronous Standby PostgreSQL:** Streaming replication across availability zones with automated failover (Patroni) and continuous WAL archiving to an Object-Lock-enabled bucket.
* **Automated Health Checks & Rollback:** Deployments verify a fresh backup (< 24 h), run reversible SQL migrations (`*.down.sql`), and automatically roll back on failed `/healthz` checks.
