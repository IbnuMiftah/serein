# mTLS Applicability Note & Secure Media Disposal Procedure

* **Version:** `1.0`
* **Spec Coverage:** 4.5.3 (mTLS), 3.7 (Secure Disposal)

## 1. Mutual TLS (mTLS) Applicability Justification (4.5.3)
In Serein's architecture, all external client traffic terminates TLS 1.3 at **Caddy** (`127.0.0.1:8443` in dev; public HTTPS in production) and forwards to a single stateless Go API container (`serein-api:8080`) over a private, non-routable Docker bridge network (`expose: 8080` only — never published to the host or LAN). There are no multi-hop internal microservices communicating over an untrusted network.

Therefore:
* **External hops (Android -> Caddy):** Protected by server-authenticated TLS 1.2+/1.3 with certificate pinning in release builds (`network_security_config.xml`).
* **Internal hop (Caddy -> API):** Isolated on an internal container network with `ClientIP` trusting `X-Forwarded-For` strictly from RFC 1918 / loopback proxy peers (`internal/httpx/ip.go`).
* **When mTLS becomes mandatory:** If Serein is split into multi-host microservices or spans separate cloud VPCs/subnets, internal service-to-service hops (Caddy -> API, API -> PostgreSQL) must enable mutual TLS using short-lived X.509 client certificates issued by an internal PKI (e.g. step-ca / SPIFFE) and PostgreSQL `sslmode=verify-full` with `cert` authentication.

## 2. Secure Media Disposal & Crypto-Shredding Procedure (3.7)
Serein enforces cryptographic erasure (**crypto-shredding**, aligned with NIST SP 800-88 Rev. 1 *Purge* guidance) for all retired backups, decommissioned storage, and deleted user accounts:
1. **Encrypted Backups:** Every backup archive is encrypted with AES-256 using dedicated backup key material stored separately from the backup medium. At end of retention (e.g., > 90 days for operational backups or > 12 months for archived audit exports):
   * Destroy the backup encryption key version and verify no copies remain in key management or `.env` files.
   * Delete the ciphertext archive (or expire its Object Lock retention window before deletion).
2. **Account Erasure (`DELETE /v1/me`):**
   * Hard-delete user credentials, MFA secrets, backup codes, verification codes, sessions, refresh tokens, and uploaded attachment files from storage.
   * Overwrite/anonymize PII fields (`email`, `display_name`) on the soft-deleted user row while preserving referential integrity of the tamper-evident audit chain.
3. **Physical / Host Media Decommissioning:**
   * Local development/staging disks containing PostgreSQL volumes or backup repositories must use full-disk encryption (BitLocker / LUKS) so wiping the volume encryption key renders residual blocks unrecoverable upon hardware disposal.
