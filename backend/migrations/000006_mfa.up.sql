-- 000006: TOTP MFA secrets (encrypted at rest) and single-use hashed backup codes.
-- Reqs: 1.5.1, 1.5.2, 1.5.3, 4.4.1.

CREATE TABLE mfa_totp (
  user_id        uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_enc     bytea       NOT NULL,
  enabled        boolean     NOT NULL DEFAULT false,
  enrolled_at    timestamptz NOT NULL DEFAULT now(),
  enabled_at     timestamptz,
  last_used_step bigint,
  CONSTRAINT mfa_totp_enabled_consistent CHECK (enabled = false OR enabled_at IS NOT NULL)
);

CREATE TABLE mfa_backup_codes (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  bytea       NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  used_at    timestamptz,
  CONSTRAINT mfa_backup_hash_len CHECK (octet_length(code_hash) = 32),
  UNIQUE (user_id, code_hash)
);

CREATE INDEX mfa_backup_unused_by_user ON mfa_backup_codes (user_id) WHERE used_at IS NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_totp, mfa_backup_codes TO serein_app;
