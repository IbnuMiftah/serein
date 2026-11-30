-- 000001: runtime role, users, credentials, verification codes, policy acceptance.
-- Reqs: 1.2.1, 1.2.2, 1.3.2 (hash format guard), 8.2.

-- The API connects as serein_app (least privilege). Created NOLOGIN here; login + password are
-- enabled by an ops step that reads the password from the secret store, never from a migration.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serein_app') THEN
    CREATE ROLE serein_app NOLOGIN;
  END IF;
END $$;

-- True when the caller is the runtime role (or a member of it). Owner/superuser (used for
-- bootstrap and migrations) is NOT a runtime role. Used by the role-workflow triggers.
CREATE FUNCTION is_runtime_role() RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT current_user = 'serein_app'
      OR EXISTS (SELECT 1
                   FROM pg_auth_members m
                   JOIN pg_roles g ON g.oid = m.roleid
                   JOIN pg_roles u ON u.oid = m.member
                  WHERE g.rolname = 'serein_app' AND u.rolname = current_user)
$$;

CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

CREATE TABLE users (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email             text        NOT NULL,
  display_name      text        NOT NULL,
  status            text        NOT NULL DEFAULT 'pending',
  email_verified_at timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  disabled_at       timestamptz,
  deleted_at        timestamptz,
  CONSTRAINT users_email_lower  CHECK (email = lower(email)),
  CONSTRAINT users_email_len    CHECK (char_length(email) BETWEEN 3 AND 254),
  CONSTRAINT users_name_len     CHECK (char_length(display_name) BETWEEN 1 AND 80),
  CONSTRAINT users_status_valid CHECK (status IN ('pending','active','locked','disabled','deleted')),
  CONSTRAINT users_active_needs_verified CHECK (status <> 'active' OR email_verified_at IS NOT NULL)
);
-- Email is unique among non-deleted accounts (a deleted account frees its address).
CREATE UNIQUE INDEX users_email_unique ON users (email) WHERE deleted_at IS NULL;
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Restricted data lives apart from the identity row.
CREATE TABLE credentials (
  user_id             uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  password_hash       text        NOT NULL,
  password_changed_at timestamptz NOT NULL DEFAULT now(),
  -- Guard: only an Argon2id PHC string can be stored; a plaintext password is rejected by the DB.
  CONSTRAINT credentials_hash_format CHECK (password_hash LIKE '$argon2id$%')
);

CREATE TABLE verification_codes (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose      text        NOT NULL,
  code_hash    bytea       NOT NULL,                 -- 32-byte digest; the code itself is never stored
  attempts     integer     NOT NULL DEFAULT 0,
  max_attempts integer     NOT NULL DEFAULT 5,
  new_email    text,                                 -- email_change only
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  consumed_at  timestamptz,
  CONSTRAINT vc_purpose_valid CHECK (purpose IN ('email_verify','email_change','password_reset','account_unlock')),
  CONSTRAINT vc_hash_len      CHECK (octet_length(code_hash) = 32),
  CONSTRAINT vc_attempts      CHECK (attempts >= 0 AND max_attempts BETWEEN 1 AND 10),
  CONSTRAINT vc_new_email_rule CHECK ((purpose = 'email_change') = (new_email IS NOT NULL)),
  CONSTRAINT vc_new_email_lower CHECK (new_email IS NULL OR new_email = lower(new_email)),
  CONSTRAINT vc_expiry        CHECK (expires_at > created_at)
);
CREATE INDEX vc_open_by_user ON verification_codes (user_id, purpose) WHERE consumed_at IS NULL;

CREATE TABLE policy_acceptances (
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  policy_version text NOT NULL CHECK (char_length(policy_version) BETWEEN 1 AND 40),
  accepted_at    timestamptz NOT NULL DEFAULT now(),
  ip             inet,
  PRIMARY KEY (user_id, policy_version)
);
