-- 000002: sessions (= refresh-token families), refresh tokens, login throttling.
-- Reqs: 1.3.3, 1.3.6, 1.4.1, 1.4.3, 1.4.4, 1.4.5.

CREATE TABLE sessions (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),   -- token family id and JWT "sid"
  user_id              uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at           timestamptz NOT NULL DEFAULT now(),
  last_seen_at         timestamptz NOT NULL DEFAULT now(),
  absolute_expires_at  timestamptz NOT NULL,
  revoked_at           timestamptz,
  revoked_reason       text,
  ip                   inet,
  user_agent           text,
  device               text,
  CONSTRAINT sessions_reason_valid CHECK (revoked_reason IS NULL OR revoked_reason IN
    ('logout','logout_others','password_change','password_reset','refresh_reuse',
     'admin_force_logout','role_change','account_disabled','account_deleted','expired')),
  CONSTRAINT sessions_revoked_consistent CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
  CONSTRAINT sessions_ua_len CHECK (user_agent IS NULL OR char_length(user_agent) <= 300)
);
CREATE INDEX sessions_active_by_user ON sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE refresh_tokens (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id   uuid        NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  token_hash   bytea       NOT NULL UNIQUE,         -- digest only; the token itself is never stored
  issued_at    timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz,                         -- set on rotation; presenting a used token = reuse
  replaced_by  uuid REFERENCES refresh_tokens(id),
  CONSTRAINT rt_hash_len CHECK (octet_length(token_hash) = 32),
  CONSTRAINT rt_expiry   CHECK (expires_at > issued_at),
  CONSTRAINT rt_replaced_needs_used CHECK (replaced_by IS NULL OR used_at IS NOT NULL)
);
CREATE INDEX refresh_tokens_by_session ON refresh_tokens (session_id);

-- Keyed by a digest of the identifier, so unknown emails are throttled exactly like real ones
-- (no account enumeration) and raw emails/IPs are not stored here.
CREATE TABLE login_throttle (
  kind               text        NOT NULL,
  key_hash           bytea       NOT NULL,
  failures           integer     NOT NULL DEFAULT 0,
  window_started_at  timestamptz NOT NULL DEFAULT now(),
  locked_until       timestamptz,
  lock_count         integer     NOT NULL DEFAULT 0,
  updated_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (kind, key_hash),
  CONSTRAINT lt_kind     CHECK (kind IN ('account','ip')),
  CONSTRAINT lt_hash_len CHECK (octet_length(key_hash) = 32),
  CONSTRAINT lt_counts   CHECK (failures >= 0 AND lock_count >= 0)
);
