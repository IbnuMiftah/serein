-- 000009: security configuration settings and dual-control change-approval workflow.
-- Reqs: 8.5, 2.2.1.

CREATE TABLE security_settings (
  key        text PRIMARY KEY,
  value      integer     NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO security_settings (key, value) VALUES
  ('lockout_threshold',         5),
  ('lockout_minutes',           15),
  ('access_token_minutes',      10),
  ('idle_timeout_minutes',      30),
  ('absolute_session_hours',    12),
  ('audit_retention_months',    12),
  ('system_log_retention_days', 90);

CREATE TABLE security_setting_changes (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  setting          text        NOT NULL REFERENCES security_settings(key),
  old_value        integer     NOT NULL,
  new_value        integer     NOT NULL,
  reason           text        NOT NULL,
  requester_id     uuid        NOT NULL REFERENCES users(id),
  status           text        NOT NULL DEFAULT 'pending',
  created_at       timestamptz NOT NULL DEFAULT now(),
  decided_by       uuid REFERENCES users(id),
  decided_at       timestamptz,
  decision_comment text,
  applied_at       timestamptz,
  CONSTRAINT ssc_reason_len CHECK (char_length(reason) BETWEEN 10 AND 500),
  CONSTRAINT ssc_comment_len CHECK (decision_comment IS NULL OR char_length(decision_comment) <= 500),
  CONSTRAINT ssc_status_valid CHECK (status IN ('pending','approved','rejected','applied')),
  CONSTRAINT ssc_separation_of_duties CHECK (decided_by IS NULL OR decided_by <> requester_id),
  CONSTRAINT ssc_decision_consistent CHECK (
    (status = 'pending' AND decided_by IS NULL AND decided_at IS NULL)
    OR (status <> 'pending' AND decided_by IS NOT NULL AND decided_at IS NOT NULL)
  )
);

CREATE INDEX ssc_pending ON security_setting_changes (created_at) WHERE status = 'pending';

GRANT SELECT, UPDATE         ON security_settings        TO serein_app;
GRANT SELECT, INSERT, UPDATE ON security_setting_changes TO serein_app;
