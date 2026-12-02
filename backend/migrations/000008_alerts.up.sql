-- 000008: security alerts and 15-minute escalation tracking.
-- Reqs: 2.5.1, 2.5.2, 2.2.1.

CREATE TABLE alerts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  rule            text        NOT NULL,
  severity        text        NOT NULL,
  title           text        NOT NULL,
  details         jsonb       NOT NULL DEFAULT '{}'::jsonb,
  status          text        NOT NULL DEFAULT 'open',
  created_at      timestamptz NOT NULL DEFAULT now(),
  escalates_at    timestamptz NOT NULL,
  escalated       boolean     NOT NULL DEFAULT false,
  escalated_at    timestamptz,
  acknowledged_by uuid REFERENCES users(id),
  acknowledged_at timestamptz,
  CONSTRAINT alerts_rule_valid CHECK (rule IN (
    'repeated_login_failures',
    'refresh_token_reuse',
    'privilege_escalation_attempt',
    'audit_chain_broken',
    'security_config_changed',
    'bulk_data_access'
  )),
  CONSTRAINT alerts_severity_valid CHECK (severity IN ('info','warning','critical')),
  CONSTRAINT alerts_title_len      CHECK (char_length(title) BETWEEN 1 AND 200),
  CONSTRAINT alerts_status_valid   CHECK (status IN ('open','acknowledged','closed')),
  CONSTRAINT alerts_ack_consistent CHECK (
    (status = 'open' AND acknowledged_by IS NULL AND acknowledged_at IS NULL)
    OR (status <> 'open' AND acknowledged_by IS NOT NULL AND acknowledged_at IS NOT NULL)
  ),
  CONSTRAINT alerts_escalated_consistent CHECK (
    (escalated = false AND escalated_at IS NULL)
    OR (escalated = true AND escalated_at IS NOT NULL)
  )
);

CREATE INDEX alerts_open_escalation ON alerts (escalates_at) WHERE status = 'open' AND escalated = false;
CREATE INDEX alerts_created_desc    ON alerts (created_at DESC);

GRANT SELECT, INSERT, UPDATE ON alerts TO serein_app;
