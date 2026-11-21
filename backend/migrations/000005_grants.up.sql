-- 000005: least-privilege grants for the runtime role, all in one place for review.
-- Reqs: 1.1.2, 2.3.2, 2.3.3 (enforced again in the API), 4.4.1.

GRANT USAGE ON SCHEMA public TO serein_app;

GRANT SELECT, INSERT, UPDATE         ON users, role_assignments, role_change_requests TO serein_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON credentials, verification_codes, sessions, refresh_tokens, login_throttle TO serein_app;
GRANT SELECT, INSERT                 ON policy_acceptances TO serein_app;
GRANT SELECT                         ON roles TO serein_app;

-- Audit: the runtime role can append and read, nothing else. It cannot touch the chain head.
GRANT SELECT, INSERT ON audit_events TO serein_app;
GRANT SELECT         ON audit_chain_head, audit_checkpoints TO serein_app;
GRANT EXECUTE ON FUNCTION audit_verify(), audit_take_checkpoint(), has_active_role(uuid, text) TO serein_app;

-- SECURITY DEFINER / trigger functions are not callable by everyone.
REVOKE ALL ON FUNCTION audit_events_chain()     FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_take_checkpoint()  FROM PUBLIC;
GRANT  EXECUTE ON FUNCTION audit_take_checkpoint() TO serein_app;
