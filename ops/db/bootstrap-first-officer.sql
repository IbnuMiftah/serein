-- Gives an EXISTING, ACTIVE account the member + security_officer roles. Run once, by the
-- database owner, after that person has registered and verified their e-mail.
-- The runtime role cannot do this (privileged grants need an approved request); the very
-- first officer is the one deliberate exception, and it is written to the audit log.
--
--   docker compose -f ops/compose.yml exec -T postgres \
--     psql -U serein_owner -d serein -v email=you@example.com < ops/db/bootstrap-first-officer.sql
--
-- Fails loudly (non-zero exit) if there is no active account with that e-mail.
\set ON_ERROR_STOP on
BEGIN;

SELECT id AS uid FROM users WHERE email = lower(:'email') AND status = 'active' \gset

INSERT INTO role_assignments (user_id, role)
SELECT :'uid'::uuid, v.r
  FROM (VALUES ('member'), ('security_officer')) AS v(r)
 WHERE NOT EXISTS (SELECT 1 FROM role_assignments a
                    WHERE a.user_id = :'uid'::uuid AND a.role = v.r AND a.revoked_at IS NULL);

INSERT INTO audit_events (actor_name, action, resource, outcome, correlation_id)
VALUES ('bootstrap', 'role.bootstrap', 'user:' || :'uid', 'success', 'bootstrap');

COMMIT;
\echo 'security_officer role granted (and audited).'
