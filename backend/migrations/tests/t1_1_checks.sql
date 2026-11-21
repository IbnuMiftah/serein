
-- ============================================================================
-- T1.1 database checks. Run against a FRESHLY migrated database as the owner:
--   psql -v ON_ERROR_STOP=1 -f tests/t1_1_checks.sql
-- Every check prints PASS; any failure raises an exception and stops the run.
-- ============================================================================
\set ON_ERROR_STOP on
SET client_min_messages = notice;

-- ---- helpers ---------------------------------------------------------------
CREATE FUNCTION pg_temp.expect_error(label text, stmt text, expected text, as_role text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE got text;
BEGIN
  BEGIN
    IF as_role IS NOT NULL THEN EXECUTE format('SET LOCAL ROLE %I', as_role); END IF;
    EXECUTE stmt;
    got := 'NO ERROR';
  EXCEPTION WHEN OTHERS THEN
    got := SQLSTATE;
  END;
  EXECUTE 'RESET ROLE';
  IF got <> expected THEN
    RAISE EXCEPTION 'FAIL: % (expected %, got %)', label, expected, got;
  END IF;
  RAISE NOTICE 'PASS: % [%]', label, expected;
END $$;

CREATE FUNCTION pg_temp.run_as(label text, stmt text, as_role text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    IF as_role IS NOT NULL THEN EXECUTE format('SET LOCAL ROLE %I', as_role); END IF;
    EXECUTE stmt;
  EXCEPTION WHEN OTHERS THEN
    EXECUTE 'RESET ROLE';
    RAISE EXCEPTION 'FAIL: % (unexpected error % %)', label, SQLSTATE, SQLERRM;
  END;
  EXECUTE 'RESET ROLE';
  RAISE NOTICE 'PASS: %', label;
END $$;

-- ---- fixtures (owner = bootstrap: may grant privileged roles directly) -------
INSERT INTO users (id, email, display_name, status, email_verified_at) VALUES
  ('00000000-0000-4000-8000-0000000000a1', 'alice@example.test', 'Alice',  'active', now()),
  ('00000000-0000-4000-8000-0000000000a2',   'bob@example.test',   'Bob',    'active', now()),
  ('00000000-0000-4000-8000-0000000000a3', 'carol@example.test', 'Carol',  'active', now()),
  ('00000000-0000-4000-8000-0000000000a4',  'dave@example.test',  'Dave',   'active', now()),
  ('00000000-0000-4000-8000-0000000000a5',  'erin@example.test',  'Erin',   'active', now()),
  ('00000000-0000-4000-8000-0000000000a6', 'frank@example.test', 'Frank',  'active', now());
INSERT INTO role_assignments (user_id, role) SELECT id, 'member' FROM users;
INSERT INTO role_assignments (user_id, role) VALUES
  ('00000000-0000-4000-8000-0000000000a2', 'admin'), ('00000000-0000-4000-8000-0000000000a3', 'security_officer'), ('00000000-0000-4000-8000-0000000000a4', 'auditor'),
  ('00000000-0000-4000-8000-0000000000a6', 'admin'), ('00000000-0000-4000-8000-0000000000a6', 'security_officer');

-- ---- 1. seed data ----------------------------------------------------------
DO $do$
BEGIN
  IF (SELECT count(*) FROM roles) <> 4 THEN RAISE EXCEPTION 'FAIL: expected 4 roles'; END IF;
  IF (SELECT count(*) FROM roles WHERE privileged) <> 3 THEN RAISE EXCEPTION 'FAIL: expected 3 privileged roles'; END IF;
  IF (SELECT privileged FROM roles WHERE name = 'member') THEN RAISE EXCEPTION 'FAIL: member must not be privileged'; END IF;
  RAISE NOTICE 'PASS: roles seeded (member + 3 privileged)';
END $do$;

-- ---- 2. audit chain: the database computes the hash ----------------------------
DO $do$
DECLARE v record; e1 audit_events%ROWTYPE; e2 audit_events%ROWTYPE;
BEGIN
  SET LOCAL ROLE serein_app;
  INSERT INTO audit_events (actor_id, actor_name, ip, action, resource, outcome, correlation_id, details_enc, key_id)
    VALUES ('00000000-0000-4000-8000-0000000000a1', 'alice@example.test', '203.0.113.7', 'auth.login', 'session', 'success', 'c-1', decode('deadbeef', 'hex'), 'k1');
  INSERT INTO audit_events (actor_id, action, outcome, correlation_id)
    VALUES ('00000000-0000-4000-8000-0000000000a2', 'role.request.create', 'success', 'c-2');
  -- A caller trying to dictate ts / prev_hash / hash is ignored (forged values are overwritten):
  INSERT INTO audit_events (ts, actor_id, action, outcome, prev_hash, hash)
    VALUES ('2000-01-01', '00000000-0000-4000-8000-0000000000a3', 'role.request.approve', 'denied',
            decode(repeat('ff', 32), 'hex'), decode(repeat('ee', 32), 'hex'));
  RESET ROLE;

  SELECT * INTO e1 FROM audit_events ORDER BY id LIMIT 1;
  SELECT * INTO e2 FROM audit_events ORDER BY id OFFSET 1 LIMIT 1;
  IF e1.prev_hash <> decode(repeat('00', 32), 'hex') THEN RAISE EXCEPTION 'FAIL: first event must chain from the genesis hash'; END IF;
  IF e2.prev_hash <> e1.hash THEN RAISE EXCEPTION 'FAIL: event 2 must chain from event 1'; END IF;
  IF (SELECT ts FROM audit_events ORDER BY id DESC LIMIT 1) < '2020-01-01' THEN RAISE EXCEPTION 'FAIL: forged timestamp accepted'; END IF;
  IF (SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1) = decode(repeat('ee', 32), 'hex') THEN RAISE EXCEPTION 'FAIL: forged hash accepted'; END IF;
  SELECT * INTO v FROM audit_verify();
  IF NOT v.valid OR v.events_checked <> 3 THEN RAISE EXCEPTION 'FAIL: fresh chain must verify (got %, %)', v.valid, v.events_checked; END IF;
  RAISE NOTICE 'PASS: 3 events chained by the DB; forged ts/hash ignored; audit_verify() = valid';
END $do$;

-- ---- 3. append-only: three layers ---------------------------------------------
SELECT pg_temp.expect_error('app role cannot UPDATE audit_events',   $q$UPDATE audit_events SET action = 'x.y'$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('app role cannot DELETE audit_events',   $q$DELETE FROM audit_events$q$,               '42501', 'serein_app');
SELECT pg_temp.expect_error('app role cannot TRUNCATE audit_events', $q$TRUNCATE audit_events$q$,                  '42501', 'serein_app');
SELECT pg_temp.expect_error('app role cannot touch the chain head',  $q$UPDATE audit_chain_head SET last_event_id = 0$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('even the OWNER is blocked from UPDATE (trigger)',   $q$UPDATE audit_events SET action = 'x.y'$q$, '42501');
SELECT pg_temp.expect_error('even the OWNER is blocked from DELETE (trigger)',   $q$DELETE FROM audit_events$q$,               '42501');
SELECT pg_temp.expect_error('even the OWNER is blocked from TRUNCATE (trigger)', $q$TRUNCATE audit_events$q$,                  '42501');

-- ---- 4. tamper detection (demo story 4). Each experiment is rolled back. -------
DO $do$
DECLARE v record; victim bigint; lastid bigint;
BEGIN
  SELECT id INTO victim FROM audit_events ORDER BY id OFFSET 1 LIMIT 1;
  SELECT max(id) INTO lastid FROM audit_events;

  BEGIN  -- (a) an attacker with owner rights disables the trigger and edits an event
    ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change;
    UPDATE audit_events SET action = 'auth.nothing_to_see' WHERE id = victim;
    SELECT * INTO v FROM audit_verify();
    RAISE EXCEPTION 'rollback' USING ERRCODE = 'RB001';
  EXCEPTION WHEN SQLSTATE 'RB001' THEN NULL; END;
  IF v.valid OR v.first_broken_id IS DISTINCT FROM victim THEN RAISE EXCEPTION 'FAIL: edited event not detected (%, %)', v.valid, v.first_broken_id; END IF;
  RAISE NOTICE 'PASS: edited event detected at id % (%)', v.first_broken_id, v.reason;

  BEGIN  -- (b) the ciphertext of an event is swapped
    ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change;
    UPDATE audit_events SET details_enc = decode('00', 'hex') WHERE id = victim - 1;
    SELECT * INTO v FROM audit_verify();
    RAISE EXCEPTION 'rollback' USING ERRCODE = 'RB001';
  EXCEPTION WHEN SQLSTATE 'RB001' THEN NULL; END;
  IF v.valid THEN RAISE EXCEPTION 'FAIL: swapped ciphertext not detected'; END IF;
  RAISE NOTICE 'PASS: swapped ciphertext detected at id %', v.first_broken_id;

  BEGIN  -- (c) an event in the middle is deleted
    ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change;
    DELETE FROM audit_events WHERE id = victim;
    SELECT * INTO v FROM audit_verify();
    RAISE EXCEPTION 'rollback' USING ERRCODE = 'RB001';
  EXCEPTION WHEN SQLSTATE 'RB001' THEN NULL; END;
  IF v.valid THEN RAISE EXCEPTION 'FAIL: deleted event not detected'; END IF;
  RAISE NOTICE 'PASS: deleted middle event detected (%)', v.reason;

  BEGIN  -- (d) the newest event is deleted (tail truncation)
    ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change;
    DELETE FROM audit_events WHERE id = lastid;
    SELECT * INTO v FROM audit_verify();
    RAISE EXCEPTION 'rollback' USING ERRCODE = 'RB001';
  EXCEPTION WHEN SQLSTATE 'RB001' THEN NULL; END;
  IF v.valid OR v.reason NOT LIKE 'chain head%' THEN RAISE EXCEPTION 'FAIL: tail truncation not detected (%)', v.reason; END IF;
  RAISE NOTICE 'PASS: tail truncation detected (%)', v.reason;
END $do$;

-- (e) The honest limit: an owner who rewrites the WHOLE chain and the head is not caught by the
--     chain alone. That is what exported checkpoints are for. Show both outcomes.
CREATE FUNCTION pg_temp.rewrite_chain(from_id bigint) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r audit_events%ROWTYPE; prevh bytea; newh bytea;
BEGIN
  ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change;
  SELECT hash INTO prevh FROM audit_events WHERE id < from_id ORDER BY id DESC LIMIT 1;
  IF prevh IS NULL THEN prevh := decode(repeat('00', 32), 'hex'); END IF;
  UPDATE audit_events SET action = 'auth.rewritten' WHERE id = from_id;
  FOR r IN SELECT * FROM audit_events WHERE id >= from_id ORDER BY id LOOP
    newh := audit_event_hash(prevh, r.id, r.ts, r.actor_id, r.actor_name, r.ip, r.user_agent,
                             r.action, r.resource, r.outcome, r.correlation_id, r.details_enc, r.key_id);
    UPDATE audit_events SET prev_hash = prevh, hash = newh WHERE id = r.id;
    prevh := newh;
  END LOOP;
  UPDATE audit_chain_head SET last_hash = prevh WHERE id = 1;
END $$;

DO $do$
DECLARE v record; victim bigint;
BEGIN
  SELECT id INTO victim FROM audit_events ORDER BY id LIMIT 1;
  BEGIN
    PERFORM pg_temp.rewrite_chain(victim);
    SELECT * INTO v FROM audit_verify();
    RAISE EXCEPTION 'rollback' USING ERRCODE = 'RB001';
  EXCEPTION WHEN SQLSTATE 'RB001' THEN NULL; END;
  IF NOT v.valid THEN RAISE EXCEPTION 'FAIL: expected the documented limitation (full rewrite verifies without a checkpoint)'; END IF;
  RAISE NOTICE 'PASS: documented limit: a full rewrite passes the chain check when NO checkpoint exists';
END $do$;

SELECT audit_take_checkpoint();   -- in production this value is exported off the database daily

DO $do$
DECLARE v record; victim bigint;
BEGIN
  SELECT id INTO victim FROM audit_events ORDER BY id LIMIT 1;
  BEGIN
    PERFORM pg_temp.rewrite_chain(victim);
    SELECT * INTO v FROM audit_verify();
    RAISE EXCEPTION 'rollback' USING ERRCODE = 'RB001';
  EXCEPTION WHEN SQLSTATE 'RB001' THEN NULL; END;
  IF v.valid OR v.reason NOT LIKE 'a checkpoint%' THEN RAISE EXCEPTION 'FAIL: checkpoint did not expose the rewrite (%)', v.reason; END IF;
  RAISE NOTICE 'PASS: with an exported checkpoint the full rewrite is detected (%)', v.reason;
  SELECT * INTO v FROM audit_verify();
  IF NOT v.valid THEN RAISE EXCEPTION 'FAIL: untouched chain must still verify'; END IF;
  RAISE NOTICE 'PASS: untouched chain still verifies after all tamper experiments';
END $do$;
SELECT pg_temp.expect_error('checkpoints are append-only too', $q$DELETE FROM audit_checkpoints$q$, '42501');

-- ---- 5. table constraints --------------------------------------------------
SELECT pg_temp.expect_error('uppercase email rejected', $q$INSERT INTO users (email, display_name) VALUES ('Eve@Example.test', 'Eve')$q$, '23514');
SELECT pg_temp.expect_error('unknown status rejected',  $q$INSERT INTO users (email, display_name, status) VALUES ('s@example.test', 'S', 'weird')$q$, '23514');
SELECT pg_temp.expect_error('active needs a verified email', $q$INSERT INTO users (email, display_name, status) VALUES ('v@example.test', 'V', 'active')$q$, '23514');
SELECT pg_temp.expect_error('duplicate email rejected',  $q$INSERT INTO users (email, display_name) VALUES ('alice@example.test', 'Alice 2')$q$, '23505');
SELECT pg_temp.run_as('a deleted account frees its email address', $q$
  INSERT INTO users (email, display_name, status, deleted_at) VALUES ('reuse@example.test', 'Old', 'deleted', now());
  INSERT INTO users (email, display_name) VALUES ('reuse@example.test', 'New')$q$);
SELECT pg_temp.expect_error('plaintext password cannot be stored', $q$INSERT INTO credentials (user_id, password_hash) VALUES ('00000000-0000-4000-8000-0000000000a1', 'hunter2')$q$, '23514');
SELECT pg_temp.run_as('an Argon2id PHC string is accepted', $q$INSERT INTO credentials (user_id, password_hash) VALUES ('00000000-0000-4000-8000-0000000000a1', '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA')$q$);
SELECT pg_temp.expect_error('bad verification purpose rejected', $q$INSERT INTO verification_codes (user_id, purpose, code_hash, expires_at) VALUES ('00000000-0000-4000-8000-0000000000a1', 'sms', decode(repeat('ab', 32), 'hex'), now() + interval '10 minutes')$q$, '23514');
SELECT pg_temp.expect_error('stored code must be a 32-byte digest', $q$INSERT INTO verification_codes (user_id, purpose, code_hash, expires_at) VALUES ('00000000-0000-4000-8000-0000000000a1', 'email_verify', '\x123456', now() + interval '10 minutes')$q$, '23514');
SELECT pg_temp.expect_error('new_email only allowed for email_change', $q$INSERT INTO verification_codes (user_id, purpose, code_hash, expires_at, new_email) VALUES ('00000000-0000-4000-8000-0000000000a1', 'email_verify', decode(repeat('ab', 32), 'hex'), now() + interval '10 minutes', 'x@example.test')$q$, '23514');
SELECT pg_temp.run_as('a verification code row is accepted', $q$INSERT INTO verification_codes (user_id, purpose, code_hash, expires_at) VALUES ('00000000-0000-4000-8000-0000000000a1', 'email_verify', decode(repeat('ab', 32), 'hex'), now() + interval '10 minutes')$q$);
INSERT INTO sessions (id, user_id, absolute_expires_at) VALUES ('00000000-0000-4000-8000-0000000000c1', '00000000-0000-4000-8000-0000000000a1', now() + interval '1 day');
SELECT pg_temp.run_as('refresh token row accepted', $q$INSERT INTO refresh_tokens (session_id, token_hash, expires_at) VALUES ('00000000-0000-4000-8000-0000000000c1', decode(repeat('01', 32), 'hex'), now() + interval '7 days')$q$);
SELECT pg_temp.expect_error('refresh token digest must be unique', $q$INSERT INTO refresh_tokens (session_id, token_hash, expires_at) VALUES ('00000000-0000-4000-8000-0000000000c1', decode(repeat('01', 32), 'hex'), now() + interval '7 days')$q$, '23505');
SELECT pg_temp.expect_error('replaced_by needs used_at', $q$UPDATE refresh_tokens SET replaced_by = id$q$, '23514');
SELECT pg_temp.expect_error('revoked session needs a reason', $q$UPDATE sessions SET revoked_at = now()$q$, '23514');
SELECT pg_temp.expect_error('throttle kind validated', $q$INSERT INTO login_throttle (kind, key_hash) VALUES ('email', decode(repeat('02', 32), 'hex'))$q$, '23514');
SELECT pg_temp.expect_error('throttle key must be a digest', $q$INSERT INTO login_throttle (kind, key_hash) VALUES ('account', 'alice@example.test'::bytea)$q$, '23514');

-- ---- 6. role requests: separation of duties (demo story 3) ----------------------
SELECT pg_temp.run_as('alice files a request for the auditor role', $q$
  INSERT INTO role_change_requests (id, requester_id, target_id, role, action, reason, expires_at)
  VALUES ('00000000-0000-4000-8000-0000000000d1', '00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-0000000000a1', 'auditor', 'grant', 'I need read access for the audit review', now() + interval '72 hours')$q$, 'serein_app');
SELECT pg_temp.expect_error('requests cannot start approved', $q$INSERT INTO role_change_requests (requester_id, target_id, role, action, reason, expires_at, status, decided_by, decided_at) VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-0000000000a1', 'auditor', 'grant', 'sneaky pre-approved one', now() + interval '1 day', 'approved', '00000000-0000-4000-8000-0000000000a3', now())$q$, '23514');
SELECT pg_temp.expect_error('the member role cannot be requested', $q$INSERT INTO role_change_requests (requester_id, target_id, role, action, reason, expires_at) VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-0000000000a1', 'member', 'grant', 'trying the base role', now() + interval '1 day')$q$, '23514');
SELECT pg_temp.expect_error('requester cannot approve own request (member)', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a1', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('another member cannot approve',            $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a5',  decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('an auditor cannot approve',                $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a4',  decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('an admin cannot approve (needs security_officer)', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a2', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('request fields are immutable', $q$UPDATE role_change_requests SET reason = 'changed my mind about the reason' WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '42501', 'serein_app');
SELECT pg_temp.run_as('a security_officer approves a normal request', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a3', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, 'serein_app');
SELECT pg_temp.expect_error('approved cannot go back to pending', $q$UPDATE role_change_requests SET status='pending' WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '23514', 'serein_app');

-- Defence in depth: frank holds BOTH admin and security_officer, so the approver-role trigger lets
-- him through, and only the separation-of-duties CHECK stops him approving his own / his target's request.
INSERT INTO role_change_requests (id, requester_id, target_id, role, action, reason, expires_at)
  VALUES ('00000000-0000-4000-8000-0000000000d2', '00000000-0000-4000-8000-0000000000a6', '00000000-0000-4000-8000-0000000000a5', 'auditor', 'grant', 'frank requests access for erin', now() + interval '1 day');
SELECT pg_temp.expect_error('SoD CHECK: decider = requester is rejected by a table constraint', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a6', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d2'$q$, '23514');
INSERT INTO role_change_requests (id, requester_id, target_id, role, action, reason, expires_at)
  VALUES ('00000000-0000-4000-8000-0000000000d3', '00000000-0000-4000-8000-0000000000a2', '00000000-0000-4000-8000-0000000000a6', 'auditor', 'grant', 'bob requests access for frank', now() + interval '1 day');
SELECT pg_temp.expect_error('SoD CHECK: decider = target is rejected by a table constraint', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a6', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d3'$q$, '23514');

-- A security_officer as requester: an admin must decide, and the officer cannot decide for themself.
INSERT INTO role_change_requests (id, requester_id, target_id, role, action, reason, expires_at)
  VALUES ('00000000-0000-4000-8000-0000000000d4', '00000000-0000-4000-8000-0000000000a3', '00000000-0000-4000-8000-0000000000a3', 'admin', 'grant', 'carol requests the admin role', now() + interval '1 day');
SELECT pg_temp.expect_error('a security_officer cannot approve their own request', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a3', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d4'$q$, '42501');
SELECT pg_temp.run_as('an admin approves a security_officer''s request', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a2', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d4'$q$);

-- Expired requests cannot be approved.
INSERT INTO role_change_requests (id, requester_id, target_id, role, action, reason, created_at, expires_at)
  VALUES ('00000000-0000-4000-8000-0000000000d5', '00000000-0000-4000-8000-0000000000a5', '00000000-0000-4000-8000-0000000000a5', 'auditor', 'grant', 'an old request that expired',
          now() - interval '5 days', now() - interval '2 days');
SELECT pg_temp.expect_error('an expired request cannot be approved', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a3', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d5'$q$, '23514');

-- ---- 7. privileged grants need an approved request (runtime role) --------------
SELECT pg_temp.expect_error('privileged grant with NO request is blocked', $q$INSERT INTO role_assignments (user_id, role) VALUES ('00000000-0000-4000-8000-0000000000a5', 'auditor')$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('privileged grant with a PENDING request is blocked', $q$INSERT INTO role_assignments (user_id, role, request_id) VALUES ('00000000-0000-4000-8000-0000000000a5', 'auditor', '00000000-0000-4000-8000-0000000000d2')$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('an approved request for a DIFFERENT user cannot be reused', $q$INSERT INTO role_assignments (user_id, role, request_id) VALUES ('00000000-0000-4000-8000-0000000000a5', 'auditor', '00000000-0000-4000-8000-0000000000d1')$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('an approved request for a DIFFERENT role cannot be reused', $q$INSERT INTO role_assignments (user_id, role, request_id) VALUES ('00000000-0000-4000-8000-0000000000a1', 'admin', '00000000-0000-4000-8000-0000000000d1')$q$, '42501', 'serein_app');
SELECT pg_temp.run_as('grant with the matching approved request works', $q$INSERT INTO role_assignments (user_id, role, request_id, granted_by) VALUES ('00000000-0000-4000-8000-0000000000a1', 'auditor', '00000000-0000-4000-8000-0000000000d1', '00000000-0000-4000-8000-0000000000a3')$q$, 'serein_app');
SELECT pg_temp.expect_error('the same request cannot grant twice', $q$INSERT INTO role_assignments (user_id, role, request_id) VALUES ('00000000-0000-4000-8000-0000000000a1', 'auditor', '00000000-0000-4000-8000-0000000000d1')$q$, '23505', 'serein_app');
SELECT pg_temp.run_as('request can be marked applied', $q$UPDATE role_change_requests SET status='applied', applied_at=now() WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, 'serein_app');
SELECT pg_temp.expect_error('applied requests are closed', $q$UPDATE role_change_requests SET decision_comment='edit after the fact' WHERE id='00000000-0000-4000-8000-0000000000d1'$q$, '23514', 'serein_app');
SELECT pg_temp.expect_error('assignment history cannot be rewritten', $q$UPDATE role_assignments SET role='admin' WHERE user_id='00000000-0000-4000-8000-0000000000a1' AND role='auditor'$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('privileged revoke with NO request is blocked', $q$UPDATE role_assignments SET revoked_at = now() WHERE user_id='00000000-0000-4000-8000-0000000000a1' AND role='auditor'$q$, '42501', 'serein_app');
INSERT INTO role_change_requests (id, requester_id, target_id, role, action, reason, expires_at)
  VALUES ('00000000-0000-4000-8000-0000000000d6', '00000000-0000-4000-8000-0000000000a2', '00000000-0000-4000-8000-0000000000a1', 'auditor', 'revoke', 'access no longer needed', now() + interval '1 day');
SELECT pg_temp.run_as('a security_officer approves the revoke', $q$UPDATE role_change_requests SET status='approved', decided_by='00000000-0000-4000-8000-0000000000a3', decided_at=now() WHERE id='00000000-0000-4000-8000-0000000000d6'$q$, 'serein_app');
SELECT pg_temp.run_as('privileged revoke with the approved revoke request works', $q$UPDATE role_assignments SET revoked_at = now(), revoke_request_id='00000000-0000-4000-8000-0000000000d6' WHERE user_id='00000000-0000-4000-8000-0000000000a1' AND role='auditor'$q$, 'serein_app');
SELECT pg_temp.expect_error('a revoked assignment cannot be changed again', $q$UPDATE role_assignments SET revoked_at = now() WHERE user_id='00000000-0000-4000-8000-0000000000a1' AND role='auditor'$q$, '23514', 'serein_app');
SELECT pg_temp.expect_error('only one active assignment per user and role', $q$INSERT INTO role_assignments (user_id, role) VALUES ('00000000-0000-4000-8000-0000000000a2', 'member')$q$, '23505');

-- ---- 8. least privilege for the runtime role --------------------------------
SELECT pg_temp.expect_error('app role cannot DELETE users (soft delete only)', $q$DELETE FROM users$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('app role cannot edit the roles catalogue', $q$INSERT INTO roles (name, privileged, description) VALUES ('root', true, 'x')$q$, '42501', 'serein_app');
SELECT pg_temp.expect_error('app role cannot rewrite checkpoints', $q$INSERT INTO audit_checkpoints (last_event_id, last_hash) VALUES (1, decode(repeat('00', 32), 'hex'))$q$, '42501', 'serein_app');
SELECT pg_temp.run_as('app role can read the chain head and run the verifier', $q$SELECT * FROM audit_chain_head; SELECT * FROM audit_verify()$q$, 'serein_app');
SELECT pg_temp.run_as('app role can take a checkpoint through the definer function', $q$SELECT audit_take_checkpoint()$q$, 'serein_app');

DO $do$ BEGIN RAISE NOTICE '=== ALL T1.1 CHECKS PASSED ==='; END $do$;
