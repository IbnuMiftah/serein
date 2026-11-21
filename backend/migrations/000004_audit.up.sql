-- 000004: tamper-evident audit log. The hash is computed INSIDE the database so the application
-- cannot forge, skip or reorder it. Reqs: 2.1.1, 2.3.1 (details are ciphertext), 2.3.2.

CREATE TABLE audit_chain_head (
  id            smallint PRIMARY KEY CHECK (id = 1),
  last_event_id bigint      NOT NULL,
  last_hash     bytea       NOT NULL CHECK (octet_length(last_hash) = 32),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
INSERT INTO audit_chain_head (id, last_event_id, last_hash) VALUES (1, 0, decode(repeat('00', 32), 'hex'));

CREATE TABLE audit_events (
  id             bigint PRIMARY KEY,         -- assigned by the chain trigger UNDER the head lock, never by a sequence
  ts             timestamptz NOT NULL DEFAULT clock_timestamp(),
  actor_id       uuid,                       -- no FK on purpose: audit rows outlive accounts
  actor_name     text        NOT NULL DEFAULT '',
  ip             inet,
  user_agent     text,
  action         text        NOT NULL,
  resource       text        NOT NULL DEFAULT '',
  outcome        text        NOT NULL,
  correlation_id text        NOT NULL DEFAULT '',
  details_enc    bytea,                      -- AES-256-GCM envelope made by the app; never plaintext
  key_id         text,
  prev_hash      bytea       NOT NULL,
  hash           bytea       NOT NULL UNIQUE,
  CONSTRAINT audit_action_format CHECK (action ~ '^[a-z0-9_.]+$' AND char_length(action) <= 80),
  CONSTRAINT audit_outcome_valid CHECK (outcome IN ('success','denied','failure'))
);
CREATE INDEX audit_by_ts ON audit_events (ts);
CREATE INDEX audit_by_actor ON audit_events (actor_id, ts);

-- One canonical encoding for the hash: a JSON array (so no delimiter-injection games),
-- UTC timestamp with microseconds, and the hex of the ciphertext.
CREATE FUNCTION audit_event_hash(prev bytea, p_id bigint, p_ts timestamptz, p_actor uuid, p_actor_name text,
                                 p_ip inet, p_ua text, p_action text, p_resource text, p_outcome text,
                                 p_corr text, p_details bytea, p_key_id text)
RETURNS bytea LANGUAGE sql STABLE AS $$
  SELECT sha256(prev || convert_to(jsonb_build_array(
           p_id,
           to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
           coalesce(p_actor::text, ''), p_actor_name, coalesce(host(p_ip), ''), coalesce(p_ua, ''),
           p_action, p_resource, p_outcome, p_corr,
           coalesce(encode(p_details, 'hex'), ''), coalesce(p_key_id, '')
         )::text, 'UTF8'))
$$;

-- Runs as the table owner so the app role never needs UPDATE on the chain head.
CREATE FUNCTION audit_events_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE head audit_chain_head%ROWTYPE;
BEGIN
  SELECT * INTO head FROM audit_chain_head WHERE id = 1 FOR UPDATE;   -- serialises writers: one chain
  NEW.id        := head.last_event_id + 1;                            -- id order == chain order, even under concurrency
  NEW.ts        := clock_timestamp();                                 -- caller-supplied ts is ignored
  NEW.prev_hash := head.last_hash;
  NEW.hash      := audit_event_hash(NEW.prev_hash, NEW.id, NEW.ts, NEW.actor_id, NEW.actor_name, NEW.ip,
                                    NEW.user_agent, NEW.action, NEW.resource, NEW.outcome,
                                    NEW.correlation_id, NEW.details_enc, NEW.key_id);
  UPDATE audit_chain_head SET last_event_id = NEW.id, last_hash = NEW.hash, updated_at = now() WHERE id = 1;
  RETURN NEW;
END $$;
CREATE TRIGGER audit_events_chain_trg BEFORE INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_chain();

-- Append-only, layer 1: triggers block UPDATE/DELETE/TRUNCATE even for the table owner.
-- (Layer 2: the app role has no such privileges. Layer 3: the hash chain exposes any bypass.)
CREATE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '42501';
END $$;
CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();

-- Daily checkpoints are exported OUTSIDE this database (see the backup/ops tasks). A full chain
-- rewrite by someone with owner rights is caught by comparing against an exported checkpoint.
CREATE TABLE audit_checkpoints (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  taken_at      timestamptz NOT NULL DEFAULT now(),
  last_event_id bigint      NOT NULL,
  last_hash     bytea       NOT NULL CHECK (octet_length(last_hash) = 32)
);
CREATE TRIGGER audit_checkpoints_no_change BEFORE UPDATE OR DELETE ON audit_checkpoints
  FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_checkpoints_no_truncate BEFORE TRUNCATE ON audit_checkpoints
  FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();

CREATE FUNCTION audit_take_checkpoint() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE head audit_chain_head%ROWTYPE; cid bigint;
BEGIN
  SELECT * INTO head FROM audit_chain_head WHERE id = 1;
  INSERT INTO audit_checkpoints (last_event_id, last_hash) VALUES (head.last_event_id, head.last_hash)
    RETURNING id INTO cid;
  RETURN cid;
END $$;

-- Walks the whole chain. Returns the first broken event id and a reason.
CREATE FUNCTION audit_verify()
RETURNS TABLE (valid boolean, events_checked bigint, first_broken_id bigint, reason text)
LANGUAGE plpgsql STABLE AS $$
DECLARE r audit_events%ROWTYPE; c audit_checkpoints%ROWTYPE; head audit_chain_head%ROWTYPE;
        expected_prev bytea := decode(repeat('00', 32), 'hex'); n bigint := 0; last_id bigint := 0;
BEGIN
  FOR r IN SELECT * FROM audit_events ORDER BY id LOOP
    n := n + 1;
    IF r.prev_hash <> expected_prev THEN
      RETURN QUERY SELECT false, n, r.id, 'prev_hash does not match the previous event (an event was removed or reordered)'::text;
      RETURN;
    END IF;
    IF r.hash <> audit_event_hash(r.prev_hash, r.id, r.ts, r.actor_id, r.actor_name, r.ip, r.user_agent,
                                  r.action, r.resource, r.outcome, r.correlation_id, r.details_enc, r.key_id) THEN
      RETURN QUERY SELECT false, n, r.id, 'hash mismatch (the event was altered)'::text;
      RETURN;
    END IF;
    expected_prev := r.hash;
    last_id := r.id;
  END LOOP;

  SELECT * INTO head FROM audit_chain_head WHERE id = 1;
  IF head.last_hash <> expected_prev OR head.last_event_id <> last_id THEN
    RETURN QUERY SELECT false, n, NULL::bigint, 'chain head does not match the last event (trailing events were removed)'::text;
    RETURN;
  END IF;

  FOR c IN SELECT * FROM audit_checkpoints ORDER BY id LOOP
    IF NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.id = c.last_event_id AND e.hash = c.last_hash) THEN
      RETURN QUERY SELECT false, n, c.last_event_id, 'a checkpoint does not match the chain (history was rewritten)'::text;
      RETURN;
    END IF;
  END LOOP;

  RETURN QUERY SELECT true, n, NULL::bigint, ''::text;
END $$;
