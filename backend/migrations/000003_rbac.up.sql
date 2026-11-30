-- 000003: roles, role assignments, role-change requests, and DB-level separation of duties.
-- Reqs: 1.1.1, 1.1.3, 1.1.4, 1.1.5, 1.1.6 (history kept), 8.5 (reused for config changes).

CREATE TABLE roles (
  name        text PRIMARY KEY CHECK (name ~ '^[a-z_]+$'),
  privileged  boolean NOT NULL,
  description text    NOT NULL
);
INSERT INTO roles (name, privileged, description) VALUES
  ('member',           false, 'Default user: manages their own tasks and account.'),
  ('admin',            true,  'Manages accounts and containment; requests role changes; cannot read the audit log.'),
  ('security_officer', true,  'Approves privileged changes; handles alerts, incidents and access reviews.'),
  ('auditor',          true,  'Read-only access to the audit log, alerts and reviews.');

CREATE TABLE role_change_requests (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  requester_id     uuid        NOT NULL REFERENCES users(id),
  target_id        uuid        NOT NULL REFERENCES users(id),
  role             text        NOT NULL REFERENCES roles(name),
  action           text        NOT NULL,
  reason           text        NOT NULL,
  status           text        NOT NULL DEFAULT 'pending',
  created_at       timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  decided_by       uuid REFERENCES users(id),
  decided_at       timestamptz,
  decision_comment text,
  cancelled_at     timestamptz,
  applied_at       timestamptz,
  CONSTRAINT rcr_not_member      CHECK (role <> 'member'),
  CONSTRAINT rcr_action_valid    CHECK (action IN ('grant','revoke')),
  CONSTRAINT rcr_reason_len      CHECK (char_length(reason) BETWEEN 10 AND 500),
  CONSTRAINT rcr_comment_len     CHECK (decision_comment IS NULL OR char_length(decision_comment) <= 500),
  CONSTRAINT rcr_status_valid    CHECK (status IN ('pending','approved','rejected','expired','cancelled','applied')),
  CONSTRAINT rcr_expiry          CHECK (expires_at > created_at),
  -- Separation of duties, layer 1 (the service enforces it too, and so does the trigger below):
  -- whoever decides is neither the requester nor the target.
  CONSTRAINT rcr_separation_of_duties CHECK (decided_by IS NULL OR (decided_by <> requester_id AND decided_by <> target_id)),
  CONSTRAINT rcr_decision_consistent CHECK (
       (status IN ('pending','expired','cancelled') AND decided_by IS NULL)
    OR (status IN ('approved','rejected','applied') AND decided_by IS NOT NULL AND decided_at IS NOT NULL))
);
CREATE INDEX rcr_pending ON role_change_requests (created_at) WHERE status = 'pending';

CREATE TABLE role_assignments (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id            uuid        NOT NULL REFERENCES users(id),
  role               text        NOT NULL REFERENCES roles(name),
  granted_at         timestamptz NOT NULL DEFAULT now(),
  granted_by         uuid REFERENCES users(id),                     -- NULL = system / bootstrap
  request_id         uuid REFERENCES role_change_requests(id),      -- approved grant request
  revoked_at         timestamptz,
  revoke_request_id  uuid REFERENCES role_change_requests(id)       -- approved revoke request
);
CREATE UNIQUE INDEX ra_one_active_per_role ON role_assignments (user_id, role) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX ra_request_used_once   ON role_assignments (request_id)        WHERE request_id IS NOT NULL;
CREATE UNIQUE INDEX ra_revoke_used_once    ON role_assignments (revoke_request_id) WHERE revoke_request_id IS NOT NULL;
CREATE INDEX ra_by_user ON role_assignments (user_id) WHERE revoked_at IS NULL;

CREATE FUNCTION has_active_role(uid uuid, r text) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM role_assignments a
                  WHERE a.user_id = uid AND a.role = r AND a.revoked_at IS NULL)
$$;

-- Layer 2: state machine + approver eligibility enforced by the database.
CREATE FUNCTION rcr_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE needed text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' THEN
      RAISE EXCEPTION 'new role requests must start as pending' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  IF (NEW.requester_id, NEW.target_id, NEW.role, NEW.action, NEW.reason, NEW.created_at, NEW.expires_at)
     IS DISTINCT FROM
     (OLD.requester_id, OLD.target_id, OLD.role, OLD.action, OLD.reason, OLD.created_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'role request fields are immutable' USING ERRCODE = '42501';
  END IF;

  IF OLD.status IN ('rejected','expired','cancelled','applied') THEN
    RAISE EXCEPTION 'role request is closed' USING ERRCODE = '23514';
  END IF;

  IF NEW.status <> OLD.status AND NOT (
        (OLD.status = 'pending'  AND NEW.status IN ('approved','rejected','expired','cancelled'))
     OR (OLD.status = 'approved' AND NEW.status = 'applied')) THEN
    RAISE EXCEPTION 'illegal role request transition % -> %', OLD.status, NEW.status USING ERRCODE = '23514';
  END IF;

  IF OLD.status = 'pending' AND NEW.status IN ('approved','rejected') THEN
    -- Privileged changes are approved by a security_officer; if the requester or the target is
    -- a security_officer, an admin approves instead. The decider must also be an active user.
    needed := CASE WHEN has_active_role(NEW.requester_id, 'security_officer')
                     OR has_active_role(NEW.target_id,    'security_officer')
                   THEN 'admin' ELSE 'security_officer' END;
    IF NEW.decided_by IS NULL OR NOT has_active_role(NEW.decided_by, needed) THEN
      RAISE EXCEPTION 'the decider must hold the % role', needed USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.decided_by AND u.status = 'active') THEN
      RAISE EXCEPTION 'the decider account is not active' USING ERRCODE = '42501';
    END IF;
    IF OLD.expires_at <= now() THEN
      RAISE EXCEPTION 'role request has expired' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER rcr_guard_trg BEFORE INSERT OR UPDATE ON role_change_requests
  FOR EACH ROW EXECUTE FUNCTION rcr_guard();

-- Layer 3: the runtime role cannot grant or revoke a privileged role without an approved request.
-- Owner/superuser (bootstrap of the first accounts) is not a runtime role and may do so.
CREATE FUNCTION ra_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE priv boolean; req role_change_requests%ROWTYPE; want_action text; req_id uuid;
BEGIN
  SELECT privileged INTO priv FROM roles WHERE name = NEW.role;

  IF TG_OP = 'UPDATE' THEN
    IF (NEW.user_id, NEW.role, NEW.granted_at, NEW.granted_by, NEW.request_id)
       IS DISTINCT FROM (OLD.user_id, OLD.role, OLD.granted_at, OLD.granted_by, OLD.request_id) THEN
      RAISE EXCEPTION 'role assignment history is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'role assignment is already revoked' USING ERRCODE = '23514';
    END IF;
    IF NEW.revoked_at IS NULL THEN
      RETURN NEW;                       -- nothing is being revoked
    END IF;
  END IF;

  IF is_runtime_role() AND priv THEN
    IF TG_OP = 'INSERT' THEN
      want_action := 'grant';  req_id := NEW.request_id;
    ELSE
      want_action := 'revoke'; req_id := NEW.revoke_request_id;
    END IF;
    SELECT * INTO req FROM role_change_requests WHERE id = req_id;
    IF NOT FOUND
       OR req.status <> 'approved'
       OR req.action <> want_action
       OR req.target_id <> NEW.user_id
       OR req.role <> NEW.role THEN
      RAISE EXCEPTION 'privileged role changes require a matching approved request' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ra_guard_trg BEFORE INSERT OR UPDATE ON role_assignments
  FOR EACH ROW EXECUTE FUNCTION ra_guard();
