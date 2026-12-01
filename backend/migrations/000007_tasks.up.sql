-- 000007: user-owned tasks and allow-listed task attachments.
-- Reqs: 2.1.2, 4.1.1, 4.1.2, 4.1.4.

CREATE TABLE tasks (
  id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id   uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title      text        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  notes      text        NOT NULL DEFAULT '' CHECK (char_length(notes) <= 5000),
  due_at     timestamptz,
  done       boolean     NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);

CREATE INDEX tasks_by_owner_created ON tasks (owner_id, created_at DESC) WHERE deleted_at IS NULL;

CREATE TRIGGER tasks_updated_at BEFORE UPDATE ON tasks
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE task_attachments (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id       uuid        NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  owner_id      uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  original_name text        NOT NULL CHECK (char_length(original_name) BETWEEN 1 AND 255),
  storage_name  text        NOT NULL UNIQUE,
  content_type  text        NOT NULL CHECK (content_type IN ('image/png','image/jpeg','application/pdf','text/plain')),
  size_bytes    integer     NOT NULL CHECK (size_bytes BETWEEN 1 AND 2097152),
  sha256_hex    text        NOT NULL CHECK (char_length(sha256_hex) = 64),
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX task_attachments_by_task ON task_attachments (task_id, owner_id, created_at DESC);

GRANT SELECT, INSERT, UPDATE, DELETE ON tasks, task_attachments TO serein_app;
