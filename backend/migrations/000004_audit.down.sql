-- Audit tables are append-only by design; dropping them is a deliberate owner action.
DROP FUNCTION IF EXISTS audit_verify();
DROP FUNCTION IF EXISTS audit_take_checkpoint();
DROP TABLE IF EXISTS audit_checkpoints;
DROP TABLE IF EXISTS audit_events;
DROP FUNCTION IF EXISTS audit_events_chain();
DROP FUNCTION IF EXISTS audit_event_hash(bytea, bigint, timestamptz, uuid, text, inet, text, text, text, text, text, bytea, text);
DROP FUNCTION IF EXISTS audit_append_only();
DROP TABLE IF EXISTS audit_chain_head;
