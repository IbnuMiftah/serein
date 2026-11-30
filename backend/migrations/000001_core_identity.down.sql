DROP TABLE IF EXISTS policy_acceptances;
DROP TABLE IF EXISTS verification_codes;
DROP TABLE IF EXISTS credentials;
DROP TABLE IF EXISTS users;
DROP FUNCTION IF EXISTS set_updated_at();
DROP FUNCTION IF EXISTS is_runtime_role();
-- The cluster-wide role serein_app is intentionally kept (it may be used by other databases).
