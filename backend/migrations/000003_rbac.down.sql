DROP TABLE IF EXISTS role_assignments;
DROP TABLE IF EXISTS role_change_requests;
DROP FUNCTION IF EXISTS ra_guard();
DROP FUNCTION IF EXISTS rcr_guard();
DROP FUNCTION IF EXISTS has_active_role(uuid, text);
DROP TABLE IF EXISTS roles;
