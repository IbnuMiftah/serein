// Package testdb gives integration tests a throwaway PostgreSQL database with the real migrations applied.
//
// It is imported only from _test.go files. Tests skip (not fail) when SEREIN_TEST_ADMIN_URL is unset, so
// `go test ./...` works on a machine without a database:
//
//	SEREIN_TEST_ADMIN_URL="postgres://postgres:pw@localhost:5432/postgres?sslmode=disable" go test ./...
//
// The URL must belong to a superuser: the helper creates and drops its own database (serein_test_xxxxxx) and
// never touches any other database or any role.
//
// Env.App connects as the superuser but runs SET ROLE serein_app on every connection, so every privilege
// check is enforced exactly as it is for the real API. Env.Admin is the superuser itself, for setup,
// inspection and deliberate tampering.
package testdb
