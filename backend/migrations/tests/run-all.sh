#!/usr/bin/env bash
# Full T1.1 database test run (strict: any failure stops it with a non-zero exit code).
#
#   fresh DB -> migrate up -> 69 checks -> concurrency -> migrate down -> assert clean
#            -> migrate up again -> 69 checks again
#
# Uses standard libpq variables for the connection (PGHOST, PGPORT, PGUSER, PGPASSWORD).
# The user must be a superuser (it creates a database and roles); never point this at real data.
#
#   PGHOST=localhost PGUSER=postgres PGPASSWORD=... ./tests/run-all.sh
set -euo pipefail

DB=${DB:-serein_test}
HERE=$(cd "$(dirname "$0")" && pwd)
MIG=$(cd "$HERE/.." && pwd)

psql_admin() { psql -X -q -v ON_ERROR_STOP=1 -d postgres "$@"; }
psql_db()    { psql -X -q -v ON_ERROR_STOP=1 -d "$DB" "$@"; }

up()   { local f; for f in $(ls "$MIG"/*.up.sql   | sort);    do psql_db -1 -f "$f" >/dev/null; echo "  up   $(basename "$f")"; done; }
down() { local f; for f in $(ls "$MIG"/*.down.sql | sort -r); do psql_db -1 -f "$f" >/dev/null; echo "  down $(basename "$f")"; done; }

checks() {
  local out
  if ! out=$(psql_db -f "$HERE/t1_1_checks.sql" 2>&1); then echo "$out" | tail -20; echo "FAIL: checks"; exit 1; fi
  local pass fail
  pass=$(grep -c 'PASS:' <<<"$out" || true); fail=$(grep -c 'FAIL:' <<<"$out" || true)
  grep -q 'ALL T1.1 CHECKS PASSED' <<<"$out" || { echo "$out" | tail -20; echo "FAIL: final marker missing"; exit 1; }
  [ "$fail" -eq 0 ] || { echo "FAIL: $fail failing checks"; exit 1; }
  echo "  checks: $pass passed, 0 failed"
}

fresh() { psql_admin -c "DROP DATABASE IF EXISTS $DB" -c "CREATE DATABASE $DB"; }

echo "[1/6] fresh database + migrate up";  fresh; up
echo "[2/6] schema checks";                 checks
echo "[3/6] concurrency";                   fresh; up; PSQL="psql -X -d $DB" "$HERE/concurrency.sh"
echo "[4/6] migrate down (full rollback)";  down
left=$(psql_db -At -c "SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='public')
                           + (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')")
[ "$left" -eq 0 ] || { echo "FAIL: $left objects left in schema public after rollback"; exit 1; }
echo "  schema public is empty after rollback"
echo "[5/6] migrate up again";              up
echo "[6/6] schema checks again";           checks
echo "ALL DATABASE TESTS PASSED"
