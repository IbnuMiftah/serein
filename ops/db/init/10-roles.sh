#!/bin/sh
# Runs ONCE, when the Postgres data volume is first created (docker-entrypoint-initdb.d).
# Creates the least-privilege LOGIN role the API connects as. The password comes from the
# environment and is never written to a file or printed. To re-run: docker compose down -v.
set -eu
: "${SEREIN_APP_PASSWORD:?SEREIN_APP_PASSWORD must be set (see .env.example)}"
if [ "${#SEREIN_APP_PASSWORD}" -lt 24 ]; then
  echo "SEREIN_APP_PASSWORD must be at least 24 characters" >&2
  exit 1
fi

psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_pw="$SEREIN_APP_PASSWORD" -v dbname="$POSTGRES_DB" <<'SQL'
-- Create the role if it does not exist (migration 000001 skips creation when it is already here).
SELECT format('CREATE ROLE serein_app LOGIN PASSWORD %L', :'app_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serein_app') \gexec

ALTER ROLE serein_app LOGIN PASSWORD :'app_pw';
ALTER ROLE serein_app SET statement_timeout = '30s';
ALTER ROLE serein_app SET lock_timeout = '5s';
ALTER ROLE serein_app SET idle_in_transaction_session_timeout = '30s';

-- Only the runtime role may connect (the owner/superuser always can).
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'dbname') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO serein_app', :'dbname') \gexec
SQL
