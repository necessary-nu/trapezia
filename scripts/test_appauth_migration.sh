#!/usr/bin/env bash
set -euo pipefail

empty_database=trapezia_migration_empty
nonempty_database=trapezia_migration_nonempty

createdb "$empty_database"
psql -X -q -v ON_ERROR_STOP=1 -d "$empty_database" -c \
  'CREATE TABLE appauth (id UUID PRIMARY KEY, name TEXT NOT NULL, description TEXT, token TEXT NOT NULL, meta JSONB NOT NULL, expires_at TIMESTAMPTZ);'
psql -X -q -v ON_ERROR_STOP=1 -d "$empty_database" \
  < resources/postgres_appauth_v3_migration.sql

test "$(psql -X -Aqt -d "$empty_database" -c \
  "SELECT count(*) FROM information_schema.tables WHERE table_name = 'appauth_credentials'")" = 1
test "$(psql -X -Aqt -d "$empty_database" -c \
  "SELECT count(*) FROM information_schema.columns WHERE table_name IN ('appauth', 'appauth_credentials') AND column_name = 'token'")" = 0

createdb "$nonempty_database"
psql -X -q -v ON_ERROR_STOP=1 -d "$nonempty_database" -c \
  "CREATE TABLE appauth (id UUID PRIMARY KEY, name TEXT NOT NULL, description TEXT, token TEXT NOT NULL, meta JSONB NOT NULL, expires_at TIMESTAMPTZ); INSERT INTO appauth VALUES ('00000000-0000-0000-0000-000000000001', 'legacy', NULL, 'plaintext', '{}'::jsonb, NULL);"

if psql -X -q -v ON_ERROR_STOP=1 -d "$nonempty_database" \
  < resources/postgres_appauth_v3_migration.sql >/dev/null 2>&1; then
  echo "non-empty legacy migration unexpectedly succeeded" >&2
  exit 1
fi

test "$(psql -X -Aqt -d "$nonempty_database" -c \
  "SELECT count(*) FROM information_schema.columns WHERE table_name = 'appauth' AND column_name = 'token'")" = 1
