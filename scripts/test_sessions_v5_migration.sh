#!/usr/bin/env bash
set -euo pipefail

legacy_schema="CREATE TABLE users (id UUID PRIMARY KEY); CREATE TABLE sessions (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID NOT NULL REFERENCES users(id), data JSONB NOT NULL DEFAULT '{}', expires_at TIMESTAMPTZ NOT NULL);"
empty_database=trapezia_sessions_migration_empty
nonempty_database=trapezia_sessions_migration_nonempty

createdb "$empty_database"
psql -X -q -v ON_ERROR_STOP=1 -d "$empty_database" -c "$legacy_schema"
psql -X -q -v ON_ERROR_STOP=1 -d "$empty_database" \
  < resources/postgres_sessions_v5_migration.sql

test "$(psql -X -Aqt -d "$empty_database" -c \
  "SELECT count(*) FROM information_schema.columns WHERE table_name = 'sessions' AND column_name = 'id_digest'")" = 1
test "$(psql -X -Aqt -d "$empty_database" -c \
  "SELECT count(*) FROM information_schema.columns WHERE table_name = 'sessions' AND column_name IN ('id', 'user_id')")" = 0

createdb "$nonempty_database"
psql -X -q -v ON_ERROR_STOP=1 -d "$nonempty_database" -c "$legacy_schema
  INSERT INTO users VALUES ('00000000-0000-0000-0000-000000000001');
  INSERT INTO sessions(user_id, expires_at) VALUES ('00000000-0000-0000-0000-000000000001', now() + interval '1 day');"

if psql -X -q -v ON_ERROR_STOP=1 -d "$nonempty_database" \
  < resources/postgres_sessions_v5_migration.sql >/dev/null 2>&1; then
  echo "non-empty legacy sessions migration unexpectedly succeeded" >&2
  exit 1
fi

test "$(psql -X -Aqt -d "$nonempty_database" -c \
  "SELECT count(*) FROM sessions")" = 1
