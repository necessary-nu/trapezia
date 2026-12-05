#!/usr/bin/env bash
set -euo pipefail

migration_schema=trapezia_users_v4_migration_test

cleanup() {
  psql -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS ${migration_schema} CASCADE" >/dev/null
}
trap cleanup EXIT

cleanup
psql -v ON_ERROR_STOP=1 -c "CREATE SCHEMA ${migration_schema}"

PGOPTIONS="-c search_path=${migration_schema},public" psql -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username CITEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    meta JSONB NOT NULL DEFAULT '{}'
);

INSERT INTO users (username, password_hash)
VALUES ('migration-user', '$argon2id$preserved-verbatim');
SQL

PGOPTIONS="-c search_path=${migration_schema},public" \
  psql -v ON_ERROR_STOP=1 < resources/postgres_users_v4_migration.sql

test "$(PGOPTIONS="-c search_path=${migration_schema},public" psql -Atc \
  "SELECT password_hash FROM user_passwords JOIN users ON users.id = user_passwords.user_id WHERE username = 'migration-user'")" \
  = '$argon2id$preserved-verbatim'

test "$(psql -Atc \
  "SELECT count(*) FROM information_schema.columns WHERE table_schema = '${migration_schema}' AND table_name = 'users' AND column_name = 'password_hash'")" \
  = 0

test "$(psql -Atc \
  "SELECT count(*) FROM information_schema.tables WHERE table_schema = '${migration_schema}' AND table_name IN ('user_passwords', 'passkey_accounts', 'passkeys', 'auth_ceremonies')")" \
  = 4
