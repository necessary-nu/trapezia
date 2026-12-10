#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd -- "${script_dir}/.." && pwd)"
cd "$repository_root"

postgres_image="${TRAPEZIA_POSTGRES_IMAGE:-postgres:19}"
redis_image="${TRAPEZIA_REDIS_IMAGE:-redis:8}"
container_name="trapezia-postgres-test-${PPID}-$$-${RANDOM}"
redis_container_name="trapezia-redis-test-${PPID}-$$-${RANDOM}"
container_started=false
redis_started=false

cleanup() {
  local exit_status=$?
  trap - EXIT INT TERM
  if [[ "$container_started" == true ]]; then
    docker rm --force "$container_name" >/dev/null 2>&1 || true
  fi
  if [[ "$redis_started" == true ]]; then
    docker rm --force "$redis_container_name" >/dev/null 2>&1 || true
  fi
  exit "$exit_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required to run the PostgreSQL integration tests" >&2
  exit 1
fi

echo "Starting isolated PostgreSQL test container from ${postgres_image}"
docker run --detach --rm \
  --name "$container_name" \
  --env POSTGRES_PASSWORD=postgres \
  --publish 127.0.0.1::5432 \
  "$postgres_image" >/dev/null
container_started=true

for attempt in {1..60}; do
  if docker exec "$container_name" pg_isready --host 127.0.0.1 --username postgres --dbname postgres \
    >/dev/null 2>&1; then
    break
  fi
  if [[ "$attempt" == 60 ]]; then
    echo "PostgreSQL did not become ready" >&2
    docker logs "$container_name" >&2
    exit 1
  fi
  sleep 1
done

database_port="$(docker inspect \
  --format '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' \
  "$container_name")"
database_url="postgresql://postgres:postgres@127.0.0.1:${database_port}/postgres"

echo "Starting isolated Redis test container from ${redis_image}"
docker run --detach --rm \
  --name "$redis_container_name" \
  --publish 127.0.0.1::6379 \
  "$redis_image" >/dev/null
redis_started=true

for attempt in {1..60}; do
  if [[ "$(docker exec "$redis_container_name" redis-cli ping 2>/dev/null)" == PONG ]]; then
    break
  fi
  if [[ "$attempt" == 60 ]]; then
    echo "Redis did not become ready" >&2
    docker logs "$redis_container_name" >&2
    exit 1
  fi
  sleep 1
done

redis_port="$(docker inspect \
  --format '{{(index (index .NetworkSettings.Ports "6379/tcp") 0).HostPort}}' \
  "$redis_container_name")"
redis_url="redis://127.0.0.1:${redis_port}"

postgres_psql() {
  docker exec --interactive "$container_name" \
    psql -X --username postgres --dbname postgres -v ON_ERROR_STOP=1 "$@"
}

postgres_query() {
  postgres_psql -Aqt -c "$1"
}

postgres_psql < resources/postgres_setup.sql
postgres_psql < resources/postgres_appauth_roles.sql
postgres_psql < resources/postgres_passkey_roles.sql
postgres_psql < resources/postgres_github_roles.sql
postgres_psql < resources/postgres_session_roles.sql
postgres_psql <<'SQL'
CREATE ROLE contract_verifier LOGIN PASSWORD 'contract' IN ROLE trapezia_appauth_verifier;
CREATE ROLE contract_manager LOGIN PASSWORD 'contract' IN ROLE trapezia_appauth_manager;
SQL
postgres_psql \
  -v verifier_login=contract_verifier \
  -v manager_login=contract_manager \
  -v database=postgres \
  < resources/postgres_appauth_login_settings.sql

test "$(postgres_query "SELECT has_table_privilege('trapezia_appauth_verifier', 'appauth_credentials', 'SELECT')")" = t
test "$(postgres_query "SELECT has_table_privilege('trapezia_appauth_verifier', 'appauth_credentials', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_column_privilege('trapezia_appauth_manager', 'appauth_credentials', 'revoked_at', 'UPDATE')")" = t
test "$(postgres_query "SELECT has_column_privilege('trapezia_appauth_manager', 'appauth_credentials', 'token_digest', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_table_privilege('trapezia_passkey_runtime', 'auth_ceremonies', 'DELETE')")" = t
test "$(postgres_query "SELECT has_column_privilege('trapezia_passkey_runtime', 'passkeys', 'credential', 'UPDATE')")" = t
test "$(postgres_query "SELECT has_column_privilege('trapezia_passkey_runtime', 'passkeys', 'user_id', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_table_privilege('trapezia_passkey_runtime', 'passkeys', 'DELETE')")" = f
test "$(postgres_query "SELECT has_table_privilege('trapezia_github_runtime', 'github_login_flows', 'DELETE')")" = t
test "$(postgres_query "SELECT has_table_privilege('trapezia_github_runtime', 'github_login_flows', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_column_privilege('trapezia_github_runtime', 'github_identities', 'last_login_at', 'UPDATE')")" = t
test "$(postgres_query "SELECT has_column_privilege('trapezia_github_runtime', 'github_identities', 'user_id', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_table_privilege('trapezia_github_runtime', 'github_identities', 'DELETE')")" = f
test "$(postgres_query "SELECT has_table_privilege('trapezia_github_runtime', 'users', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_column_privilege('trapezia_session_runtime', 'sessions', 'expires_at', 'UPDATE')")" = t
test "$(postgres_query "SELECT has_column_privilege('trapezia_session_runtime', 'sessions', 'data', 'UPDATE')")" = f
test "$(postgres_query "SELECT has_column_privilege('trapezia_session_runtime', 'sessions', 'id_digest', 'UPDATE')")" = f
test "$(docker exec --env PGPASSWORD=contract "$container_name" \
  psql -X -Aqt --username contract_verifier --dbname postgres -c 'SHOW statement_timeout')" = 2s
test "$(docker exec --env PGPASSWORD=contract "$container_name" \
  psql -X -Aqt --username contract_manager --dbname postgres -c 'SHOW statement_timeout')" = 5s

echo "Running PostgreSQL application-auth contract"
TEST_DATABASE_URL="$database_url" \
TEST_VERIFIER_DATABASE_URL="postgresql://contract_verifier:contract@127.0.0.1:${database_port}/postgres" \
TEST_MANAGER_DATABASE_URL="postgresql://contract_manager:contract@127.0.0.1:${database_port}/postgres" \
  cargo test --locked --test appauth_postgres -- --ignored

echo "Running PostgreSQL passkey contracts"
TEST_DATABASE_URL="$database_url" \
  cargo test --locked --features passkey --test passkey_postgres -- --ignored

echo "Running Redis session, magic-link, and BankID order contracts"
TEST_REDIS_URL="$redis_url" \
  cargo test --locked --features redis,bankid --test redis_contracts -- --ignored

echo "Running PostgreSQL password contracts"
TEST_DATABASE_URL="$database_url" \
  cargo test --locked --test password_postgres -- --ignored

echo "Running PostgreSQL session contracts"
TEST_DATABASE_URL="$database_url" \
  cargo test --locked --test session_postgres -- --ignored

echo "Running PostgreSQL GitHub login contracts"
TEST_DATABASE_URL="$database_url" \
  cargo test --locked --features github --test github_postgres -- --ignored

# The migration tests intentionally invoke the PostgreSQL command-line tools.
# Export wrappers so they execute inside this container; no host psql install is needed.
psql() {
  docker exec --interactive \
    --env "PGOPTIONS=${PGOPTIONS-}" \
    "$container_name" psql -U postgres "$@"
}

createdb() {
  docker exec --interactive "$container_name" createdb -U postgres "$@"
}

export container_name
export -f psql createdb

echo "Running identity and passkey migration contract"
bash scripts/test_users_v4_migration.sh

echo "Running fail-closed application-auth migration contract"
bash scripts/test_appauth_migration.sh

echo "Running fail-closed session migration contract"
bash scripts/test_sessions_v5_migration.sh

echo "All Docker-backed PostgreSQL and Redis tests passed"
