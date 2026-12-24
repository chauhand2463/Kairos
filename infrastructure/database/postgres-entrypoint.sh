#!/bin/bash
# postgres entrypoint wrapper: self-heals glibc collation-version mismatches.
#
# The pgvector/pgvector:pg16 image ships a glibc whose collation version may
# differ from the one used to create the databases in a persisted postgres_data
# volume (for example after an image upgrade changed the OS collation version
# while the volume persisted). PostgreSQL then refuses to CREATE DATABASE from
# template1, which breaks Temporal auto-setup.
#
# This wrapper starts the official postgres entrypoint, refreshes the collation
# version of postgres and template1 once the server accepts connections, then
# hands the foreground back to postgres. Idempotent and safe on every start: a
# database whose collation already matches the OS is left untouched.
set -euo pipefail

USER="${POSTGRES_USER:-aihacker}"
DB="${POSTGRES_DB:-aihacker}"
export PGPASSWORD="${POSTGRES_PASSWORD:-aihacker_dev_only}"

# Launch the official postgres entrypoint in the background.
/usr/local/bin/docker-entrypoint.sh postgres &
PG_PID=$!

# Forward signals so a docker stop reaches postgres directly.
term_handler() { kill -TERM "$PG_PID" 2>/dev/null || true; }
trap term_handler TERM INT

# Wait for the server to accept connections.
for _ in $(seq 1 60); do
  if pg_isready -h localhost -U "$USER" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# Refresh collation versions so CREATE DATABASE from template1 works again.
# Connect as POSTGRES_USER (a superuser) over TCP; peer auth on the local
# socket would require an OS user matching the DB role name, which does not
# exist here (only POSTGRES_USER exists).
refresh() {
  local db="$1"
  for _ in $(seq 1 10); do
    if psql -h localhost -U "$USER" -d "$db" -v ON_ERROR_STOP=1 \
        -c "ALTER DATABASE \"$db\" REFRESH COLLATION VERSION" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

refresh postgres   >/dev/null 2>&1 || true
refresh template1  >/dev/null 2>&1 || true

# Hand the foreground back to postgres so docker signals reach it directly.
wait "$PG_PID"
