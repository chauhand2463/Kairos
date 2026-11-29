#!/usr/bin/env bash
# Reset the AI Hacker benchmark labs to a known state.
#
# Restarts the stateless Aegis Shop targets (vulnerable and fixed), which
# rebuild their deterministic in-memory seed data. Prints guidance for Juice
# Shop and crAPI, whose reset semantics differ. Safe and idempotent: it never
# deletes volumes and never stops the platform infrastructure.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-$REPO_ROOT/docker-compose.dev.yml}"

printf '%s\n' "AI Hacker lab reset (safe, idempotent)"
printf '%s\n' "Compose file: $COMPOSE_FILE"
printf '\n'

if [ ! -f "$COMPOSE_FILE" ]; then
  printf '%s\n' "ERROR: compose file not found: $COMPOSE_FILE" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' "ERROR: docker CLI not found on PATH." >&2
  exit 1
fi

printf '%s\n' "Restarting stateless Aegis Shop targets (deterministic in-memory seed)..."
if ! docker compose -f "$COMPOSE_FILE" restart aegis-shop aegis-shop-fixed; then
  printf '\n%s\n' "Restart failed. Start the lab stack first, then rerun this script:" >&2
  printf '  docker compose -f "%s" up -d\n' "$COMPOSE_FILE" >&2
  exit 1
fi

cat <<EOF

Aegis Shop reset complete (lab-net internal-only via egress-proxy, ADR 009).
  vulnerable: http://aegis-shop:8000        (AEGIS_FIXED=0)
  fixed:      http://aegis-shop-fixed:8000  (AEGIS_FIXED=1)

Juice Shop (http://juice-shop:3000)
  Its SQLite state lives in the container writable layer, so a plain
  restart does NOT reset it. Recreate the container from the image:
    docker compose -f "$COMPOSE_FILE" rm -sfv juice-shop
    docker compose -f "$COMPOSE_FILE" up -d juice-shop

crAPI (http://crapi-web:80)
  State lives in named Postgres and MongoDB volumes, so a restart does
  NOT reset it. For a destructive crAPI-only reset, remove the crAPI
  volumes (never the platform postgres_data or minio_data volumes):
    docker compose -f "$COMPOSE_FILE" rm -sf crapi-identity crapi-workshop crapi-community crapi-web crapi-postgres crapi-mongodb
    docker volume ls   # find the *_crapi_postgres_data and *_crapi_mongo_data names
    docker volume rm <project>_crapi_postgres_data <project>_crapi_mongo_data
    docker compose -f "$COMPOSE_FILE" up -d crapi-identity crapi-workshop crapi-community crapi-web

Done.
EOF
