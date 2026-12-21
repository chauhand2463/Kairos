# Production deployment files

This directory holds the **inputs** for `docker-compose.prod.yml`. It never
contains committed credentials.

## Secrets (never committed)

Create these files by hand on the Docker host (or mount them from your secret
manager) before `docker compose -f docker-compose.prod.yml up`:

| File | Content |
|---|---|
| `secrets/postgres_password` | Password for the `aihacker` database role. |
| `secrets/pgpass` | `postgres:5432:aihacker:aihacker:<same password>` (libpq passfile). |
| `secrets/api_token` | Operator bearer token for `api.<domain>` and egress-proxy control-plane calls. |
| `secrets/worker_token` | Control token for runner-to-worker requests. |
| `secrets/token_signing_key` | HMAC key for short-lived signed worker-to-proxy tokens. |
| `secrets/tunnel_token` | Cloudflare Tunnel token (only for `--profile tunnel`). |

On Linux:

```bash
install -d -m 700 deploy/secrets
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/api_token
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/worker_token
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/token_signing_key
printf '%s\n' "$(openssl rand -base64 32 | tr -d '/+=' | cut -c1-32)" > deploy/secrets/postgres_password
printf 'postgres:5432:aihacker:aihacker:%s\n' "$(cat deploy/secrets/postgres_password)" > deploy/secrets/pgpass
chmod 600 deploy/secrets/*
```

`deploy/secrets/` is git-ignored. Rotate a token by replacing its file and
restarting the affected services; tokens are read at container start, not
hot-reloaded.

## Image tag

`docker-compose.prod.yml` requires `KAIROS_IMAGE` and should be a digest, not a
mutable tag:

```bash
export KAIROS_IMAGE=ghcr.io/owner/kairos@sha256:<digest>
```

The `deploy production` workflow resolves the pushed digest and exports it for
the remote compose invocation. Do not deploy `:latest` by hand.

## What is deliberately absent

- No lab containers or `lab-net`; labs are development-only.
- No MinIO in production: the current Evidence store is the content-addressed
  local object store on the `kairos_objects` volume. MinIO remains a dev
  dependency until an S3-backed `ObjectStore` is implemented and verified.
- No published PostgreSQL, worker or proxy ports.
- No automatic production deploy on push.
