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
| `secrets/api_token` | Operator bearer token for `api.<domain>` and the TUI. |
| `secrets/proxy_api_token` | Dedicated bearer token for egress-proxy control-plane calls. Must differ from `api_token`. |
| `secrets/worker_token` | Control token for runner-to-worker requests. |
| `secrets/token_signing_key` | HMAC key for the short-lived tokens that the runner signs and the egress proxy checks. The worker does not get it. |
| `secrets/vault_key` | Key that encrypts the stored login credentials. Never replace it while the vault exists. |
| `secrets/tunnel_token` | Cloudflare Tunnel token (only for `--profile tunnel`). |
| `secrets/langfuse_secret_key` | Optional: Langfuse secret key. Also set `LANGFUSE_SECRET_KEY_FILE` to its path, `LANGFUSE_ENABLED=true` and `LANGFUSE_PUBLIC_KEY` (see `docs/langfuse-integration.md`). |

On Linux:

```bash
install -d -m 700 deploy/secrets
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/api_token
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/proxy_api_token
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/worker_token
printf '%s\n' "$(openssl rand -base64 48)" > deploy/secrets/token_signing_key
# New installs only: with a new key, an existing vault cannot be read any more.
printf '%s\n' "$(openssl rand -base64 32 | tr '+/' '-_')" > deploy/secrets/vault_key
printf '%s\n' "$(openssl rand -base64 32 | tr -d '/+=' | cut -c1-32)" > deploy/secrets/postgres_password
printf 'postgres:5432:aihacker:aihacker:%s\n' "$(cat deploy/secrets/postgres_password)" > deploy/secrets/pgpass
chmod 600 deploy/secrets/*
```

`deploy/secrets/` is git-ignored. Rotate a token by replacing its file and
restarting the affected services; tokens are read at container start, not
hot-reloaded. The containers run as user 1000, so the files must belong to that
user (`chown 1000 deploy/secrets/*`) or they cannot be read.

### Existing installs: take the vault key out of the vault

Before ADR 022 the key was stored on the same volume as the vault. Copy it before
you start the new version:

```bash
docker run --rm -v kairos_kairos_vault:/vault:ro alpine cat /vault/secrets.key > deploy/secrets/vault_key
chmod 600 deploy/secrets/vault_key
```

Start the new version and check that a stored login still works. Then remove the
old copy, because as long as it is there the vault protects nothing:

```bash
docker run --rm -v kairos_kairos_vault:/vault alpine rm /vault/secrets.key
```

## Image tag

`docker-compose.prod.yml` requires `KAIROS_IMAGE` (platform services) and
`KAIROS_BROWSER_IMAGE` (the separate browser container built from the
`Dockerfile` `browser` target), both as digests, not mutable tags:

```bash
export KAIROS_IMAGE=ghcr.io/owner/kairos@sha256:<digest>
export KAIROS_BROWSER_IMAGE=ghcr.io/owner/kairos-browser@sha256:<digest>
```

The `deploy production` workflow resolves both pushed digests and exports them
for the remote compose invocation. Do not deploy `:latest` by hand.

## What is deliberately absent

- No lab containers or `lab-net`; labs are development-only.
- No MinIO in production: the current Evidence store is the content-addressed
  local object store on the `kairos_objects` volume. MinIO remains a dev
  dependency until an S3-backed `ObjectStore` is implemented and verified.
- No published PostgreSQL, worker or proxy ports.
- No automatic production deploy on push.
