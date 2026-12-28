# Deploying the API at `api.<domain>` (Cloudflare)

This is a deployment runbook for the **existing** Application API. It does not
add new endpoints, and it does not weaken any invariant: lab targets stay on
the internal `lab-net`, the worker stays network-isolated, and the API remains
token-authenticated behind the edge.

The hostname `api.<domain>` is a convention. Replace `<domain>` with the zone
you actually control.

## 1. Topology

```
Internet
   │  HTTPS 443
   ▼
Cloudflare (TLS, WAF, rate limiting, optional Access)
   │  Cloudflare Tunnel (outbound-only) or an origin you control
   ▼
cloudflared / reverse proxy on the Docker host
   │  127.0.0.1:8000
   ▼
kairos api container ── control-net ── postgres, minio
   │
   └── worker-net ── egress-proxy ── lab-net (internal, no route out)
```

The API must **never** be published on a public interface directly. Bind it to
loopback (default `KAIROS_API_HOST=127.0.0.1`) and let the tunnel/reverse proxy
be the only listener with a route to it.

Cloudflare Tunnel is preferred over opening a public origin port because the
API has no public IP, no inbound firewall hole, and the origin can stay on a
private host. A proxied DNS record pointing at a public origin works too, but
then the origin firewall must allow only Cloudflare ranges and the origin must
terminate or accept TLS correctly.

## 2. DNS and TLS

1. Add the zone to Cloudflare and set the authoritative nameservers.
2. Create a **proxied** DNS record:
   - Type `CNAME`
   - Name `api`
   - Target `<tunnel-id>.cfargotunnel.com` (Tunnel), or your origin host name
   - Proxy status: **Proxied** (orange cloud)
3. Set SSL/TLS mode to **Full (strict)**. Do not use Flexible; it would put
   plaintext between Cloudflare and the origin.
4. Enable **Always Use HTTPS** and HSTS once the hostname is verified.
5. Keep the origin certificate/credentials out of the repository. Store them in
   the host secret store or GitHub Secrets, never in `docker-compose.dev.yml`.

## 3. Cloudflare Tunnel (recommended)

Install `cloudflared` on the Docker host (not in a lab container) and create a
named tunnel:

```bash
cloudflared tunnel login
cloudflared tunnel create kairos-api
cloudflared tunnel route dns kairos-api api.<domain>
```

`~/.cloudflared/config.yml`:

```yaml
tunnel: kairos-api
credentials-file: /etc/cloudflared/<tunnel-id>.json
ingress:
  - hostname: api.<domain>
    service: http://127.0.0.1:8000
  - service: http_status:404
```

Run it as a service (or a dedicated container on the host network). The tunnel
is outbound-only, which matches the "no inbound holes" posture.

Do not route `api.<domain>` to any lab service. Lab containers stay exclusively
on `lab-net` with no host ports (ADR 009).

## 4. Edge policy (Cloudflare)

Configure these before announcing the hostname:

| Control | Setting |
|---|---|
| TLS | Full (strict), min TLS 1.2 (1.3 preferred) |
| WAF | Managed OWASP ruleset enabled; log then block |
| Rate limiting | Rule on `api.<domain>/assessments*`: e.g. 60 requests/minute per IP, action block with a 429 |
| Bot Fight Mode | On, unless it interferes with automation you control |
| Access (optional) | Service token or SSO in front of the hostname if operators are humans; keep the API bearer token as defence in depth |
| Caching | Bypass cache for the API hostname (all responses are `no-store`) |
| Request body | Edge body limit at or below `KAIROS_API_MAX_REQUEST_BYTES` |

The application also enforces its own limits (see `docs/public-api.md` §6).
Edge limits are the coarse public guard; the application limits protect the
process even if the edge is misconfigured.

## 5. Application configuration

The production stack is `docker-compose.prod.yml`. It publishes only
`127.0.0.1:${KAIROS_API_PORT:-8000}`, runs the API/runner/worker/proxy from a
published image (`KAIROS_IMAGE`, a digest in practice), runs a separate browser
container (`KAIROS_BROWSER_IMAGE`, built from the `Dockerfile` `browser` target)
on an internal network shared only with the worker, and reads database and
control tokens from Docker secrets. There is no lab network and no source bind
mount.

Create the secret files described in `deploy/README.md`, then:

```bash
export KAIROS_IMAGE=ghcr.io/owner/kairos@sha256:<digest>
export KAIROS_BROWSER_IMAGE=ghcr.io/owner/kairos-browser@sha256:<digest>
docker compose -f docker-compose.prod.yml run --rm api alembic upgrade head
docker compose -f docker-compose.prod.yml up -d --wait api runner worker egress-proxy browser
# Optional outbound-only public edge:
docker compose -f docker-compose.prod.yml --profile tunnel up -d cloudflared
```

Operational limits are plain environment values (no secrets):

```dotenv
KAIROS_API_PORT=8000
KAIROS_API_RATE_LIMIT_PER_MINUTE=600
KAIROS_API_RATE_LIMIT_BURST=120
KAIROS_API_MAX_REQUEST_BYTES=1048576
KAIROS_CORS_ORIGINS=https://app.<domain>
KAIROS_WORKER_ID=worker-1
```

- The API binds `0.0.0.0` **inside** the container and is published only on the
  host loopback. The tunnel/reverse proxy is the only public listener.
- `KAIROS_API_TRUST_FORWARDED_FOR=true` is set in the production compose file
  because of that loopback binding. If you change the topology so the API can
  be reached directly, set it to `false`.
- Database access uses `PGPASSFILE` (`secrets/pgpass`) and a passwordless DSN;
  no password is rendered into a Compose environment block.
- Rotate the API token by replacing `secrets/api_token` and restarting the API.
  Rotate the proxy token by replacing `secrets/proxy_api_token` and restarting
  the API and egress-proxy together. Rotate `worker_token` by replacing the file and restarting
  runner and worker together. Rotate `token_signing_key` by replacing the file
  and restarting runner and egress-proxy together. None is hot-reloaded.
- `secrets/vault_key` is different: it must stay the same as long as the vault
  exists, because the stored credentials can be read only with it. Back it up
  apart from the `kairos_vault` volume. When it is missing, the API and worker
  refuse to start instead of making a new one.
- The token is a secret: do not put it in a workflow log, issue, screenshot or
  shell history.

## 6. GitHub Secrets and CI/CD

Store deployment values as GitHub **Secrets** (never in the repo):

| Secret | Purpose |
|---|---|
| `CLOUDFLARE_API_TOKEN` | Zone-scoped token for DNS/tunnel automation |
| `CLOUDFLARE_ACCOUNT_ID` | Account that owns the tunnel |
| `CLOUDFLARE_ZONE_ID` | Zone that owns `api.<domain>` |
| `KAIROS_PUBLIC_API_URL` | `https://api.<domain>`, used by smoke checks |
| `KAIROS_API_TOKEN` | Operator token used by post-deploy smoke checks |
| `KAIROS_DEPLOY_HOST` / `KAIROS_DEPLOY_USER` | SSH target |
| `KAIROS_DEPLOY_SSH_KEY` | Deploy key |
| `KAIROS_DEPLOY_KNOWN_HOSTS` | Pinned `known_hosts` entry for the host |

Repository variables:

| Variable | Purpose |
|---|---|
| `KAIROS_DEPLOY_PATH` | Checkout path on the host (default `/opt/kairos`) |
| `KAIROS_MONITORING_ENABLED` | Set `true` **after** production secrets exist |

The scheduled `monitor` workflow is gated on `KAIROS_MONITORING_ENABLED`; once
enabled, a missing URL/token or a failing readiness check fails the run.

`.github/workflows/deploy.yml` is the manual deployment path:

1. Requires the `production` GitHub Environment approval.
2. Builds and pushes the platform image and the `browser` target to GHCR by
   digest (`ghcr.io/<owner>/<repo>@sha256:...` and
   `ghcr.io/<owner>/<repo>-browser@sha256:...`; the name is lowercased in the job).
3. Copies the deploy key to an ephemeral runner and verifies the host against
   the pinned `KAIROS_DEPLOY_KNOWN_HOSTS` (no `ssh-keyscan`).
4. On the host: `docker compose pull`, `alembic upgrade head`,
   `up -d --wait api runner worker egress-proxy browser`, then `ps`.
5. Runs `scripts/check_public_api.py` against `KAIROS_PUBLIC_API_URL`; a
   non-200 `/readyz`, a missing `401` or a damaged audit log fails the job.

It never runs on push. A failed step cannot report a partial rollout as
deployed.

The production host also needs Docker, `cloudflared` (or the `tunnel` compose
profile), the checkout of `docker-compose.prod.yml`, and the secret files from
`deploy/README.md`. The GitHub runner only orchestrates them; it holds no
standing database credentials.

## 7. Post-deploy verification

```bash
curl -fsS https://api.<domain>/healthz
curl -fsS https://api.<domain>/readyz -H "Authorization: Bearer $KAIROS_API_TOKEN"
curl -fsS https://api.<domain>/health -H "Authorization: Bearer $KAIROS_API_TOKEN"
curl -fsS -X POST https://api.<domain>/audit/verify \
  -H "Authorization: Bearer $KAIROS_API_TOKEN"

curl -fsS https://api.<domain>/assessments?limit=1 \
  -H "Authorization: Bearer $KAIROS_API_TOKEN"

# Expected: 401, proving the protected surface is not accidentally public
curl -sS -o /dev/null -w '%{http_code}\n' https://api.<domain>/assessments
```

`/readyz` must be 200 with `"ready": true`. If it is 503, inspect the `checks`
object: `database`, `object_store`, `egress_proxy`. `/audit/verify` must answer
`"valid": true`. Do not bypass a failing check to make a deployment look
successful.

## 8. Operations and rollback

- **Health monitoring:** schedule `GET /healthz` every minute from an external
  monitor and alert on two consecutive failures. It needs no token. The
  `monitor` workflow holds the token and also checks readiness and the audit log.
  Treat TLS and certificate expiry as alerts too.
- **Logs:** the API logs request metadata, not credentials. Keep TLS
  termination and access logs at the edge; do not enable body logging.
- **Rollback:** redeploy the previous image tag and keep the database migration
  forward-only (Alembic downgrade only on a verified backup). Readiness gates
  the cutover.
- **Token compromise:** revoke the edge route or rotate the token first, then
  investigate. Audit events and the hash chain are append-only and survive
  rotation.

## 9. What this document does not claim

- No DNS record, tunnel or Cloudflare rule has been created from this
  repository. The steps above are the deployment procedure, not evidence that a
  deployment exists.
- `docker-compose.prod.yml` and `.github/workflows/deploy.yml` are deployable
  artifacts. Neither has been executed against a real host, and no secret in
  the table above exists in this repository.
- The API has a single operator bearer token. Cloudflare Access can add an
  identity layer, but this repository does not implement OIDC, tenant isolation
  or per-user API keys.
