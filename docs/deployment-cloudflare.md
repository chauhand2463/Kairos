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

Set these on the API service (environment or an untracked env file):

```dotenv
KAIROS_API_HOST=127.0.0.1
KAIROS_API_PORT=8000
KAIROS_API_TOKEN_FILE=/run/secrets/kairos-api-token
KAIROS_API_RATE_LIMIT_PER_MINUTE=600
KAIROS_API_RATE_LIMIT_BURST=120
KAIROS_API_MAX_REQUEST_BYTES=1048576
# Only true because traffic arrives via the Cloudflare Tunnel / trusted proxy.
KAIROS_API_TRUST_FORWARDED_FOR=true
KAIROS_CORS_ORIGINS=https://app.<domain>
```

- `KAIROS_API_TRUST_FORWARDED_FOR=true` is safe **only** when the API cannot be
  reached except through the trusted proxy. If you are unsure, leave it `false`;
  the socket peer is then used.
- Rotate `KAIROS_API_TOKEN` by writing a new token file and restarting the API.
  Rotation is not hot-reload, so plan a short controlled window.
- The token is a secret: do not put it in a workflow log, issue, screenshot or
  shell history.

## 6. GitHub Secrets and CI/CD

Store deployment values as GitHub **Secrets** (never in the repo):

| Secret | Purpose |
|---|---|
| `CLOUDFLARE_API_TOKEN` | Zone-scoped token for DNS/tunnel automation |
| `CLOUDFLARE_ACCOUNT_ID` | Account that owns the tunnel |
| `CLOUDFLARE_ZONE_ID` | Zone that owns `api.<domain>` |
| `KAIROS_API_TOKEN` | Operator token used by post-deploy smoke checks |
| `KAIROS_DEPLOY_HOST` / `KAIROS_DEPLOY_USER` | SSH target, if deploying |
| `KAIROS_DEPLOY_SSH_KEY` | Deploy key, if deploying |

Also set the repository **variable** `KAIROS_MONITORING_ENABLED=true` after the
production secrets exist. The scheduled `monitor` workflow is gated on it so a
repository without a deployment does not produce false alarms; once enabled, a
missing URL/token or a failing readiness check fails the run.

Use GitHub **Environments** (e.g. `production`) with required reviewers for the
deploy job. The CI workflow already gates on lint, types, unit tests, integration
tests and schema compatibility; deployment runs only after those are green.

The deploy job should:

1. Build the image from the pinned `Dockerfile`.
2. Run migrations (`uv run alembic upgrade head`) as an explicit step.
3. Restart the API and the tunnel connection.
4. Poll `https://api.<domain>/healthz` then `https://api.<domain>/readyz`
   until ready, with a bounded number of attempts. A 503 is a failure, not a
   warning.
5. Run one authenticated read (e.g. `GET /assessments?limit=1`) with the
   operator token to prove authn and the database path work end to end.
6. Fail the deployment if any step fails; never report "deployed" for a
   partial rollout.

## 7. Post-deploy verification

```bash
curl -fsS https://api.<domain>/healthz
curl -fsS https://api.<domain>/readyz
curl -fsS https://api.<domain>/health

curl -fsS https://api.<domain>/assessments?limit=1 \
  -H "Authorization: Bearer $KAIROS_API_TOKEN"

# Expected: 401, proving the protected surface is not accidentally public
curl -sS -o /dev/null -w '%{http_code}\n' https://api.<domain>/assessments
```

`/readyz` must be 200 with `"ready": true`. If it is 503, inspect the `checks`
object: `database`, `audit_chain`, `object_store`, `egress_proxy`. Do not bypass
a failing readiness check to make a deployment look successful.

## 8. Operations and rollback

- **Health monitoring:** schedule `GET /readyz` every minute from an external
  monitor and alert on two consecutive failures. Treat TLS and certificate
  expiry as alerts too.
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
- No deploy workflow in `.github/workflows/ci.yml` pushes to production. The
  workflow validates build/deploy readiness; a real deploy needs the secrets
  above and an environment approval.
- The API has a single operator bearer token. Cloudflare Access can add an
  identity layer, but this repository does not implement OIDC, tenant isolation
  or per-user API keys.
