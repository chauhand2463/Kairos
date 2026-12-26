# Public Application API (`api.<domain>`)

The Kairos Application API is a token-authenticated control plane. It is the
only supported way to drive assessments from outside the host, and it is
published under the dedicated hostname `api.<domain>` behind Cloudflare.

> This document describes the surface that exists in `services/api`. It does
> not claim any endpoint that is not registered in
> `services/api/src/api/app.py`.

## 1. Transport and authentication

| Property | Value |
|---|---|
| Base URL | `https://api.<domain>` |
| Scheme | HTTPS only at the edge (Cloudflare ends TLS) |
| Auth header | `Authorization: Bearer <KAIROS_API_TOKEN>` |
| WebSocket auth | The same `Authorization` header. A token in the URL is refused, because servers and proxies write URLs to their logs |
| Error shape | `{"code": "...", "message": "...", "details": {}}` (`contracts.ApiError`) |

The token is compared in constant time. When no token is configured, **every**
authenticated request is denied. Tokens are read from `KAIROS_API_TOKEN` or
`KAIROS_API_TOKEN_FILE`; never commit or paste a real token into a shell
history, issue or log.

Only `/healthz` works without a token, so a load balancer can probe it. It says
that the process runs and nothing else. `/health` and `/readyz` describe the
system and query the database and the proxy, so they need the token and count
towards the rate limit.

## 2. Probes

```bash
# Liveness: process only, never contacts a dependency
curl -sS https://api.<domain>/healthz

# Readiness: database + object store + egress proxy.
# Returns HTTP 503 when not ready; never a misleading 200.
curl -sS -i https://api.<domain>/readyz -H "Authorization: Bearer $KAIROS_TOKEN"

# Detailed operational health (counts and booleans only)
curl -sS https://api.<domain>/health -H "Authorization: Bearer $KAIROS_TOKEN"

# Check the whole audit log. This reads every audit event, so the pages above
# do not do it: `/health` answers `"audit_chain_valid": null`, meaning not checked.
curl -sS -X POST https://api.<domain>/audit/verify -H "Authorization: Bearer $KAIROS_TOKEN"
```

`/readyz` response (abridged):

```json
{
  "service": "kairos-api",
  "status": "ready",
  "ready": true,
  "checks": {
    "database": true,
    "object_store": true,
    "egress_proxy": true
  },
  "version": "0.1.0"
}
```

A failing check sets `ready: false` and returns **503**. A crashed or partial
run is never reported as healthy.

## 3. Assessment lifecycle

```bash
export KAIROS_API="https://api.<domain>"
export KAIROS_TOKEN="$(cat .kairos/api-token)"   # never echo this value

# Create (authorization is mandatory and must expire in the future)
curl -sS -X POST "$KAIROS_API/assessments" \
  -H "Authorization: Bearer $KAIROS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Aegis Shop baseline",
    "target_origins": ["http://aegis-shop:8000"],
    "allowed_paths": ["/", "/api/"],
    "excluded_paths": ["/admin"],
    "approved_by": "security-owner",
    "expires_at": "2026-12-31T23:59:00Z",
    "permitted_profiles": ["anonymous"],
    "scan_profile": "PASSIVE"
  }'

# List / detail
curl -sS "$KAIROS_API/assessments" -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS "$KAIROS_API/assessments/<assessment_id>" -H "Authorization: Bearer $KAIROS_TOKEN"

# Lifecycle (start takes no body; pause/resume/cancel take a JSON body)
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/start"  -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/pause"  -H "Authorization: Bearer $KAIROS_TOKEN" -H "Content-Type: application/json" -d '{"reason": "operator paused"}'
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/resume" -H "Authorization: Bearer $KAIROS_TOKEN" -H "Content-Type: application/json" -d '{}'
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/cancel" -H "Authorization: Bearer $KAIROS_TOKEN" -H "Content-Type: application/json" -d '{"reason": "operator cancelled"}'

# Read-only work products
curl -sS "$KAIROS_API/assessments/<assessment_id>/tasks"      -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS "$KAIROS_API/assessments/<assessment_id>/inventory"  -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS "$KAIROS_API/assessments/<assessment_id>/evidence"   -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS "$KAIROS_API/assessments/<assessment_id>/findings"   -H "Authorization: Bearer $KAIROS_TOKEN"
# Agent proposals are SUSPECTED only; they are never findings until evidence
# and the differential validator confirm them.
curl -sS "$KAIROS_API/assessments/<assessment_id>/hypotheses" -H "Authorization: Bearer $KAIROS_TOKEN"
```

`start` re-checks authorization, scope expiry and per-profile policy before any
worker connection. A denied start returns the same `ApiError` shape and writes
an audit event.

### Lab or real world

`engagement_type` decides what an assessment may reach:

| Type | Allowed targets | Needed |
|---|---|---|
| `LAB` (default) | Private names and addresses inside `KAIROS_LAB_NETWORKS` (default `172.23.0.0/16`, the lab network of the dev compose file; empty in production, so `LAB` is refused there) | nothing more |
| `REAL_WORLD` | Any origin in scope | `program_name`, `authorization_source` and `evidence_of_authorization` |

`evidence_of_authorization` must be a link to the program or permission, or the
reference of a document, such as `contract-2026-014.pdf`. Placeholder words and
example addresses are refused. The API cannot judge whether the proof is genuine:
the operator sees it again before the start, and it is written to the audit log.

A name that resolves to an address outside the rules, or to none, ends the start as
`BLOCKED` with the reason. The egress proxy checks the address again on every request.

### Forms are sent once

An action that can change something on the target is sent at most once. When its
answer is lost, the result is `VALIDATION_INCONCLUSIVE`, the action is not
repeated, and the assessment ends as `COMPLETED_WITH_LIMITATIONS`.

### Scan profiles

`scan_profile` is additive in risk, not a free-form intensity knob:

| Profile | Maximum allowed action risk |
|---|---|
| `PASSIVE` | `PASSIVE` |
| `ACTIVE` | `CONTROLLED` |
| `DEEP` | `CONTROLLED` |
| `WEAPONIZED` | `STATE_CHANGING` (still requires `constraints.state_modification=true`) |

The policy engine is the authority. A client cannot raise the ceiling by
sending a higher `scan_profile` value alone, and `WEAPONIZED` additionally
requires the explicit authorization opt-in.

Profiles deeper than `PASSIVE` only run deterministic active probes whose
category is both allowed and not prohibited. The default constraints include
both active-probe categories (`injection` and `access_control`). Creating a
non-`PASSIVE` assessment whose constraints leave neither category effectively
allowed is rejected, and start is blocked if a previously stored rule set has
the same mismatch, so an active profile can never silently degrade to passive.

## 4. Scope, auth profiles and dry-run policy checks

```bash
# Replace scope (does not execute anything)
curl -sS -X PUT "$KAIROS_API/assessments/<assessment_id>/scope" \
  -H "Authorization: Bearer $KAIROS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "target": {
      "origins": ["http://aegis-shop:8000"],
      "allowed_paths": ["/", "/api/"],
      "excluded_paths": ["/admin"]
    }
  }'

# Declare an authenticated profile at creation or later. The username and
# password are write-only seed values: the API converts them to secret://
# references immediately and never returns them.
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/auth-profiles" \
  -H "Authorization: Bearer $KAIROS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "profile_id": "user_a",
    "name": "Primary test user",
    "role": "user",
    "login_type": "UI_FORM",
    "login_url": "http://aegis-shop:8000/login",
    "login_method": "POST",
    "username_field": "username",
    "password_field": "password",
    "username": "seed-user",
    "password": "seed-password",
    "session_token_source": "COOKIE",
    "session_token_name": "aegis_session",
    "session_header": "Cookie",
    "session_probe_path": "/api/me"
  }'

# Dry-run policy check: no connection is opened
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/policy-check" \
  -H "Authorization: Bearer $KAIROS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"origin": "http://aegis-shop:8000", "path": "/api/orders", "method": "GET"}'
```

Every stored credential is a `secret://` reference. The write-only seed fields
on `AuthProfileDraft` are the only place a literal credential is accepted, and
they are immediately replaced with references; read models never echo them.

The login is sent once per assessment, also in a `PASSIVE` scan; no other form is. The
login page and the session check page must be inside the scope, otherwise the profile is
refused. For a cookie session, `session_header_template` defaults to
`<session_token_name>={value}`. If a login fails, the assessment ends as
`COMPLETED_WITH_LIMITATIONS` and names the user. Pages that need a hidden form token, a
second factor or single sign-on are not supported (ADR 023).

## 5. Evidence, audit and events

```bash
# Single evidence record
curl -sS "$KAIROS_API/evidence/<evidence_id>" -H "Authorization: Bearer $KAIROS_TOKEN"

# Audit listing and hash-chain verification
curl -sS "$KAIROS_API/audit?assessment_id=<assessment_id>" -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS -X POST "$KAIROS_API/audit/verify" -H "Authorization: Bearer $KAIROS_TOKEN"

# Ordered outbox replay (resumable)
curl -sS "$KAIROS_API/assessments/<assessment_id>/events?since_seq=0" \
  -H "Authorization: Bearer $KAIROS_TOKEN"

# Live stream
websocat -H "Authorization: Bearer $KAIROS_TOKEN" \
  "wss://api.<domain>/assessments/<assessment_id>/events"
```

Evidence responses expose redacted previews and object references, never raw
credential bytes. If the audit chain does not verify, `/audit/verify` reports
that explicitly, and the post-deploy check and the monitor fail.

### Reports and finding replay

```bash
# Generate one immutable report artifact (JSON is the default format)
curl -sS -X POST "$KAIROS_API/assessments/<assessment_id>/reports" \
  -H "Authorization: Bearer $KAIROS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"format": "JSON"}'

# List stored artifacts and fetch one with integrity status
curl -sS "$KAIROS_API/assessments/<assessment_id>/reports" \
  -H "Authorization: Bearer $KAIROS_TOKEN"
curl -sS "$KAIROS_API/assessments/<assessment_id>/reports/<report_id>" \
  -H "Authorization: Bearer $KAIROS_TOKEN"

# Reconstruct one finding from stored records only
curl -sS "$KAIROS_API/assessments/<assessment_id>/findings/<finding_id>/replay" \
  -H "Authorization: Bearer $KAIROS_TOKEN"
```

Supported formats are `JSON`, `SARIF`, `MARKDOWN`, `HTML` and `PDF`. The
platform image ships PDF support (the `pdf` extra plus the native Pango/Cairo
libraries); self-hosted deployments without them get an explicit unavailability
error instead of a silent format downgrade. An incomplete assessment always
produces `complete: false` with explicit limitations, and no report renders an
incomplete run as clean.

Finding replay reads persisted records: validation results (`validation_results`,
append-only), agent runs (`agent_runs`) and model calls (`model_calls`) are
attributed when stored. For legacy rows that predate this persistence, the replay
says so through explicit limitation codes
(`VALIDATION_RECORD_RECONSTRUCTED`, `AGENT_PROVENANCE_NOT_RECORDED`,
`MODEL_PROVENANCE_NOT_RECORDED`) instead of inventing provenance.

## 6. Abuse controls

The API applies, in order, before a request reaches a router:

1. **Body cap** — `KAIROS_API_MAX_REQUEST_BYTES` (default 1 MiB). Oversized
   bodies get `413 PAYLOAD_TOO_LARGE`; write methods without a
   `Content-Length` get `411 LENGTH_REQUIRED`.
2. **Per-identity token bucket** — `KAIROS_API_RATE_LIMIT_PER_MINUTE`
   (default 600) with burst `KAIROS_API_RATE_LIMIT_BURST` (default 120).
   Exceeding it returns `429 RATE_LIMITED` with `Retry-After`.
3. **Security headers** — `nosniff`, `DENY` framing, `no-referrer`,
   restrictive `permissions-policy`, `cache-control: no-store`.

Client identity comes from the socket peer unless
`KAIROS_API_TRUST_FORWARDED_FOR=true`. Only set that when the service is
reachable exclusively through a proxy you control (Cloudflare Tunnel or an
equivalent trusted hop); otherwise a client can spoof the header.

The edge must enforce the same or tighter limits. See
`docs/deployment-cloudflare.md`.

## 7. Error codes

Errors always use `contracts.ApiError`. Common codes on this surface:
`UNAUTHORIZED`, `FORBIDDEN`, `NOT_FOUND`, `VALIDATION_ERROR`, `CONFLICT`,
`POLICY_DENIED`, `RATE_LIMITED`, `PAYLOAD_TOO_LARGE`, `LENGTH_REQUIRED`,
`SERVICE_UNAVAILABLE`.

## 8. Not implemented here

- OAuth/OIDC user identity, multi-tenant API keys and per-key scopes. Today
  there is one operator token; use Cloudflare Access in front of the hostname
  if you need an identity layer before the token.
- A public OpenAPI-based SDK. `GET /openapi.json` is served by FastAPI, but
  treat it as an internal contract until a versioned client is published.
- Write access to findings. Findings are produced by the deterministic
  pipeline and are never editable over HTTP.
