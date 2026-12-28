# Phase 1 internal interfaces (frozen for the walking skeleton)

Status: implementation contract for the Phase 1 vertical slice.
Owner: Application Core. Changes require an ADR and a schema-version note.

The Phase 1 goal is a real product shell, not a Phase 0 viewer: create, persist,
scope, start, pause, resume and cancel an assessment; stream ordered events; run one
policy-approved probe through the egress proxy; store hashed evidence; verify the
audit chain.

## Processes and trust boundaries

| Process | Package | Networks | May talk to |
|---|---|---|---|
| Application API | `api` | `control-net` | browser/TUI, PostgreSQL, object store |
| Workflow runner | `orchestrator` | `control-net`, `worker-net` | PostgreSQL, worker control API |
| Worker control | `workers` | `worker-net` | egress proxy only |
| Egress proxy | `workers` | `control-net`, `worker-net`, `lab-net` | PostgreSQL, labs |
| TUI | `tui` | host | Application API only |

Only `workers` opens sockets to a target. The API and runner never import
`httpx` for a target URL; the runner calls the worker control API, which calls the
proxy. The proxy is the only process that resolves and connects to a lab target.

## Application API (local, token-authenticated)

All paths are relative to `KAIROS_API_URL` (default `http://127.0.0.1:8000`).
`Authorization: Bearer <KAIROS_API_TOKEN>` is required except for `/healthz`.
WebSocket clients send the same header; a token in the URL is refused (ADR 022).

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/healthz` | — | `LivenessReport` (no token) |
| GET | `/health` | — | `SystemHealth` |
| GET | `/assessments` | `limit`, `offset` | `AssessmentListResponse` |
| POST | `/assessments` | `CreateAssessmentRequest` | `AssessmentDetail` (201) |
| GET | `/assessments/{id}` | — | `AssessmentDetail` |
| PUT | `/assessments/{id}/scope` | `ScopeUpdateRequest` | `AssessmentDetail` |
| POST | `/assessments/{id}/auth-profiles` | `AuthProfileDraft` | `AssessmentDetail` |
| POST | `/assessments/{id}/start` | — | `AssessmentDetail` |
| POST | `/assessments/{id}/pause` | `LifecycleRequest` | `AssessmentDetail` |
| POST | `/assessments/{id}/resume` | `LifecycleRequest` | `AssessmentDetail` |
| POST | `/assessments/{id}/cancel` | `CancelAssessmentRequest` | `AssessmentDetail` |
| POST | `/assessments/{id}/policy-check` | `ProbeActionRequest` | `ProbeResponse` (no execution) |
| GET | `/assessments/{id}/tasks` | — | `TaskListResponse` |
| GET | `/assessments/{id}/inventory` | — | `InventorySnapshot` |
| GET | `/assessments/{id}/events` | `since_seq` | `EventPage` |
| WS | `/assessments/{id}/events` | `since_seq` | stream of `OutboxMessage` |
| GET | `/assessments/{id}/evidence` | — | `EvidenceListResponse` |
| GET | `/evidence/{id}` | — | `EvidenceView` |
| GET | `/audit` | `assessment_id`, `limit`, `offset` | `AuditEventListResponse` |
| POST | `/audit/verify` | — | `AuditVerificationResult` |

Errors use `ApiError` with an HTTP status. `RecordNotFound` → 404,
`InvalidTransition` → 409, validation → 422, authorization failure → 401/403.

### Lifecycle

`CREATED → PREFLIGHT → AUTHORIZED → EXECUTION → COMPLETED`

- Start evaluates `policy_engine.validators.engagement_violations` before any
  network action. An expired/unapproved engagement moves to `BLOCKED` with a
  `terminal_reason`; it is never silently started.
- Pause sets `assessments.paused=true`; the runner stops before the next activity.
  Resume clears it. Cancel moves any non-terminal state to `CANCELLED`.
- Every transition writes the assessment row, an audit event and an outbox event in
  one database transaction.
- The runner is idempotent: a restarted runner resumes `PREFLIGHT`, `AUTHORIZED` or
  `EXECUTION` without duplicating a committed task or execution.
- Completion is computed from the refreshed plan. A passive response that reveals a new
  in-scope target creates a new task and prevents `COMPLETED` until that target is executed
  or terminally blocked.

### Discovery and inventory

Only response bytes already captured through the proxy are parsed. The runner verifies the
`EvidenceIntegrity` hashes before parsing the stored proxy envelope; HTML link/form/script
attributes, JSON string values and quoted JS paths are extracted with bounded caps.
Every candidate is resolved relative to the evidence URL, rejected unless it is an explicit
`scheme://host:port` origin, re-checked with `intent_violations` using the current clock,
and emitted only as `PASSIVE` / `anonymous` — authentication workflows are not replayed.
Paths are templated (`{id}`, `{uuid}`, `{ulid}`, `{hash}`) before inventory upsert.
Objects retain the `auth_profile` of the role that actually observed them.

### Event types

Per-assessment outbox sequence starts at 1. The TUI reconnects with
`since_seq=<last seen>` and never misses an event.

- `ASSESSMENT_CREATED`
- `ASSESSMENT_STATE_CHANGED` (payload: `from`, `to`, `reason`)
- `ASSESSMENT_PAUSED`, `ASSESSMENT_RESUMED`, `ASSESSMENT_CANCELLED`
- `PREFLIGHT_STARTED`, `PREFLIGHT_PASSED`, `PREFLIGHT_FAILED`
- `TASK_STATUS_CHANGED` (payload: `task_id`, `from`, `to`)
- `PASSIVE_TARGETS_DISCOVERED` (payload: `count`, `paths`)
- `OBSERVED_TARGET_DISCOVERED` (payload: `task_id`, `origin`, `path`)
- `POLICY_DECISION` (payload: `decision`, `reasons`, `intent_id`)
- `EXECUTION_COMPLETED` (payload: `execution_id`, `status`, `http_status`)
- `EVIDENCE_CAPTURED` (payload: `evidence_id`, `sha256`)
- `INVENTORY_UPDATED` (payload: `evidence_id`, `routes`, `objects`)
- `INVENTORY_REJECTED` (payload: `evidence_id`, `reason`)
- `ASSESSMENT_COMPLETED`, `ASSESSMENT_FAILED`

## Worker control API (`workers.control`)

`POST /preflight` and `POST /execute` are authenticated with
`X-Kairos-Worker-Token: <KAIROS_WORKER_TOKEN>`. `GET /health` is open on the
worker network.

```json
POST /preflight
{"assessment_id": "asmt_...", "origin": "http://aegis-shop:8000"}

200 {"report": { ...PreflightReport... }}
```

```json
POST /execute
{"intent": { ...ActionIntent... }}

200 {
  "execution": { ...ExecutionResult... },
  "evidence": { ...Evidence... } | null,
  "decision": { ...PolicyDecision... }
}
```

The worker stores raw request/response bytes in the shared object store before
returning. It never writes PostgreSQL. It calls the proxy for every request.

## Egress proxy API (`workers.egress_proxy`)

Authenticated with a short-lived signed token in
`Proxy-Authorization: Bearer <token>`. The runner signs the token with
`KAIROS_TOKEN_SIGNING_KEY`, binding `job_id`, destination `scope`, `iat` and
`exp`, and the worker passes it on; the proxy verifies the HMAC-SHA256 signature
and expiry before forwarding. The worker does not have the key.
The proxy never connects to PostgreSQL: it reads rules/state and writes
audit, outbox and traffic records through the control-plane API.

```json
POST /preflight
{"assessment_id": "asmt_...", "origin": "http://aegis-shop:8000"}
```

Loads `EngagementRules` through `GET /proxy/rules/{assessment_id}`, validates the
origin and resolved addresses, and returns a `PreflightReport`-shaped result. It
does not forward.

```json
POST /forward
{
  "assessment_id": "asmt_...",
  "intent": { ...ActionIntent... },
  "headers": {"accept": "*/*"},
  "body_b64": null
}

200 {
  "decision": { ...PolicyDecision... },
  "status": 200,
  "headers": {"content-type": "text/html"},
  "body_b64": "...",
  "request_b64": "...",
  "response_b64": "...",
  "resolved_ips": ["172.29.2.x"],
  "redirect_chain": []
}
```

- Every request and every redirect hop is evaluated by
  `policy_engine.evaluate` with `NetFacts(resolved_ips=..., redirect_depth=...)`.
- A control-plane deny list (environment CIDRs plus hard-coded loopback,
  link-local, multicast and reserved ranges) is enforced before forwarding, so
  the proxy can never reach PostgreSQL, the API or worker/internal services even
  if an engagement rule lists their addresses.
- The proxy consumes one request slot through
  `POST /proxy/assessments/{assessment_id}/requests` before connecting.
  Exhaustion returns `RESOURCE_LIMIT_EXCEEDED`.
- TCP is pinned to the approved resolved address for HTTP and HTTPS while
  preserving the original `Host` header, TLS SNI and certificate validation.
- A request that carries credentials is sent only if it equals the login recorded for
  that profile, which the proxy reads from
  `GET /proxy/assessments/{assessment_id}/auth-profiles/{profile_id}` (ADR 023).
- The proxy writes `POLICY_DECISION` audit events via `POST /proxy/audit`, outbox
  events via `POST /proxy/outbox`, and each exchange via `POST /proxy/traffic`.
  The API persists them; traffic history is exposed through `GET /proxy/traffic`,
  `GET /proxy/traffic/{exchange_id}` and `GET /proxy/traffic/export.har`.

## Database repository boundary

`infrastructure/database/src/aihacker_database/repositories.py` is the only
module that translates contracts to rows. Key calls:

```python
with uow_factory() as uow:
    row = uow.assessments.get(assessment_id)
    rules = uow.assessments.get_rules(assessment_id)
    uow.assessments.transition(
        assessment_id,
        expected=[AssessmentState.PREFLIGHT],
        new_state=AssessmentState.AUTHORIZED,
    )
    uow.tasks.create(task)
    uow.executions.create(result)
    uow.evidence.create(evidence)
    uow.routes.upsert(
        assessment_id=assessment_id,
        method="GET",
        path_template="/api/users/{id}",
        evidence_ref=evidence.evidence_id,
        first_seen_at=evidence.observed_at,
        observed_url=evidence.target.url,
    )
    uow.objects.upsert(
        assessment_id=assessment_id,
        object_type="users",
        object_value="42",
        owning_profile=evidence.context.auth_profile,
        evidence_ref=evidence.evidence_id,
    )
    uow.audit.append(...)
    uow.outbox.append(assessment_id=..., event_type=..., payload=..., created_at=...)
```

`UnitOfWork` commits on context exit. Audit and outbox appends take PostgreSQL
advisory locks, so the audit chain and per-assessment sequence are serialized
across processes. `audit_events` and `evidence` remain append-only at the DB level.

## TUI boundary

`apps/tui/src/tui/client.py` is the only module that talks HTTP/WebSocket. Screens
receive typed contracts from the client and render them. The detail screen shows the
`InventorySnapshot` returned by `GET /assessments/{id}/inventory` alongside tasks and
executions. No screen imports `api`, `orchestrator`, `workers`, `aihacker_database` or
`policy_engine`; the import-linter contract enforces this. The headless check uses a fake
client and must never contact the API.

## Configuration

| Variable | Used by | Default |
|---|---|---|
| `AIHACKER_DATABASE_URL` | API, runner | `postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker` |
| `KAIROS_API_TOKEN` | API, TUI (also `_FILE` variants) | required; dev file `.kairos/api-token` |
| `KAIROS_PROXY_API_TOKEN` | egress proxy, API proxy-service routes (also `_FILE` variants) | required in compose; must differ from the operator token |
| `KAIROS_WORKER_TOKEN` | runner, worker (also `_FILE` variants) | required in compose |
| `KAIROS_TOKEN_SIGNING_KEY` | runner, egress proxy (also `_FILE` variants) | required in compose |
| `KAIROS_LAB_NETWORKS` | API | `172.23.0.0/16`; empty means no `LAB` assessments |
| `KAIROS_PROXY_DENY_LIST` | egress proxy | control-net + worker-net CIDRs in compose |
| `KAIROS_WORKER_URL` | runner, API health | `http://127.0.0.1:8120` |
| `KAIROS_PROXY_URL` | worker | `http://127.0.0.1:8118` |
| `KAIROS_OBJECT_ROOT` | API, worker, runner | `.kairos/objects` |
| `KAIROS_API_URL` | TUI, egress proxy | `http://127.0.0.1:8000` |

No secret value is ever written to logs, API responses, outbox payloads or audit
payloads. Only `secret://...` references cross those boundaries.
