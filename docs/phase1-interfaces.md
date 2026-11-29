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
`Authorization: Bearer <KAIROS_API_TOKEN>` is required except for `/health`.
WebSocket clients pass `?token=<token>`.

| Method | Path | Request | Response |
|---|---|---|---|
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
| WS | `/assessments/{id}/events` | `since_seq`, `token` | stream of `OutboxMessage` |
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

Authenticated with `X-Kairos-Worker-Token`.

```json
POST /preflight
{"assessment_id": "asmt_...", "origin": "http://aegis-shop:8000"}
```

Loads `EngagementRules` from PostgreSQL, validates the origin and resolved
addresses, and returns a `PreflightReport`-shaped result. It does not forward.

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
- The proxy atomically consumes one request slot from
  `assessments.requests_used` before connecting. Exhaustion returns
  `RESOURCE_LIMIT_EXCEEDED`.
- The proxy pins the connection to an allowed resolved address for HTTP and
  preserves the original `Host` header. HTTPS uses the original hostname and
  records that fact in metadata; DNS pinning for TLS is a Phase 2 hardening item.
- The proxy writes a `POLICY_DECISION` audit event for every allow/deny.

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
| `AIHACKER_DATABASE_URL` | API, runner, proxy | `postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker` |
| `KAIROS_API_TOKEN` | API, TUI | required; dev file `.kairos/api-token` |
| `KAIROS_WORKER_TOKEN` | worker, proxy | required in compose |
| `KAIROS_WORKER_URL` | runner, API health | `http://127.0.0.1:8120` |
| `KAIROS_PROXY_URL` | worker | `http://127.0.0.1:8118` |
| `KAIROS_OBJECT_ROOT` | API, worker | `.kairos/objects` |
| `KAIROS_API_URL` | TUI | `http://127.0.0.1:8000` |

No secret value is ever written to logs, API responses, outbox payloads or audit
payloads. Only `secret://...` references cross those boundaries.
