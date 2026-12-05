# AI Hacker / Kairos — Build Status

> **The one status file. Update this, don't create more.**
> Last verified: **2026-12-05** · Windows dev box · Phase **0 complete**, Phase **1 walking skeleton implemented**,
> recipe-driven authenticated workflows, additive scan profiles, model gateway, tool registry
> and public-API hardening implemented and gate-verified locally.
> Source of truth for intent: `CLAUDE.md`, `docs/AI_Hacker_Architecture_Blueprint.md`,
> `docs/AI_Hacker_Phase_Build_Plan_and_Knowledge_Ingestion.md`.

---

## 1. At a glance

Phase 0 is complete. Phase 1 now has a real local walking skeleton: a token-authenticated
Application API, a deterministic local durable runner, an isolated worker, a scope-aware
egress proxy, hashed evidence storage, bounded evidence-driven passive discovery with a
route/parameter/form/object inventory, declarative authenticated login with secret-reference-only
sessions and evidence-backed replay, ordered outbox events and an API-backed Textual shell. The old
read-only Phase 0 viewer (`apps/tui/src/tui/phase0.py` and
`tests/unit/test_tui_phase0.py`) has been deleted.

**Temporal is not running.** ADR 002 remains the target architecture; ADR 010 records the
explicit decision to use `local-durable-runner` for this phase. API `/health` reports
`workflow_engine: "local-durable-runner"`; it must never be read as Temporal.

| Area | State | Where |
|---|---|---|
| 0 · Foundation, contracts, policy, DB, skills, labs, ADRs 001–009 | **Done** | `contracts/`, `services/policy_engine/`, `infrastructure/database/`, `skills/`, `labs/`, `docs/adr/` |
| A · Schema export + compatibility gate | **Done** | `scripts/export_schemas.py`, `scripts/check_schema_compat.py`, `contracts/schemas/` |
| B · Database + append-only triggers | **Done** | `infrastructure/database/` |
| C · RoE validators + core Protocols | **Done** | `services/policy_engine/`, `contracts/interfaces.py`, `contracts/fakes.py` |
| D · Skill manifest v1 + fixtures | **Done** | `contracts/skill.py`, `skills/` |
| E · Lab bring-up (internal only) | **Done** | `docker-compose.dev.yml`, `labs/` |
| F · ADRs 001–010 | **Done** | `docs/adr/010-phase1-local-durable-runner.md` records the Temporal deferral |
| 1 · API-backed TUI | **Implemented** | `apps/tui/src/tui/client.py`, `app.py`, `main.py` |
| 1 · Application API | **Implemented** | `services/api/src/api/` |
| 1 · Local durable runner | **Implemented** | `services/orchestrator/src/orchestrator/` |
| 1 · Worker + egress proxy | **Implemented (narrow)** | `workers/src/workers/` |
| 1 · Independent evidence Validator | **Implemented (capped at `PROBABLE`)** | `services/verification/` |
| 1 · Temporal deployment | **Stub — deliberately deferred** | ADR 010 |
| 2 · Form/parameter inventory | **Implemented (passive, evidence-backed)** | `services/orchestrator/src/orchestrator/discovery.py`, `infrastructure/database/src/aihacker_database/models.py` |
| 3 · Authenticated workflows | **Implemented (declarative recipes, secret refs only)** | `contracts/auth.py`, `workers/src/workers/authentication.py`, `services/orchestrator/src/orchestrator/runner.py`, `auth_sessions` migration |
| 4 · Scan profiles and active analysis | **Implemented (deterministic, capped at `PROBABLE`)** | `contracts/enums.py`, `services/policy_engine/src/policy_engine/validators.py`, `services/orchestrator/src/orchestrator/scan_profiles.py`, `analysis.py` |
| 4 · Model gateway (routing, fallback, cost, Langfuse) | **Implemented; no agent loop yet** | `services/model_gateway/src/model_gateway/` |
| 6 · Tool registry + offline ZAP adapter | **Implemented (registry/parser); live ZAP execution deferred** | `contracts/tool.py`, `services/skill_registry/src/skill_registry/`, ADR 012 |
| 9 · Public API hardening + deployment docs | **Implemented (readiness, rate limit, body cap, headers, runbooks)** | `services/api/src/api/middleware.py`, `docs/public-api.md`, `docs/deployment-cloudflare.md` |

**Measured size**

| Metric | Count |
|---|---|
| Python files (excl. `.venv`, caches, `labs/`) | 141 |
| Python lines | ~19,700 |
| Pydantic contract models | 51 core + shared API DTOs (inventory, auth, health, tool DTOs included) |
| Exported JSON Schemas | 25 (+ compatibility baseline) |
| Golden round-trip fixtures | 24 |
| Database tables | 25 |
| ADRs | 12 |
| Unit tests | 285 passing |
| Integration tests | 14 (8 database + 6 API) — **not re-run on 2026-12-05**; last green 2026-11-30 |
| TUI screens | 7 |
| Valid sample skills | 3 |
| Invalid skill fixtures (must fail for the expected reason) | 5 |
| Lab targets | Juice Shop, crAPI, Aegis Shop + fixed twin |

---

## 2. Verification — final gate re-run on 2026-12-05

Every command below was executed in `D:\kairos - Copy` against the working tree, not copied
from CI. Docker-dependent checks could not run this round because the Docker daemon was
not running; they are marked as such rather than claimed green.

| Check | Command | Result |
|---|---|---|
| Lint | `uv run ruff check .` | **All checks passed** |
| Format | `uv run ruff format --check .` | **169 files already formatted** |
| Types | `uv run mypy contracts/src services/policy_engine/src services/evidence/src services/verification/src infrastructure/database/src services/api/src services/orchestrator/src services/model_gateway/src services/skill_registry/src workers/src apps/tui/src` | **No issues in 86 source files** |
| Import boundaries | `uv run lint-imports` | **5 kept, 0 broken** |
| Unit + property | `uv run pytest -q tests/unit` | **285 passed** |
| Integration | `AIHACKER_TEST_DATABASE_URL=… uv run pytest -q tests/integration` | **Not re-run** — no migrated PostgreSQL in this round; last green 2026-11-30 (14 passed) |
| TUI headless | `uv run kairos --check` | **Not re-run this round**; last green 2026-11-30 (7 screens) |
| Schemas current | `uv run python scripts/export_schemas.py --check` | **schemas are current** |
| Compatibility gate | `uv run python scripts/check_schema_compat.py` | **passed** |
| gitleaks | `uv run python scripts/run_gitleaks.py` | **Not run** — Docker daemon unavailable; CI runs the pinned scanner |
| Compose config | `docker compose -f docker-compose.dev.yml config --quiet` | **Not run** — Docker daemon unavailable; CI validates it |
| Lab egress | `juice-shop` → `http://example.com` | **Not re-tested this round**; last verified blocked 2026-11-30 |
| Lab host ports | `docker port aegis-shop / juice-shop / crapi-web` | **Not re-tested this round**; last verified none, by ADR 009 |
| CI on GitHub | `.github/workflows/ci.yml` | **Not verified after this change** — workflow now has eight jobs (`lint`, `dependency audit`, `types`, `unit`, `integration (compose)`, `schema compatibility`, `docker build`, `deployment validation`) plus scheduled `monitor` and manual `post-deploy verification` |

The five enforced import rules (all passing):

1. `tui` cannot import any platform service, agent, worker, skill or the database.
2. `agents` cannot import `workers`, `socket`, `socketserver` or `http`.
3. `contracts` sits below everything and imports nothing above it.
4. No package except `workers` may import `socket`, `socketserver` or `http`
   (plus `ruff` bans `urllib.request`, `http.client`, `http.server` outside `workers/`).
5. Only the designated clients (`workers`, `api`, `orchestrator`, `tui`,
   `model_gateway`) may import `httpx`; contracts, policy, evidence, agents, skills,
   database, verification, correlation and reporting may not (ADR 011).

### 2.1 Live TUI end-to-end assessment — verified 2026-11-30

A headless Textual pilot drove the real API against the local Aegis Shop lab, using only
the target URL (no source, internals or `ground_truth.yaml`). It created
`asmt_a7d02ec4125d` with origin `http://aegis-shop:8000`, approver `security-owner` and
private CIDR `172.29.2.0/24`, then started it. The runner advanced
`CREATED → PREFLIGHT → … → COMPLETED`, produced one `SUCCEEDED` passive `GET /` task and
one `HTTP_EXCHANGE` evidence record with hashed request/response object references. All
health flags were green (`database_ok`, `object_store_ok`, `egress_proxy_ok`,
`workflow_engine: local-durable-runner`).

Three runtime defects were found and fixed during this run, each with a regression test:

- `WorkerSettings` bound the egress proxy to `KAIROS_WORKER_HOST` (loopback), so the worker
  got `502` reaching it. The proxy now has its own `proxy_host` / `KAIROS_PROXY_HOST`.
- `ProxyClient.preflight` returned the proxy's whole `{"report": …}` envelope, so the worker
  control API nested it twice and the runner's `PreflightReport` validation failed. It now
  unwraps at the client boundary, leaving exactly one wrapper.
- The worker could not `uv sync` at runtime on the isolated `worker-net` (see §7.4).

---

## 3. What is genuinely implemented

### 3.1 `contracts/` — the frozen boundaries

47 core Pydantic v2 models, all `extra="forbid"`, immutable where it matters, every model
carrying `schema_version`; plus the shared API/TUI DTO surface in
`contracts/src/contracts/api_models.py`, exported from `contracts/__init__.py`.

Exported surface includes:

- **Assessment domain** — `Assessment`, `EngagementRules`, `EngagementTarget`,
  `EngagementConstraints`, `AuthorizationGrant`, `ScopeEntry`, `AuthProfile`
- **Action / execution** — `ActionIntent`, `Target`, `ExecutionResult`
- **Authentication** — `AuthProfile` declarative login recipe (typed fields only, no shell
  strings), `AuthenticationResult`, `secret://` reference builders, `SessionTokenSource`,
  `AuthenticationStatus`; `ActionIntent` carries `body_secret_refs`, `header_secret_refs`
  and `header_templates`, never a literal secret
- **Decisioning** — `PolicyDecision`, `ValidationResult`
- **Findings** — `Hypothesis`, `Finding`
- **Evidence** — `Evidence`, `EvidenceArtifacts`, `EvidenceContext`, `EvidenceIntegrity`
- **Audit** — `AuditEvent` with a real hash-chain (`GENESIS_HASH`, `prev_hash`)
- **Model gateway** — `ModelRequest`, `ModelResponse`
- **Skills** — `SkillManifest` with a closed step language
- **API/TUI DTOs** — `CreateAssessmentRequest`, `AssessmentDetail`, `TaskView`,
  `ExecutionView`, `EvidenceView`, `EventPage`, `OutboxMessage`, `ApiError`,
  `SystemHealth`, and the lifecycle request contracts
- **Enums** — including `ActionType`, `RiskLevel`, `AssessmentState`, `TaskStatus`,
  `ErrorCode`, `EvidenceType`, `ConfidenceStatus`, `VerificationLevel`, `Decision`,
  `ExecutionStatus`, `LoginType`, `StepOp`
- **Terminal-state guarantees** — `TERMINAL_ASSESSMENT_STATES`,
  `TERMINAL_TASK_STATUSES`, so "incomplete" can never render as "clean"
- **`RISK_RANK` / `max_risk` / `STEP_OP_RISK`** — risk is derived, never asserted

Cross-boundary Protocols, each with an in-memory fake (`contracts/fakes.py`):
`SecretStore`, `ObjectStore`, `ModelProvider`, `Worker`, `Validator`, `Collector`,
`Parser`.

`CreateAssessmentRequest` and `ScopeUpdateRequest` now require the explicit
`allow_wildcard_origins=true` opt-in before a wildcard origin is accepted.

**Proof it works:** 23 checked-in golden JSON fixtures in `tests/fixtures/golden/`
round-trip through the models; `tests/unit/test_contract_roundtrip.py` fails if any
field drifts. The inventory DTOs (`InventoryRoute`, `InventoryParameter`,
`InventoryForm`, `InventoryObject`, `InventorySnapshot`) are exported to JSON Schema
and covered by the same gate.

### 3.2 `services/policy_engine/` — pure rules-of-engagement checks

`validators.py`, no I/O, no clock reads, no DNS — the caller supplies `now` and any
resolved address. Deterministic, so the model never gets a vote.

Enforced today:

- authorization approved and **not expired**
- origin must be in scope, with explicit `scheme://host:port` matching
- wildcard origins rejected unless `allow_wildcard_origins` is set
- **excluded paths win over allowed paths**, matched on segment boundaries
- private / loopback / link-local addresses denied unless `allow_private_ranges`,
  and then only inside `allowed_private_cidrs`
- resolved-address check against DNS rebinding
- action type allow-list, permitted auth profiles, per-assessment request budget
- `STATE_CHANGING` denied unless `state_modification=true`
- a category may not be both allowed and prohibited

Implemented in this package:

- `secrets.py`: local Fernet-encrypted `SecretStore`; plaintext values are never
  exposed through `repr`, API responses, audit events or outbox payloads. A single vault
  file is shared by the API (credential seeding) and the isolated worker (resolution);
  writes are serialized in-process and across processes by an atomic lock file, and
  atomic promotion prevents partial writes. Stale locks are recoverable.
- `redaction.py`: shared header/JSON/query scrubber used for evidence previews

**Proof:** `tests/unit/test_policy_validators.py` (including Hypothesis property tests),
`tests/unit/test_secret_redaction.py` and the API integration test that checks secrets
are stored as `secret://` references.

### 3.3 `services/evidence/` — canonical hashing

`hashing.py` implements the stable canonical-bytes → SHA-256 path that
`EvidenceIntegrity`, the append-only `evidence` table and worker artifacts all depend on.
The worker stores request/response bytes in the shared object volume and returns the
hashes; the API never prints credential values. `services/verification/validator.py`
re-reads those bytes, re-hashes them, checks assessment/task scope and refuses to treat an
agent's `CONFIRMED` claim as verification. Its verdict is capped at `PROBABLE` until an
independent differential control exists.

### 3.4 `infrastructure/database/` — schema, migrations and repositories

SQLAlchemy 2 models for **25 tables**: `assessments`, `scope_entries`,
`auth_profiles`, `auth_sessions`, `assets`, `routes`, `route_parameters`, `forms`, `tasks`, `agent_runs`,
`action_intents`, `executions`, `skills`, `skill_versions`, `skill_sources`, `cve_records`,
`evidence`, `hypotheses`, `findings`, `finding_evidence`, `model_calls`,
`audit_events`, `report_artifacts`, `outbox`, `objects`.

- Alembic migration `e71d4ea53cc4` creates the Phase 0 schema.
- Alembic migration `b1f2a3c4d5e6` adds Phase 1 workflow controls and audit ordering.
- Alembic migration `c3d4e5f6a7b8` adds `routes.observed_url` for evidence-backed inventory.
- Alembic migration `d4e5f6a7b8c9` adds route parameters and discovered forms.
- Alembic migration `e5f6a7b8c9d0` adds the declarative login recipe columns, the
  `auth_sessions` table and secret-reference maps on `action_intents`.
- `audit_events` and `evidence` are **append-only at the database level**:
  `reject_append_only_mutation()` + two triggers reject `UPDATE` and `DELETE`.
- `upgrade → downgrade → upgrade` runs clean on an empty database.
- Repositories provide hash-chained audit append/verify, outbox sequencing, advisory
  locks, `UnitOfWorkFactory`, and Phase 1 helpers (`list_active`, `set_rules`,
  `get_by_task_id`, `get_by_action_id`, `record_intent`).
- `RouteRepository` and `ObjectRepository` upsert/list evidence-backed inventory;
  object ownership is the profile that actually observed the identifier.
- **Proof:** `tests/integration/test_database.py` — 8 tests, including trigger firing
  on both tables for both operations.

### 3.5 `services/api/` — Application API

`services/api/src/api/` provides:

- `Settings` from environment/files; token file defaults to `.kairos/api-token`
- `Authorization: Bearer <KAIROS_API_TOKEN>` for HTTP; `?token=` for WebSocket
- health, assessment create/list/detail, lifecycle (start/pause/resume/cancel),
  passive policy check, route/object inventory, evidence, audit and outbox event endpoints
- `EventHub`: durable outbox polling plus in-process subscribers, with sequence dedupe
- `AssessmentService`: the single write path for lifecycle, policy decisions and
  evidence views; transitions, audit events and outbox events are written in one
  transaction
- shared `ApiError` JSON shape from `api/errors.py`, installed on both the real app
  and unit-test apps
- transport hardening before any router: request-body cap (413/411), per-identity
  token-bucket rate limiting with `Retry-After` (429), security headers
  (`nosniff`, `DENY`, `no-referrer`, `no-store`), and CORS only for configured
  origins
- `/healthz` (process only), `/health` (dependency booleans and counts) and
  `/readyz` (503 with explicit failing checks when not ready)
- `Settings` reads `KAIROS_API_RATE_LIMIT_PER_MINUTE`, `KAIROS_API_RATE_LIMIT_BURST`,
  `KAIROS_API_MAX_REQUEST_BYTES` and `KAIROS_API_TRUST_FORWARDED_FOR`; forwarded
  headers are ignored unless explicitly trusted

The API never contacts a lab target. Its only control-plane request is to the worker /
egress-proxy health route, which is not target traffic. `docs/public-api.md` documents
the curl surface; `docs/deployment-cloudflare.md` documents the `api.<domain>` edge.

### 3.6 `services/orchestrator/` — local durable runner

- `state_machine.py`: explicit transition matrix and terminal-state checks
- `worker_client.py`: authenticated worker control client using
  `X-Kairos-Worker-Token`
- `discovery.py`: pure, capped target derivation from authorized concrete origins and
  allowed paths; excluded paths win and wildcard origins are never probed. Verified response
  artifacts are parsed for HTML/form/JS/JSON URL candidates; paths are templated
  (`{id}`, `{uuid}`, `{ulid}`, `{hash}`), deduplicated and re-checked against the
  engagement before becoming `PASSIVE`, `anonymous` `ActionIntent`s
- `runner.py`: deterministic passive `GET` task construction, preflight, one execution per
  target, stored-execution recovery and idempotent re-runs. Evidence-backed inventory is
  persisted in the same transaction, integrity failures emit `INVENTORY_REJECTED`, and
  completion waits for targets discovered during the current run. Before execution it
  authenticates each permitted declared profile once through the worker, persists the
  resulting `AuthenticationResult` (a session reference, never a session value) and plans
  replay intents that carry only `secret://` header references. Failed authentication is
  recorded explicitly and never blocks anonymous passive discovery
- `scan_profiles.py` / `analysis.py`: additive profile planning (`PASSIVE` → `ACTIVE`
  → `DEEP` → `WEAPONIZED`) with per-profile risk ceilings and request budgets. Active
  probes use only observed concrete query parameters, anonymous `GET`, deterministic
  canaries (reflected-XSS marker, external redirect marker, SQL-error marker) and are
  re-checked by the policy engine before execution. Findings are deterministic,
  evidence-linked and remain `PROBABLE` with `verified=False`; no AI-only confirmation
- `settings.py` / `cli.py`: local runner entry point

The runner uses PostgreSQL as the durability boundary. **Temporal is not implemented.**
ADR 010 records the conflict with ADR 002 instead of silently changing the target
architecture.

### 3.7 `workers/` — isolated executor and sole target-path proxy

- `egress_proxy.py`: resolves and connects only through the scope-aware control path;
  denies on origin, path, private range or budget before DNS/connect; forwards the
  pinned IP exchange. Repeated response headers (notably `set-cookie`) are preserved in
  the forwarded mapping so every issued session cookie is observable
- `control.py`: worker control API with `POST /preflight`, `POST /authenticate` and
  `POST /execute`, authenticated with `X-Kairos-Worker-Token`. Authenticated intents resolve
  header/body secret references locally immediately before the proxy call; captured request
  bytes are redacted by header name and by resolved body value before evidence storage
- `authentication.py`: declarative `API_JSON` / `UI_FORM` login through typed recipe fields
  only, with cookie/header/JSON-body session extraction, an identity probe and redacted
  HTTP-exchange evidence. No session value enters a contract, log or evidence artifact
- `models.py`: wire contracts for preflight, authentication and forward responses
- `cli.py`: `kairos-worker` and `kairos-egress-proxy` entry points

Only `workers` may open target sockets. The proxy is the sole process attached to both
`worker-net` and `lab-net`.

### 3.8 `apps/tui/` — API-backed assessment shell

Seven screens, all fed by `tui/client.py` talking only to the local Application API:

| Key | Screen |
|---|---|
| `1` | Assessments — live list, health, state and request budget |
| `2` | Detail — scope, authentication sessions, tasks, executions, discovered routes and objects |
| `3` | Events — durable outbox replay plus live WebSocket updates |
| `4` | Evidence — stored artifacts and redacted previews |
| `5` | Audit — hash-chain verification |
| `6` | Create — assessment wizard with explicit private-range opt-in |
| `7` / `?` | Help |

`r` refreshes; `s` / `p` / `u` / `c` start / pause / resume / cancel; `k` performs a
passive policy check without execution. Exception strings are rendered with Textual markup
disabled, so Pydantic validation brackets cannot crash the notification toast. The TUI imports
contracts, stdlib and HTTP/WebSocket clients only — never `api`, `orchestrator`, `workers`, the
database, agents or skills. `uv run kairos --check` mounts all seven screens with a fake client
and uses no network.

### 3.9 `skills/` — manifest v1 and the lint gate

- `SkillManifest`: required provenance (source type, source reference, author,
  verification level), semver, signature, honest `risk.level`, and a **closed step
  language** (`StepOp`) — typed steps only, no shell strings, no free-form URLs.
- `skills/src/skills/lint.py` returns typed `LintCode`s:
  `MISSING_PROVENANCE`, `SHELL_STRING_STEP`, `RISK_MISMATCH`, `MISSING_SIGNATURE`,
  `INVALID_SEMVER`, `INVALID_STEP_OP`, `UNSAFE_PARAMETER`, `SCHEMA_INVALID`.
- 3 valid packages, and 5 invalid fixtures each rejected **for the expected reason**.

### 3.10 `labs/` — black-box targets

`docker-compose.dev.yml` keeps the platform control-plane on `control-net`/`worker-net`
and labs exclusively on `lab-net` (`internal: true`). Lab containers publish **no host
ports**; the egress proxy is the sole bridge (ADR 009).

| Service | Purpose |
|---|---|
| `postgres` (pgvector) | system of record |
| `minio` | object store |
| `juice-shop` | OWASP Juice Shop |
| `crapi-*` / `mailhog` | OWASP crAPI stack |
| `aegis-shop` | FastAPI target with seeded BOLA and missing function-level authz |
| `aegis-shop-fixed` | differential twin returning 403 for unauthorized callers |

`ground_truth.yaml` exists per lab and opens with
`# SCORING ONLY - the platform must never read this file`. No platform code references
`labs/` or `ground_truth`.

### 3.11 Compose platform services

`docker-compose.dev.yml` now also defines `api`, `runner`, `worker` and `egress-proxy`.
The API is published on loopback `127.0.0.1:8000` for the host TUI; the proxy control
route is published on loopback `127.0.0.1:8118` for local developer control. No lab
ports are published. A shared object volume is mounted into `api` and `worker`; a separate
shared vault volume is mounted into both so credentials seeded through the API are
resolvable by the isolated worker without any secret value crossing the control boundary.
Credentials are never baked into the compose file or an image. There is no platform
Dockerfile yet: the services run the uv workspace from a bind mount. Migrations are not
run automatically by these services.

### 3.12 `services/model_gateway/` — routing, fallback and metering

- `providers.py`: OpenAI-compatible provider adapter (works with GLM/Zhipu endpoints),
  explicit timeouts, bounded retries, secret-reference API keys, structured-output
  support and deterministic error outcomes
- `gateway.py`: capability filtering, ordered routing, fallback, JSON-mode validation,
  per-request token/latency/cost accounting (`UsageLedger`) and prompt/context refusal
  for disallowed inputs
- `prompts.py` / `settings.py`: versioned prompt identifiers and environment-driven
  provider configuration; no prompt text is exposed through the user API
- `tracing.py`: batched Langfuse ingestion of metadata (prompt id/version, model,
  tokens, latency, cost, outcome); a tracing failure never changes the response
- **Not wired:** no agent loop, no database persistence of `model_calls`, no provider
  allow-list beyond configuration. See ADR 011 for the egress boundary.

### 3.13 `services/skill_registry/` — declarative tool registry and ZAP parsing

- `contracts/tool.py`: `ToolManifest`, `ToolInstallCheck`, `ToolAvailability`,
  `ToolIssue`, `ToolKind`; no shell strings, no target URL, no credential field, and
  `STATE_CHANGING` defaults are rejected
- `tools.py`: registry with duplicate/unknown detection, capability lookup,
  `shutil.which`-based availability checks, deterministic finding IDs and
  `tool_issues_to_findings`, which requires evidence and refuses `CONFIRMED`
- `zap_adapter.py`: offline parser for ZAP Automation Framework and traditional JSON
  reports; skips alerts without a CWE rather than guessing
- Built-in deterministic HTTP analyzer is always available and enabled; ZAP is
  registered with `enabled_by_default=False` and `execution_wired=False`
- **Not wired:** no ZAP process, no worker-side runner, no live scan. ADR 012 records
  the Automation Framework decision and the remaining work.

---

## 4. What is a stub — named explicitly

Every package below exists, is installed in the workspace, and passes lint, types
and import boundaries — but contains no working implementation for its final role.

| Path | State |
|---|---|
| `services/orchestrator/` Temporal deployment | **not implemented**; `local-durable-runner` instead (ADR 010) |
| `agents/` | empty. No planner, recon, researcher, tester, validator or reporter |
| `services/agent_scheduler/` | empty |
| `services/model_gateway/` | **implemented gateway**, but no agent loop, no DB persistence of model calls, no live provider test in this round |
| `services/skill_registry/` | **implemented declarative registry + offline ZAP parser**; no package storage/signing/promotion and no live scanner execution |
| `services/knowledge_ingestion/` | empty. No collectors, parsers or sanitisation |
| `services/cve_intelligence/` | empty. No feeds, no differential testing |
| `services/verification/` differential engine | integrity Validator exists; no differential comparator, confidence scoring or finding promotion |
| `services/correlation/` | empty. No dedup, no chain building |
| `services/reporting/` | empty. No renderers |
| Browser worker | not implemented; bounded passive HTTP GETs with link/JS/JSON extraction from captured response bytes are wired |
| Browser-driven authenticated workflows | no browser worker; declarative HTTP login recipes, session probes and secret-referenced passive replay are implemented and tested |
| Finding confirmation | the Validator verifies hashes/scope and caps at `PROBABLE`; no differential control can yet produce `CONFIRMED` |

Phase 1 is a **narrow walking skeleton**, not a complete assessment product. It can
create an explicitly authorized assessment, run a bounded deterministic passive GET sweep
through the isolated proxy, extract in-scope links from verified response bytes, persist a
route/object inventory, run declared login recipes with evidence-backed session probes,
replay passive targets under established identities using secret references only, store
hashed evidence and expose results through the API/TUI. It cannot yet drive a browser,
reason, correlate or report.

---

## 5. How each invariant is enforced *today*

| Invariant | Current mechanism | Strength |
|---|---|---|
| 1 · No target without authorization | API create requires expiry + approver; start blocks expired/unapproved rules; proxy checks scope before DNS/connect | strong for the wired path |
| 2 · Agents propose, never execute | `import-linter`: `agents` → `workers`/`socket`/`http`/`httpx` forbidden; no agent code yet | structural, holds |
| 3 · Evidence before intelligence | worker stores canonical bytes + SHA-256; deterministic Validator re-hashes and checks scope; verdict capped at `PROBABLE`; tool findings require evidence and refuse `CONFIRMED` | strong against agent claims; no `CONFIRMED` shortcut |
| 4 · Nothing incomplete renders as clean | `TERMINAL_ASSESSMENT_STATES` / `TERMINAL_TASK_STATUSES`, `PARTIAL_FAILURE`, `COMPLETED_WITH_LIMITATIONS`; runner records failure states; `/readyz` returns 503 when a dependency fails | strong |
| 5 · Workers are network-isolated | only `workers` may import `socket`/`http`; proxy is sole bridge into `internal: true` `lab-net`; no lab host ports. The model gateway is the one named non-target egress (ADR 011) and cannot receive a target URL | structural, verified |
| 6 · Credentials are references | `AuthProfile`, `AuthenticationResult` and `ActionIntent` hold only `secret://` refs; the worker resolves them locally from a shared encrypted vault and redacts request bytes before evidence storage; API/worker tokens come from files/env; gitleaks passes | strong |
| 7 · Deterministic before probabilistic | policy validators, state machine, worker client, hashing and skill lint are pure/tested code | strong |
| 8 · Contracts first | 47 core models + API DTOs, `extra="forbid"`, `schema_version`, 23 golden fixtures, compatibility gate | strong |

---

## 6. Phase 1 walking-skeleton exit criteria

| # | Criterion | Status |
|---|---|---|
| 1 | API-backed TUI replaces read-only viewer | **Met** — 7 screens; `phase0.py` and its test deleted |
| 2 | API persists authorization, scope, tasks, evidence, audit and outbox in one write path | **Met** — `AssessmentService` + repositories |
| 3 | Policy checked before any connection | **Met** — proxy denies before DNS/connect; policy check is a dry run |
| 4 | Worker/proxy isolated; no target sockets outside `workers` | **Met** — import-linter + compose networks |
| 5 | Events ordered and resumable | **Met** — outbox sequence, `since_seq`, WebSocket replay with dedupe |
| 6 | Failure never renders clean | **Met** — terminal states + explicit failure records |
| 7 | Local durable runner works without claiming Temporal | **Met** — ADR 010, health reports local runner |
| 8 | CI green on a fresh clone | **Not verifiable here** — no remote; the full local gate is green (see §2) |

---

## 7. Open gaps and risks

### 7.1 Resolved: labs are internal-only (ADR 009)

Lab containers stay exclusively on `lab-net` (`internal: true`), publish no host ports,
and use canonical service names (`http://aegis-shop:8000`, `http://juice-shop:3000`,
`http://crapi-web:80`). Host browser access is intentionally unavailable. Do not add host
ports to fix that — it would weaken invariant 5.

### 7.2 Resolved: Temporal timing conflict (ADR 010)

ADR 002 selected Temporal as the target workflow engine. Phase 1 needs a local durable
runner first. ADR 010 records that conflict and the deferral; ADR 002 was not silently
edited. Do not describe the local runner as Temporal.

### 7.3 CI is green on `main` (previously stale)

The stale claim that CI had never run has been corrected. The remote is
`https://github.com/chauhand2463/Kairos.git`, `main` is the default branch with no branch
protection, and CI run `46435472262` completed with all five jobs green (`lint`, `types`,
`unit`, `integration (compose)`, `schema compatibility`). Local gate commands pass too.

### 7.4 Compose services now bake dependencies at build time

`docker compose -f docker-compose.dev.yml config --quiet` passes. The four platform
services (api, worker, runner, egress-proxy) previously ran `uv run --frozen --no-dev …`
against a bind mount, which tried to download packages at runtime. That is impossible for
the worker because `worker-net` is `internal: true` (ADR 007/009) — it produced a DNS
error resolving `files.pythonhosted.org` and left `worker:8120` refusing connections. A
root `Dockerfile` now installs the frozen workspace into `/opt/aihacker-venv` at build
time; the services run the entrypoints directly with no runtime `uv sync`. `.dockerignore`
keeps `.git`, `.venv` and `.kairos` (token/vault) out of the image. Database migrations are
still a separate `uv run alembic upgrade head` step (already applied locally, head
`e5f6a7b8c9d0`).

### 7.5 Scoring surface is still thin

3 labs with 2 / 2 / 3 seeded issues satisfies "at least one seeded issue", but it is a
narrow benchmark. Consider adding a session-fixation case to Aegis Shop, an
access-control case to Juice Shop beyond the stock challenges, and a mass-assignment case
to crAPI. Each needs `required_evidence` and a `fixed_twin_expectation`.

### 7.6 Invariants 3 and 5 are only partly exercised

Evidence is hashed and stored, and the deterministic Validator checks integrity and scope
but caps at `PROBABLE`; there is no differential control or `CONFIRMED` path yet. The proxy
is implemented and tested with replay transports, and the declarative HTTP authentication
worker is implemented and tested with scripted forwards, but there is no browser worker and
no differential control. This is acceptable for a walking skeleton, not for a production
assessment.

---

## 8. Where the plan stands

| Phase | Scope | State |
|---|---|---|
| **0** | Architecture, contracts, DB, skills, labs, ADRs 001–009 | **Done** |
| **1** | API-backed TUI, policy engine, local durable runner, worker/proxy | **Walking skeleton implemented**; Temporal deferred (ADR 010) |
| 2 | Full HTTP + browser discovery | Partial: bounded passive GETs plus link/JS/JSON extraction from verified response bytes; no browser worker |
| 3 | Authenticated testing, auth profiles, object map | Partial: evidence-backed route/object inventory with observing profile; declarative HTTP login, session probe and secret-referenced replay implemented; no browser-driven login |
| 4 | Model gateway, agents, hypothesis generation | Model gateway implemented (routing/fallback/cost/Langfuse); no agent loop or hypothesis generator |
| 5 | Verification, evidence validation, confidence gating | Partial: deterministic integrity Validator; scan-profile findings capped at `PROBABLE`; no differential control |
| 6 | Skill registry, signing, promotion pipeline | Partial: declarative tool registry + offline ZAP parser; no signing or live scanner |
| 7 | Knowledge ingestion + CVE intelligence | Not started |
| 8 | Correlation, dedup, CVSS, reporting | Not started |
| 9 | Hardening, benchmark runs, scoring against ground truth | Not started |

---

## 9. How to re-verify this file

```powershell
# from D:\kairos - Copy
uv sync --frozen --all-packages
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src services/verification/src infrastructure/database/src services/api/src services/orchestrator/src services/model_gateway/src services/skill_registry/src workers/src apps/tui/src
uv run lint-imports
uv run python scripts/run_gitleaks.py
uv run pytest -q tests/unit
uv run kairos --check
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
uv run python scripts/check_public_api.py --help
docker compose -f docker-compose.dev.yml config --quiet
$env:AIHACKER_TEST_DATABASE_URL = "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker"
uv run pytest -q tests/integration
```

Expected: every command exits 0; 285 unit and 14 integration tests pass; the TUI mounts
all seven screens; gitleaks reports no leaks. Docker-dependent commands require a running
Docker daemon. To inspect the shell interactively run `uv run kairos` in a real terminal
(the headless check is what CI and this file use).

---

## 10. Change log

| Date | Change |
|---|---|
| 2026-11-29 | Initial status file. Verified Phase 0 locally; found lab host-reachability gap, missing git repo, incomplete Aegis frontend, `just.md` duplicate. |
| 2026-11-29 | Added the read-only Textual Phase 0 console (6 screens, headless check, 4 tests); verified labs are internal-only with external egress blocked; confirmed ADR 009, the Aegis frontend and the `just.md` cleanup. |
| 2026-11-29 | Replaced the Phase 0 viewer with the API-backed Phase 1 shell, API, local runner, worker, egress proxy and tests. Added ADR 010, compose platform services, shared API DTO validation fixes, and the shared `ApiError` handler. Deleted `apps/tui/src/tui/phase0.py` and `tests/unit/test_tui_phase0.py`. |
| 2026-11-29 | Fixed TUI create-form validation crashes by rendering exception strings with Textual markup disabled; added a notification-enabled regression test. Added current-status notes and Phase 1 deviation notes to both source-of-truth architecture/plan documents. |
| 2026-11-29 | Expanded the runner from one probe to a bounded passive GET sweep derived only from authorized paths; added pure discovery tests and idempotent multi-target runner tests. Added direct SecretStore/redaction tests and corrected docs to record the encrypted local SecretStore as implemented. |
| 2026-11-29 | Added the deterministic evidence Validator: re-hashes object-store bytes, enforces assessment/task scope, ignores agent claims and caps verdict at `PROBABLE` until a differential control exists. Added six unit tests. |
| 2026-11-29 | Fixed the integration WebSocket fixture to replay a real second outbox event and supplied the Phase 1 `audit_events.seq` in append-only trigger fixtures. Integration: 13 passed. |
| 2026-11-29 | Added evidence-driven passive discovery: verified proxy response bytes are parsed for HTML/JSON/JS URL candidates, templated, deduplicated, policy-rechecked and persisted as a route/object inventory. Added `routes.observed_url` migration, typed inventory API/TUI DTOs and endpoint, integrity-rejection and idempotence tests. Unit: 180 passed; integration: 14 passed. |
| 2026-11-30 | Implemented the declarative authenticated-workflows slice: typed login recipes in `AuthProfile`, `AuthenticationResult`, secret-reference maps on `ActionIntent`, `POST /authenticate` in the isolated worker, cookie/header/JSON-body extraction with an identity probe, redacted HTTP-exchange evidence, `auth_sessions` persistence and secret-referenced passive replay in the runner, an auth-session view in the API/TUI, a shared cross-process-locked vault volume, and multiple-`set-cookie` preservation in the proxy. Tightened recipe validation to require a reusable session token source. Recorded compatibility notes for the additive schema changes. Unit: 200 passed; integration: 14 passed; full local gate green. |
| 2026-11-30 | Verified a live TUI end-to-end assessment against Aegis Shop: created and started the assessment, reached `COMPLETED` with one `SUCCEEDED` task and hashed `HTTP_EXCHANGE` evidence. Fixed three runtime defects found in the process: the proxy bound to the worker host (added `KAIROS_PROXY_HOST` / `proxy_host`), `ProxyClient.preflight` double-wrapped the report envelope, and platform services `uv sync`-ed at runtime on an internal network (added a root `Dockerfile` + `.dockerignore` to bake dependencies at build time and widened health windows). Added three unit regression tests. Corrected the stale §7.3 CI and §7.4 Dockerfile notes. |
| 2026-12-05 | Added additive scan profiles and deterministic passive/active analysis, the model gateway (routing, fallback, structured output, cost ledger, Langfuse tracing, GLM/OpenAI-compatible adapter), a declarative tool registry with an offline ZAP parser and evidence-linked findings, and public-API hardening (`/healthz`, `/readyz`, rate limiting, body caps, security headers, trusted-proxy handling). Added ADRs 011–012, `docs/public-api.md`, `docs/deployment-cloudflare.md`, a post-deploy smoke script, a dependency-audit CI job, CI Docker/deployment-validation jobs, and scheduled/manual post-deploy workflows. Unit: 285 passed; lint, format, types (86 files), import boundaries, schemas and compatibility gate green. Integration, gitleaks and compose were not re-run because the Docker daemon was unavailable. |
