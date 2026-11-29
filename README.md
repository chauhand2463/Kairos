# AI Hacker / Kairos

An evidence-driven, policy-controlled **black-box** security assessment platform.
The platform observes targets only from the outside; it never reads a target's source
or internals.

> **Current state:** Phase 0 is complete. Phase 1 has an implemented local
> walking skeleton: API, durable runner, isolated worker, scope-aware egress proxy,
> hashed evidence, ordered events and an API-backed TUI. Temporal is **not**
> running; ADR 010 records the explicit deferral. See [`STATUS.md`](STATUS.md)
> for the authoritative build status and named stubs.

---

## Prerequisites

| Tool | Version | Why |
|---|---|---|
| Python | 3.12+ | all workspace packages declare `requires-python >=3.12` |
| [uv](https://docs.astral.sh/uv/) | current | workspace sync, lockfile, running tools |
| Docker Desktop | current | PostgreSQL/MinIO, platform services and the lab stack |

The TUI needs a **real interactive terminal**. Use `uv run kairos --check` for the
headless CI/smoke path.

---

## 1. Install and local authentication

```bash
uv sync --all-packages
```

Create a local, untracked API token before starting the platform:

```bash
mkdir -p .kairos
# Write any local-development token to .kairos/api-token; never commit it.
```

The API and the TUI both read `.kairos/api-token` by default. `KAIROS_API_TOKEN`
or `KAIROS_API_TOKEN_FILE` overrides it. The directory is ignored by git.

---

## 2. Start the stack

```bash
docker compose -f docker-compose.dev.yml up -d --wait
uv run alembic upgrade head
```

Compose starts:

- `postgres` (pgvector) on loopback `5432`, and `minio` on loopback `9000/9001`
- `api` on loopback `127.0.0.1:8000`
- `egress-proxy` control route on loopback `127.0.0.1:8118`
- `worker` and `runner` on the internal worker network
- Juice Shop, crAPI, MailHog, Aegis Shop and its fixed twin

All lab containers remain attached **only** to `lab-net` (`internal: true`). They
publish **no host ports** and have no internet route (ADR 009/ADR 010). The
egress proxy is the sole bridge into `lab-net`.

| Target | Internal URL |
|---|---|
| Juice Shop | `http://juice-shop:3000` |
| crAPI | `http://crapi-web:80` |
| MailHog | `http://mailhog:8025` |
| Aegis Shop (vulnerable) | `http://aegis-shop:8000` |
| Aegis Shop (fixed twin) | `http://aegis-shop-fixed:8000` |

Host browser access to labs is intentionally unavailable. Do not add lab host
ports; that would weaken the worker-isolation invariant.

Stop the stack with `docker compose -f docker-compose.dev.yml down`, or remove
stateful volumes with `down -v`. After editing compose, use `up -d --force-recreate --wait`.

---

## 3. Run the TUI

```bash
uv run kairos
```

The shell talks only to the local Application API. It never imports a service,
worker, agent or database module, and never contacts a target directly.

| Key | Screen |
|---|---|
| `1` | Assessments — live list, health, state and request budget |
| `2` | Detail — scope, tasks, executions for the selected assessment |
| `3` | Events — durable outbox replay plus live WebSocket updates |
| `4` | Evidence — stored artifacts and redacted previews |
| `5` | Audit — hash-chain verification |
| `6` | Create — assessment wizard with explicit private-range opt-in |
| `7` / `?` | Help |
| `r` | Refresh from the API |
| `s` / `p` / `u` / `c` | Start / pause / resume / cancel selected assessment |
| `k` | Run a passive policy check (no execution) |

Headless check (fake client, no network):

```bash
uv run kairos --check
```

If the API is not running or the token is missing, the shell renders
`API UNAVAILABLE` with a safe error message instead of crashing. Failed or partial
reads are never shown as a clean assessment list.

---

## 4. Walking-skeleton flow

1. Create an assessment in screen `6`. For lab targets, enable **Allow private
   lab ranges** and provide the Docker `lab-net` CIDR (for example
   `172.16.0.0/12`).
2. Start it in screen `1`. Expired or unapproved authorization moves the
   assessment to `BLOCKED`; it is never silently started.
3. The local durable runner performs preflight, commits a deterministic, capped
   set of passive `GET` tasks derived from the authorized paths, and asks the
   isolated worker to execute them through the egress proxy. Every request is
   policy-evaluated before any connection.
4. The worker stores canonical request/response bytes in the shared object
   volume and returns a hashed `Evidence` record. The runner re-hashes those
   bytes, extracts in-scope HTML/JSON/JS URL candidates, templates identifier-like
   path segments and re-checks every derived target against the engagement.
5. The runner writes task, execution, evidence, route/object inventory, audit and
   outbox state in committed transactions. The API exposes the inventory and the
   TUI renders those records; nothing is inferred from target internals.
6. The deterministic Validator re-hashes the stored bytes and checks scope. It
   can raise a candidate to `PROBABLE`, but cannot produce `CONFIRMED` without
   an independent differential control.

Temporal remains the target workflow architecture (ADR 002). The current
`workflow_engine` value is `local-durable-runner`; do not read it as Temporal.

---

## 5. Verify the project

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src \
  services/verification/src infrastructure/database/src \
  services/orchestrator/src services/api/src workers/src apps/tui/src
uv run lint-imports
uv run python scripts/run_gitleaks.py
uv run pytest -q tests/unit
uv run kairos --check
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
```

Integration tests need PostgreSQL:

```bash
AIHACKER_TEST_DATABASE_URL="postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker" \
  uv run pytest -q tests/integration
```

Exact pass counts and any environment limitations are recorded in `STATUS.md`.
A skipped test is not a pass, and a partial run is never shown as clean.

---

## 6. Repository layout

| Path | Contents |
|---|---|
| `contracts/` | frozen Pydantic v2 boundary models, enums, Protocols, shared API DTOs, exported JSON Schemas |
| `services/api/` | local token-authenticated FastAPI application and lifecycle service |
| `services/orchestrator/` | deterministic state machine and local durable runner (Temporal deferred) |
| `services/policy_engine/` | pure rules-of-engagement validators and evaluator |
| `services/evidence/` | canonical hashing, object store and audit helpers |
| `workers/` | isolated worker control API and sole scope-aware lab egress proxy |
| `infrastructure/database/` | SQLAlchemy 2 models, Alembic migrations, append-only triggers, repositories |
| `skills/` | skill manifest v1 valid packages and invalid fixtures |
| `apps/tui/` | API-backed Textual assessment shell |
| `labs/` | black-box benchmark targets and scoring-only ground truth |
| `agents/`, `services/*` other than API/orchestrator | mostly Phase 1+ stubs; see `STATUS.md` |
| `docs/adr/` | architecture decisions 001–010 |
| `tests/` | unit, integration, benchmark, e2e and security suites |

---

## 7. Safety rules

- Never assess a target without a recorded, unexpired `EngagementRules` authorization.
- Agents propose; they never execute or confirm. Only `workers` opens target sockets,
  and only through the scope-aware egress proxy.
- `Confirmed` requires stored, hashed, reproducible evidence plus an independent control;
  the current Validator can verify evidence but cannot produce `Confirmed` by itself.
- Credentials are always references (`secret://...`) outside the SecretStore.
- `labs/*/ground_truth.yaml` is for **scoring only**. The platform must never read it.
- Credential values must never be printed, logged, committed or put in API payloads.
