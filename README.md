# AI Hacker (Kairos)

An evidence-driven, policy-controlled **black-box** security assessment platform.
The platform observes targets only from the outside; it never reads a target's
source code, architecture documents, or internals.

> **Status:** Phase 0 complete. Phase 1 walking skeleton implemented: token-authenticated
> Application API, local durable runner, isolated worker, scope-aware egress proxy,
> hashed evidence, ordered outbox events, and an API-backed Textual TUI.
> See [`STATUS.md`](STATUS.md) for the authoritative build status and named stubs.
> Temporal is the target workflow architecture (ADR 002); the current runner is
> `local-durable-runner`, not Temporal.

---

## Prerequisites

| Tool | Version | Why |
|---|---|---|
| Python | 3.12+ | all workspace packages require `>=3.12` |
| [uv](https://docs.astral.sh/uv/) | current | workspace sync, lockfile, running tools |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | current | Postgres/MinIO, platform services, and the isolated lab stack |

> The TUI needs a **real interactive terminal**. Use `uv run kairos --check` for the
> headless CI/smoke path.

---

## 1. Download and install

```bash
# 1. Clone the repo
git clone <this-repository-url>
cd ai-hacker

# 2. Sync the uv workspace (installs every package + dev tools)
uv sync --all-packages

# 3. Create a local, untracked API token. Never commit it.
mkdir -p .kairos
# Write any local-development token into .kairos/api-token (one line, no trailing newline required).

# 4. Start the platform + lab stack
docker compose -f docker-compose.dev.yml up -d --wait

# 5. Apply database migrations
uv run alembic upgrade head
```

The API and TUI both read `.kairos/api-token` by default. `KAIROS_API_TOKEN` or
`KAIROS_API_TOKEN_FILE` overrides it. The `.kairos/` directory is ignored by git.

### On Windows (PowerShell)

PowerShell does not understand `&&` or `2>/dev/null`. Run each command on its own
line, and use `mkdir .kairos` (or `New-Item -ItemType Directory -Force -Path .kairos`)
instead of `mkdir -p .kairos`. Everything else in this README works as written.

---

## 2. What the stack starts

```bash
docker compose -f docker-compose.dev.yml up -d --wait
```

Compose starts:

| Service | Host URL | Notes |
|---|---|---|
| `api` | `http://127.0.0.1:8000` | Application API (loopback only) |
| `egress-proxy` | `http://127.0.0.1:8118` | Scope-aware proxy control route (loopback only) |
| `postgres` (pgvector) | `localhost:5432` | Platform database |
| `minio` | `localhost:9000` / `9001` | Object store + console |
| `temporal` | `127.0.0.1:7233` | Workflow engine (dev) |
| `temporal-ui` | `http://127.0.0.1:8233` | Temporal web UI |
| `worker` / `runner` | internal only | Isolated worker network |
| `juice-shop` | `http://juice-shop:3000` | Lab target, `lab-net` only |
| `crapi-web` | `http://crapi-web:80` | Lab target, `lab-net` only |
| `mailhog` | `http://mailhog:8025` | Lab target, `lab-net` only |
| `aegis-shop` | `http://aegis-shop:8000` | Lab target, `lab-net` only |
| `aegis-shop-fixed` | `http://aegis-shop-fixed:8000` | Fixed twin, `lab-net` only |

All lab containers stay on the internal `lab-net` network (`internal: true`): they
publish **no host ports** and have **no internet route**. Host browser access to labs
is intentionally unavailable — do not add lab host ports, that weakens the
worker-isolation invariant. The egress proxy is the sole bridge into `lab-net`.

Stop the stack with:

```bash
docker compose -f docker-compose.dev.yml down
```

Remove stateful volumes with `down -v`. After editing compose, use
`up -d --force-recreate --wait`.

---

## 3. Run the TUI

```bash
uv run kairos
```

The shell talks only to the local Application API. It never imports a service,
worker, agent, or database module, and never contacts a target directly.

| Key | Screen |
|---|---|
| `1` | Assessments - live list, health, state and request budget |
| `2` | Detail - scope, tasks, executions, asset mapping, inventory and discovered objects |
| `3` | Events - durable outbox replay plus live WebSocket updates |
| `4` | Evidence - stored artifacts and redacted previews |
| `5` | Audit - hash-chain verification and full audit records |
| `6` | Reports and replay - findings, artifacts and generated reports |
| `7` | Proxy - captured egress proxy HTTP history |
| `8` | Gateway - tool-gateway grant, egress, result and tool-run activity from the audit trail |
| `9` | Create - assessment wizard with explicit private-range opt-in and optional domains to map |
| `0` / `?` | Help |
| `r` | Refresh from the API |
| `s` / `p` / `u` / `c` | Start / pause / resume / cancel selected assessment |
| `k` | Run a passive policy check (no execution) |

Mapping domains needs the tool gateway and runner, which are off by default:

```bash
docker compose -f docker-compose.dev.yml --profile asm up -d --build --wait
```

Subfinder asks public sources on the internet about the domains you name. Only map
domains you are authorized to assess. Hosts that mapping finds are listed, not
scanned, unless their origin is in scope (ADR 019).

Headless check (fake client, no network):

```bash
uv run kairos --check
```

If the API is not running or the token is missing, the shell renders `API UNAVAILABLE`
with a safe error message instead of crashing. Failed or partial reads are never shown
as a clean assessment list.

---

## 4. End-to-end flow (walking skeleton)

1. Create an assessment in screen `6`. For lab targets, enable **Allow private lab
   ranges** and provide the Docker `lab-net` CIDR (for example `172.16.0.0/12`).
2. Start it in screen `1`. Expired or unapproved authorization moves the assessment to
   `BLOCKED`; it is never silently started.
3. The local durable runner performs preflight, commits a deterministic, capped set of
   passive `GET` tasks derived from the authorized paths, and asks the isolated worker
   to execute them through the egress proxy. Every request is policy-evaluated before
   any connection.
4. The worker stores canonical request/response bytes in the shared object volume and
   returns a hashed `Evidence` record. The runner re-hashes those bytes, extracts
   in-scope HTML/JSON/JS URL candidates, templates identifier-like path segments, and
   re-checks every derived target against the engagement.
5. The runner writes task, execution, evidence, route/object inventory, audit and
   outbox state in committed transactions. The API exposes the inventory and the TUI
   renders those records; nothing is inferred from target internals.
6. The deterministic Validator re-hashes the stored bytes and checks scope. It can
   raise a candidate to `PROBABLE`, but cannot produce `CONFIRMED` without an
   independent differential control.

---

## 5. Verify the project

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src \
  services/verification/src services/reporting/src infrastructure/database/src \
  services/api/src services/orchestrator/src services/model_gateway/src \
  services/skill_registry/src workers/src apps/tui/src
uv run lint-imports
uv run python scripts/run_gitleaks.py
uv run pytest -q tests/unit
uv run kairos --check
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
```

Integration tests need a reachable PostgreSQL:

```bash
set AIHACKER_TEST_DATABASE_URL=postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker
uv run pytest -q tests/integration
```

> On PowerShell use `$env:AIHACKER_TEST_DATABASE_URL="..."` before `uv run pytest`.
> Exact pass counts and any environment limitations are recorded in `STATUS.md`. A
> skipped test is not a pass, and a partial run is never shown as clean.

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
| `docs/adr/` | architecture decisions 001–012 |
| `scripts/` | schema export/compat gate, gitleaks runner, golden-fixture writer |
| `tests/` | unit, integration, benchmark, e2e and security suites |

---

## 7. Safety rules

- Never assess a target without a recorded, unexpired `EngagementRules`
  authorization.
- Agents propose; they never execute or confirm. Only `workers` opens target sockets,
  and only through the scope-aware egress proxy.
- `Confirmed` requires stored, hashed, reproducible evidence plus an independent
  control; the current Validator can verify evidence but cannot produce `Confirmed`
  by itself.
- Credentials are always references (`secret://...`) outside the SecretStore.
- `labs/*/ground_truth.yaml` is for **scoring only**. The platform must never read it.
- Credential values must never be printed, logged, committed, or put in API payloads.

---

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `uv sync` fails | Ensure Python 3.12+ and a current `uv` are installed, then re-run `uv sync --all-packages`. |
| API healthcheck times out | The first start runs DB init and token provisioning; give it a few minutes, then `docker compose -f docker-compose.dev.yml logs api`. |
| TUI shows `API UNAVAILABLE` | Confirm the stack is up and `.kairos/api-token` exists; check `http://127.0.0.1:8000/health`. |
| `mypy` reports errors | Run mypy against the exact source paths listed in §5 (not the whole repo). |
| Labs can't be reached from the browser | Expected — lab ports are not published. Access them only through the egress proxy from an authorized assessment. |
| Windows/PowerShell command errors | PowerShell doesn't support `&&` or `2>/dev/null`; run commands on separate lines and use `2>$null` for stderr suppression. |

---

## More docs

- Architecture decisions: `docs/adr/` (001–012)
- Build status and stubs: `STATUS.md`
- Public API: `docs/public-api.md`
- Cloudflare/DNS/Tunnel runbook: `docs/deployment-cloudflare.md`
