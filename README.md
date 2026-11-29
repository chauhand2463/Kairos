# AI Hacker / Kairos

An evidence-driven, policy-controlled **black-box** security assessment platform.
The platform observes targets only from the outside; it never reads a target's source
or internals.

> **Current state: Phase 0 only.** Contracts, database schema, policy validators,
> skill linting, lab targets and a read-only TUI console exist. There is no API, no
> worker, no egress proxy and no assessment execution yet. See
> [`STATUS.md`](STATUS.md) for the authoritative build status and open gaps.

---

## Prerequisites

| Tool | Version | Why |
|---|---|---|
| Python | 3.12+ | all workspace packages declare `requires-python >=3.12` |
| [uv](https://docs.astral.sh/uv/) | current | workspace sync, lockfile, running tools |
| Docker Desktop | current | PostgreSQL/MinIO integration tests and the lab stack |

The TUI needs a **real interactive terminal** (PowerShell, Windows Terminal, Git Bash,
macOS Terminal, etc.). It will not run through a pipe or a non-TTY shell.

---

## 1. Install

From the repository root:

```bash
uv sync --all-packages
```

For the exact locked set (what CI uses):

```bash
uv sync --frozen --all-packages
```

---

## 2. Run the TUI

```bash
uv run kairos
```

Alternatives:

```bash
uv run python -m tui
```

| Key | Screen |
|---|---|
| `1` | Dashboard — Phase 0 tracks, exit criteria, live artifact counts |
| `2` | Contracts — exported models, fields, required fields, enums |
| `3` | Status — the full `STATUS.md` |
| `4` | ADRs — `docs/adr/*.md` |
| `5` | Labs — canonical internal lab endpoints |
| `6` / `?` | Help |
| `r` | Re-read `STATUS.md`, contracts and ADRs |
| `q` | Quit |

The TUI is deliberately **read-only**. It opens no sockets and displays only local
artifacts; it never fabricates assessment progress.

Headless check (used by CI, no interactive terminal required):

```bash
uv run kairos --check
```

Save a screenshot while checking:

```bash
uv run kairos --check --screenshot .kairos/dashboard.svg
```

---

## 3. Start the local infrastructure and labs

```bash
docker compose -f docker-compose.dev.yml up -d --wait
```

This starts:

- `postgres` (pgvector) — platform database, published on `localhost:5432`
- `minio` (S3-compatible) — object store, console on `localhost:9001`
- Juice Shop, the crAPI stack, MailHog, Aegis Shop and its fixed twin

All lab containers are attached **only** to `lab-net` (`internal: true`). They publish
**no host ports** and have **no internet route**; this is ADR 009. Address them by
service name from inside `lab-net`:

| Target | Internal URL |
|---|---|
| Juice Shop | `http://juice-shop:3000` |
| crAPI | `http://crapi-web:80` |
| MailHog | `http://mailhog:8025` |
| Aegis Shop (vulnerable) | `http://aegis-shop:8000` |
| Aegis Shop (fixed twin) | `http://aegis-shop-fixed:8000` |

Check a lab from another lab container:

```bash
docker exec ai-hacker-dev-juice-shop-1 /nodejs/bin/node \
  -e "fetch('http://aegis-shop:8000/api/health').then(r=>r.text()).then(console.log)"
```

Expected: `{"status":"ok","service":"aegis-shop","version":"0.1.0","fixed":false}`.

Because labs are internal-only, `http://127.0.0.1:8080` and the other old host URLs
will **not** work. Manual browser inspection requires an authorized proxy or tunnel;
do not add host ports to labs.

Stop the stack:

```bash
docker compose -f docker-compose.dev.yml down
```

Remove the stateful volumes (Postgres, MinIO, crAPI databases):

```bash
docker compose -f docker-compose.dev.yml down -v
```

After editing `docker-compose.dev.yml`, recreate containers so old definitions are not
reused:

```bash
docker compose -f docker-compose.dev.yml up -d --force-recreate --wait
```

---

## 4. Run the database migrations

The integration tests create and migrate the schema themselves. To run Alembic
against the dev database:

```bash
uv run alembic upgrade head
```

The database URL comes from `alembic.ini` / the environment. Dev credentials are the
obvious lab-only defaults `aihacker` / `aihacker_dev_only`; never reuse them.

---

## 5. Verify the project

Run the same gates as CI:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src \
  services/orchestrator/src services/api/src workers/src apps/tui/src
uv run lint-imports
uv run python scripts/run_gitleaks.py
uv run pytest -q tests/unit
uv run kairos --check
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
```

Integration tests need PostgreSQL running:

```bash
AIHACKER_TEST_DATABASE_URL="postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker" \
  uv run pytest -q tests/integration
```

Expected today: 87 unit tests and 8 integration tests pass, the TUI check mounts all
six screens, and gitleaks reports no leaks.

---

## 6. Repository layout

| Path | Contents |
|---|---|
| `contracts/` | frozen Pydantic v2 boundary models, enums, Protocols, exported JSON Schemas |
| `services/policy_engine/` | pure rules-of-engagement validators |
| `services/evidence/` | canonical content hashing |
| `infrastructure/database/` | SQLAlchemy 2 models, Alembic migration, append-only triggers |
| `skills/` | skill manifest v1 valid packages and invalid fixtures |
| `apps/tui/` | read-only Phase 0 Textual console |
| `labs/` | black-box benchmark targets and scoring-only ground truth |
| `agents/`, `workers/`, `services/*` | Phase 1+ stubs; named as stubs in `STATUS.md` |
| `docs/adr/` | architecture decisions 001–009 |
| `tests/` | unit, integration, benchmark, e2e and security suites |
| `STATUS.md` | the one build-status file |

---

## 7. Troubleshooting

**`stdin is not a tty`** — launch `uv run kairos` from an interactive terminal, not
from a pipe, CI step or non-interactive shell. Use `uv run kairos --check` headless.

**A lab URL refuses connection from the host** — expected. Labs are internal-only by
ADR 009; use a container on `lab-net` or the Phase 1 egress proxy (not built yet).

**`crapi-identity` crash-loops** — containers were created from an older compose
definition. Recreate with `up -d --force-recreate --wait`.

**`crapi-web` / `crapi-workshop` stay `Created`** — dependencies were still starting.
Run `up -d --wait`, then re-run `up -d` for stragglers.

**`uv sync --frozen` fails** — the lockfile does not match `pyproject.toml`. Fix the
dependency change and commit the updated `uv.lock`; do not bypass `--frozen`.

---

## 8. Safety rules

- Never assess a target without a recorded, unexpired `EngagementRules` authorization.
- Agents propose; they never execute or confirm. Only `workers` may open sockets, and
  only through the scope-aware egress proxy.
- `Confirmed` requires stored, hashed, reproducible evidence validated by the
  Validator.
- Credentials are always references (`secret://...`), never values.
- `labs/*/ground_truth.yaml` is for **scoring only**. The platform must never read it.
