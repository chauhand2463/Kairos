<div align="center">

# KAIROS

**Evidence-driven, policy-controlled black-box security assessment platform**

![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![uv](https://img.shields.io/badge/packaging-uv-DE5FE9)
![Docker](https://img.shields.io/badge/runtime-Docker-2496ED?logo=docker&logoColor=white)
![Approach](https://img.shields.io/badge/testing-black--box-black)

[Quick Start](#quick-start) · [Architecture](#architecture) · [Terminal UI](#terminal-ui) · [Development](#development) · [Safety](#safety-model) · [Troubleshooting](#troubleshooting)

</div>

---

## Overview

Kairos observes targets **only from the outside**. It never reads a target's source code, architecture documents, or internals. Every request is checked against the rules of engagement before a connection is made, and every finding is tied to stored, hashed evidence.

> [!IMPORTANT]
> Only assess systems you are explicitly authorized to test.

### Core principles

| Principle | What it means |
|---|---|
| **Black-box only** | Nothing is inferred from target internals. |
| **Policy first** | Each request is evaluated before any connection is opened. |
| **Evidence driven** | Request/response bytes are stored, hashed, and re-verified. |
| **Separation of duties** | Agents propose. Only isolated workers touch targets. |
| **Honest results** | Failed, partial, or skipped work is never shown as clean. |

## Architecture

```mermaid
flowchart LR
    TUI[Rust + Ratatui] --> API[Application API]
    API --> RUN[Orchestrator / Durable Runner]
    API --> DB[(PostgreSQL)]
    RUN --> DB
    RUN --> WRK[Isolated Worker]
    WRK --> PROXY[Scope-aware Egress Proxy]
    PROXY --> LAB[Lab Targets on lab-net]
    WRK --> OBJ[(Shared Object Volume)]
    RUN --> OBJ
```

## Quick Start

### Prerequisites

| Tool | Version | Purpose |
|---|---|---|
| [Python](https://www.python.org/) | 3.12+ | Required by all workspace packages |
| [uv](https://docs.astral.sh/uv/) | Current | Workspace sync, lockfile, running tools |
| [Rust via rustup](https://rustup.rs/) | Pinned in `apps/tui-rs/rust-toolchain.toml` | Build the Ratatui console |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | Current | Postgres, MinIO, platform services, lab stack |

Install the native build tools for your platform:

- **Windows:** Visual Studio Build Tools with **Desktop development with C++** and a Windows SDK. On x86/x64, MinGW-w64 is also supported: put its `bin` directory on `PATH` so `gcc -dumpmachine` reports the matching MinGW target. Reopen PowerShell after installation.
- **Linux:** install a C compiler and linker (e.g. `build-essential` on Debian/Ubuntu).
- **macOS:** install the Xcode Command Line Tools (`xcode-select --install`).

The TUI needs a **real interactive terminal**. For CI or headless environments, use `uv run kairos --check`.

### Installation

**1. Clone and sync**

```bash
git clone https://github.com/chauhand2463/Kairos.git
cd Kairos
uv sync --all-packages
```

**2. Create the local folders and an API token**

```bash
uv run python -c "import pathlib; [pathlib.Path('.kairos', name).mkdir(parents=True, exist_ok=True) for name in ('objects', 'vault')]"
uv run python -c "import secrets, pathlib; pathlib.Path('.kairos/api-token').write_text(secrets.token_urlsafe(32))"
```

**3. Start the stack and apply migrations**

```bash
docker compose -f docker-compose.dev.yml up -d --wait
uv run alembic upgrade head
```

**4. Launch**

```bash
uv run kairos
```

Run from the checkout root, wherever you cloned it. On first launch, rustup can download the pinned compiler and Cargo builds the console. Subsequent launches reuse the build cache. On Windows the launcher prefers MSVC, then checks for a matching MinGW-w64 compiler. Selection applies only to this command; no `rustup override` is needed. An explicit `RUSTUP_TOOLCHAIN` takes precedence. Without rustup, the launcher uses the installed Cargo and its native toolchain.

> [!NOTE]
> The API and TUI read `.kairos/api-token` by default. Override it with `KAIROS_API_TOKEN` or `KAIROS_API_TOKEN_FILE`. The `.kairos/` directory is git-ignored. Never commit a token.

> [!TIP]
> **Windows (PowerShell):** run each command on its own line. PowerShell 5 does not support `&&`, and `2>/dev/null` should be written as `2>$null`.

## Services

| Service | Address | Notes |
|---|---|---|
| `api` | `http://127.0.0.1:8000` | Application API (loopback only) |
| `egress-proxy` | `http://127.0.0.1:8118` | Scope-aware proxy control route (loopback only) |
| `postgres` | `localhost:5432` | Platform database (pgvector) |
| `minio` | `localhost:9000` / `9001` | Object store and console |
| `temporal` | `127.0.0.1:7233` | Workflow engine (dev) |
| `temporal-ui` | `http://127.0.0.1:8233` | Temporal web UI |
| `worker`, `runner` | Internal only | Isolated worker network |

### Lab targets

| Target | Address (inside `lab-net`) |
|---|---|
| `juice-shop` | `http://juice-shop:3000` |
| `crapi-web` | `http://crapi-web:80` |
| `mailhog` | `http://mailhog:8025` |
| `aegis-shop` | `http://aegis-shop:8000` |
| `aegis-shop-fixed` (fixed twin) | `http://aegis-shop-fixed:8000` |

Lab containers run on an internal network (`internal: true`) with **no host ports** and **no internet route**. The egress proxy is the only bridge into `lab-net`.

> [!WARNING]
> Do not publish lab ports to the host. Doing so weakens worker isolation.

### Managing the stack

```bash
docker compose -f docker-compose.dev.yml down                        # stop
docker compose -f docker-compose.dev.yml down -v                     # stop and delete volumes
docker compose -f docker-compose.dev.yml up -d --force-recreate --wait   # apply compose edits
```

## Terminal UI

The TUI talks only to the local Application API. It never imports service, worker, agent, or database modules, and never contacts a target directly.

| Key | Screen or action |
|:---:|---|
| `1` | **Assessments:** live list, health, state, request budget |
| `2` | **Detail:** scope, tasks, executions, asset mapping, inventory, discovered objects |
| `3` | **Events:** durable outbox replay and live WebSocket updates |
| `4` | **Evidence:** stored artifacts and redacted previews |
| `5` | **Audit:** hash-chain verification and full records |
| `6` | **Reports and replay:** findings, artifacts, generated reports |
| `7` | **Proxy:** captured egress HTTP history |
| `8` | **Gateway:** tool grants, egress, results, and tool runs |
| `9` | **Create:** assessment wizard, private-range opt-in, domains to map |
| `0` / `?` | Help |
| `r` | Refresh |
| `s` `p` `u` `c` | Start, pause, resume, or cancel the selected assessment |
| `k` | Passive policy check (no execution) |

If the API is down or the token is missing, the TUI shows `API UNAVAILABLE` with a safe error message.

### Attack surface mapping (optional)

Domain mapping needs the tool gateway and runner, which are off by default:

```bash
docker compose -f docker-compose.dev.yml --profile asm up -d --build --wait
```

> [!CAUTION]
> Subfinder queries public internet sources about the domains you name. Only map domains you are authorized to assess. Discovered hosts are listed, not scanned, unless their origin is in scope. Katana then crawls the live origins that are in scope, without a login; the addresses it finds are listed but not tested.

Kairos compares the software versions it recognises with a local copy of the public CVE list. Download that list once, and again about every month:

```bash
docker compose -f docker-compose.dev.yml exec api kairos-api update-cves
```

The first download takes about 15 minutes, because NVD limits how fast it may be read. The matches are shown as **possible** CVEs: only the announced version was compared, nothing was tested.

## How an Assessment Works

1. **Create** an assessment on screen `9`. For lab targets, enable **Allow private lab ranges** and provide the `lab-net` CIDR (`172.23.0.0/16`).
   `LAB` mode accepts lab targets only. For anything else choose **REAL WORLD** and enter a link or document that proves the permission.
   To test as a logged-in user, fill in a normal user and an admin account. Add the optional
   pre-login session page (for example `/api/session`) to also check for session fixation. Use test accounts: Kairos opens the pages and links they can see, except links that say they log out or delete something. The form supports logins that set a session cookie; for bearer tokens use the API (`docs/public-api.md`).
2. **Start** it with `s` on screen `1`. The proof is shown again first; read it before you confirm. Expired or unapproved authorization moves it to `BLOCKED`.
3. **Plan and execute:** the runner performs preflight, commits a capped, deterministic set of passive `GET` tasks from the authorized paths, and sends them to the isolated worker.
4. **Collect evidence:** the worker stores canonical request/response bytes and returns a hashed `Evidence` record.
5. **Expand inventory:** the runner re-hashes the bytes, extracts in-scope URLs from HTML, JSON, and JavaScript, templates identifier-like path segments, and re-checks each derived target against the engagement.
6. **Record:** task, execution, evidence, inventory, audit, and outbox state are committed transactionally.
7. **Validate:** the deterministic Validator can raise a candidate to `PROBABLE`. It cannot produce `CONFIRMED` without an independent differential control.

## Safety Model

- No assessment runs without a recorded, unexpired `EngagementRules` authorization.
- Agents propose; they never execute or confirm.
- Only `workers` open target sockets, and only through the scope-aware egress proxy.
- `Confirmed` requires stored, hashed, reproducible evidence **and** an independent control.
- A form that can change something is sent at most once, even when its answer is lost.
- Credentials are always `secret://...` references outside the SecretStore.
- Credential values are never printed, logged, committed, or placed in API payloads.
- `labs/*/ground_truth.yaml` is for **scoring only**. The platform must never read it.

### Lab score

Measure how many known bugs Kairos finds. With Kairos and the practice sites running:

```bash
uv run python scripts/lab_score.py            # every practice site
uv run python scripts/lab_score.py aegis-shop # one site
```

This is the only reader of `labs/*/ground_truth.yaml`. It scans each site through the
public API, exactly as an operator would, and compares the finished findings with the
known bugs by vulnerability class, page and method. Only a site's address and its
documented test accounts are ever sent to a scan; nothing from the ground-truth file is.
A bug that was not found counts only when the scan completed without gaps and had a login;
otherwise it is reported as not measured, never as missed or clean.

### Cross-profile checks

Object-access findings require a verified owner response, an anonymous non-exposure
baseline, and two successful reads of the same URL under another established profile.
Form probes are tracked per field, and proxy-token issuance remains in the runner rather
than the public assessment API.

## Development

### Quality checks

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src services/verification/src services/reporting/src infrastructure/database/src services/api/src services/orchestrator/src services/model_gateway/src services/skill_registry/src workers/src apps/tui/src
uv run lint-imports
uv run python scripts/run_gitleaks.py
uv run pytest -q tests/unit
uv run kairos --check
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
```

### Integration tests

These require a reachable PostgreSQL instance.

**Linux / macOS**

```bash
export AIHACKER_TEST_DATABASE_URL="postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker"
uv run pytest -q tests/integration
```

**Windows (PowerShell)**

```powershell
$env:AIHACKER_TEST_DATABASE_URL="postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker"
uv run pytest -q tests/integration
```

Exact pass counts and environment limitations are recorded in [`STATUS.md`](STATUS.md). A skipped test is not a pass.

## Repository Layout

| Path | Contents |
|---|---|
| `contracts/` | Frozen Pydantic v2 models, enums, Protocols, shared DTOs, JSON Schemas |
| `services/api/` | Token-authenticated FastAPI application and lifecycle service |
| `services/orchestrator/` | Deterministic state machine and local durable runner (Temporal integration deferred) |
| `services/policy_engine/` | Pure rules-of-engagement validators and evaluator |
| `services/evidence/` | Canonical hashing, object store, audit helpers |
| `workers/` | Isolated worker control API and scope-aware egress proxy |
| `infrastructure/database/` | SQLAlchemy 2 models, Alembic migrations, append-only triggers, repositories |
| `skills/` | Skill manifest v1 packages and invalid fixtures |
| `apps/tui-rs/` | Rust + Ratatui operator console |
| `apps/tui/` | `uv run kairos` launcher and legacy Python UI |
| `labs/` | Black-box benchmark targets and scoring-only ground truth |
| `agents/`, other `services/*` | Mostly Phase 1+ stubs (see `STATUS.md`) |
| `docs/adr/` | Architecture decision records |
| `scripts/` | Schema gates, gitleaks runner, golden-fixture writer |
| `tests/` | Unit, integration, benchmark, e2e, and security suites |

## Troubleshooting

| Problem | Fix |
|---|---|
| `uv sync` fails | Check for Python 3.12+ and a current `uv`, then re-run `uv sync --all-packages`. |
| Windows reports a missing `link.exe` or `kernel32.lib` | Check the [native build tools](#prerequisites) and any `RUSTUP_TOOLCHAIN` setting. Git's `link.exe` is unrelated to MSVC. Run `uv run kairos --check` to verify the build. |
| API healthcheck times out | First start takes a few minutes. Check `docker compose -f docker-compose.dev.yml logs api`. |
| TUI shows `API UNAVAILABLE` | Confirm the stack is up, `.kairos/api-token` exists, and `http://127.0.0.1:8000/healthz` responds. |
| `mypy` reports errors | Run it against the source paths listed under [Quality checks](#quality-checks), not the whole repo. |
| Labs unreachable from browser | Expected. Access them only through an authorized assessment. |
| PowerShell command errors | Run commands on separate lines and use `2>$null` to suppress stderr. |

## Documentation

- [Architecture decisions](docs/adr/)
- [Build status and stubs](STATUS.md)
- [Public API](docs/public-api.md)
- [Cloudflare, DNS, and Tunnel runbook](docs/deployment-cloudflare.md)
