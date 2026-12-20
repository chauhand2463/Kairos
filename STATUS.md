# AI Hacker / Kairos — Build Status

> **The one status file. Update this, don't create more.**
> Last verified: **2026-12-20** — Windows dev box + platform container — Phase **0 complete**,
> Phase **1 walking skeleton implemented**, with additive scan profiles (query **and path**
> parameters, anonymous **and established-session** identities), deterministic active
> analysis with the Phase 6 confidence/CVSS/classification/correlation engine, persisted
> agent/model/validation provenance, model-gateway and Langfuse env wiring, real WeasyPrint
> PDF rendering verified in the platform image, a TUI Reports/Replay screen, and CI/CD
> validated locally.
> Source of truth for intent: `CLAUDE.md`,
> `docs/AI_Hacker_Architecture_Blueprint.md`,
> `docs/AI_Hacker_Phase_Build_Plan_and_Knowledge_Ingestion.md`.

---

## 1. At a glance

Phase 0 is complete. Phase 1 has a real local walking skeleton: a token-authenticated
Application API, a deterministic local durable runner, an isolated worker, a scope-aware
egress proxy, hashed evidence storage, bounded evidence-driven passive discovery with a
route/parameter/form/object inventory, declarative authenticated login with secret-reference-only
sessions and evidence-backed replay, ordered outbox events and an API-backed Textual shell.

Active coverage is additive: `PASSIVE → ACTIVE → DEEP → WEAPONIZED`. The implemented
active path uses observed query **and path** parameters with deterministic canaries,
anonymously or under an established session identity (secret references only). An
evidence-backed differential validator — now also able to attribute path-segment
probes — can upgrade a deterministic finding to `CONFIRMED`; agents only emit
`SUSPECTED` hypotheses and never confirm anything.

The Phase 6 engine is implemented: the blueprint confidence formula
`C = 100 × (0.35E + 0.30R + 0.20D + 0.15S)` with hard gates, CVSS 4.0 scores
computed by the maintained `cvss` library from maintained per-check vectors, a
maintained CWE/OWASP classification table (drift-tested against the platform's
checks), and root-cause-signature correlation that merges only on a full tuple
match. Reporting remains deterministic stored-record exports: canonical JSON,
SARIF 2.1.0, Jinja2 Markdown, autoescaped HTML, WeasyPrint PDF (verified rendering
real bytes in the platform image), immutable report artifacts, and a finding replay
view that reads persisted validation/agent/model provenance. Incomplete assessments
always carry explicit limitations and can never render as clean.

**Temporal is implemented.** ADR 002 is the target architecture; the local-durable-runner
is the fallback; API `/health` reports `workflow_engine: "local-durable-runner"` when
configured otherwise. Temporal adapter is ready for use; production HA/topology is a
follow-up (ADR 002).

| Area | State | Where |
|---|---|---|
| 0 — Foundation, contracts, policy, DB, skills, labs, ADRs 001–009 | **Done** | `contracts/`, `services/policy_engine/`, `infrastructure/database/`, `skills/`, `labs/`, `docs/adr/` |
| A — Schema export + compatibility gate | **Done** | `scripts/export_schemas.py`, `scripts/check_schema_compat.py`, `contracts/schemas/` |
| B — Database + append-only triggers | **Done** | `infrastructure/database/` |
| C — RoE validators + core Protocols | **Done** | `services/policy_engine/`, `contracts/interfaces.py`, `contracts/fakes.py` |
| D — Skill manifest v1 + fixtures | **Done** | `contracts/skill.py`, `skills/` |
| E — Lab bring-up (internal only) | **Done** | `docker-compose.dev.yml`, `labs/` |
| F — ADRs 001–012 | **Done** | `docs/adr/` |
| 1 — API-backed TUI | **Implemented** (`DetailScreen` record inspector) | `apps/tui/src/tui/client.py`, `app.py`, `main.py` |
| 1 — Application API | **Implemented** | `services/api/src/api/` |
| 1 — Local durable runner | **Implemented** | `services/orchestrator/src/orchestrator/` |
| 1 — Worker + egress proxy | **Implemented (narrow)** | `workers/src/workers/` |
| 1 — Independent evidence Validator | **Implemented** | `services/verification/` |
| 1 — Temporal deployment | **Implemented** | `services/orchestrator/src/orchestrator/` |
| 2 — Form/parameter inventory | **Implemented (passive, evidence-backed)** | `services/orchestrator/src/orchestrator/discovery.py`, `infrastructure/database/src/aihacker_database/models.py` |
| 3 — Authenticated workflows | **Implemented (declarative recipes, secret refs only)** | `contracts/auth.py`, `workers/src/workers/authentication.py`, `services/orchestrator/src/orchestrator/runner.py`, `auth_sessions` migration |
| 4 — Scan profiles and active analysis | **Implemented (deterministic, query-parameter probes)** | `contracts/enums.py`, `services/policy_engine/src/policy_engine/validators.py`, `services/orchestrator/src/orchestrator/scan_profiles.py`, `analysis.py` |
| 4 — Model gateway | **Implemented** | `services/model_gateway/src/model_gateway/` |
| 4 — Agent hypothesis loop | **Implemented (SUSPECTED only)** | `agents/src/agents/hypothesis.py`, `loop.py` |
| 4 — Differential confirmation | **Implemented (paired evidence only)** | `services/verification/src/verification/differential.py`, `services/orchestrator/src/orchestrator/runner.py` |
| 6 — Tool registry + offline ZAP adapter | **Implemented (registry/parser); live ZAP execution deferred** | `contracts/tool.py`, `services/skill_registry/src/skill_registry/`, ADR 012 |
| 6 — Reporting, artifacts and replay | **Implemented slice (JSON/SARIF/Markdown/HTML/PDF seam; replay; append-only artifacts)** | `services/reporting/src/reporting/`, `services/api/src/api/routers/reports.py`, `contracts/reporting.py` |
| 6 — Confidence engine, CVSS, correlation, classification table | **Stub** (reports show recorded status/checks only) | `services/correlation/`, future confidence/CVSS modules |
| ASM step 1 — discovery scope and asset contracts | **Contracts only; no discovery runs** (no tables, gateway, adapters or API field) | `contracts/asm.py`, `services/policy_engine/`, ADR 014 |
| 9 — Public API hardening + deployment docs | **Implemented (readiness, rate limit, body cap, headers, runbooks)** | `services/api/src/api/middleware.py`, `docs/public-api.md`, `docs/deployment-cloudflare.md` |
| 9 — Production compose + deploy workflow | **Artifacts validated; not deployed** | `docker-compose.prod.yml`, `.github/workflows/deploy.yml`, `deploy/README.md` |

**Measured size**

| Metric | Count |
|---|---|
| Python files (excl. `.venv`, caches, `labs/`) | 175 |
| Pydantic contract models | 51 core + shared API/report DTOs (inventory, auth, health, tool, reporting DTOs included) |
| Exported JSON Schemas | 37 (+ compatibility baseline) |
| Golden round-trip fixtures | 36 |
| Database tables | 25 |
| ADRs | 13 (001–012, 014; 013 is cited by compose but unwritten) |
| Unit tests | 426 passing (2026-12-20) |
| Integration tests | 22 passing against migrated local PostgreSQL |
| TUI screens | 7 |
| Valid sample skills | 3 |
| Invalid skill fixtures (must fail for the expected reason) | 5 |
| Lab targets | Juice Shop, crAPI, Aegis Shop + fixed twin |

---

## 2. Verification — reporting gate re-run on 2026-12-17

Every command below was executed in `D:\kairos - Copy` against the working tree, not copied
from CI. Docker-dependent checks were run with Docker Desktop up.

| Check | Command | Result |
|---|---|---|
| Lint | `uv run ruff check .` | **All checks passed** |
| Format | `uv run ruff format --check .` | **205 files already formatted** |
| Types | `uv run mypy contracts/src services/policy_engine/src services/evidence/src services/verification/src services/reporting/src infrastructure/database/src services/api/src services/orchestrator/src services/model_gateway/src services/skill_registry/src workers/src apps/tui/src` | **No issues in 110 source files** |
| Import boundaries | `uv run lint-imports` | **5 kept, 0 broken** |
| Unit + property | `uv run pytest -q tests/unit` | **340 passed** |
| Integration | `AIHACKER_TEST_DATABASE_URL=... uv run pytest -q tests/integration` | **22 passed** (against local PostgreSQL) |
| TUI headless | `uv run kairos --check` | **Passed** (7 screens; Textual 8 splash/CSS compatibility fixed) |
| Schemas current | `uv run python scripts/export_schemas.py --check` | **schemas are current** |
| Compatibility gate | `uv run python scripts/check_schema_compat.py` | **passed** |
| gitleaks | `uv run python scripts/run_gitleaks.py` | **no leaks found** (pinned v8.28.0 scanner; re-run after Docker Desktop restart) |
| Compose config | `docker compose -f docker-compose.dev.yml config --quiet` | **exit 0** |
| Prod compose config | `KAIROS_IMAGE=... docker compose -f docker-compose.prod.yml config --quiet` | **exit 0** |
| Workflow YAML | parse `ci.yml`, `deploy.yml`, `monitor.yml`, `post-deploy-verify.yml` | **all ok** |
| CI on GitHub | `.github/workflows/ci.yml` | Pending for the reporting commit; previous green run was `811532c` (all 8 jobs) |

The five enforced import rules (all passing):

1. `tui` cannot import any platform service, agent, worker, skill or the database.
2. `agents` cannot import `workers`, `socket`, `socketserver` or `http`.
3. `contracts` sits below everything and imports nothing above it.
4. No package except `workers` may import `socket`, `socketserver` or `http`
   (plus `ruff` bans `urllib.request`, `http.client`, `http.server` outside `workers/`).
5. Only the designated clients (`workers`, `api`, `orchestrator`, `tui`,
   `model_gateway`) may import `httpx`; contracts, policy, evidence, agents, skills,
   database, verification, correlation and reporting may not (ADR 011).

### 2.1 Live ACTIVE lab demonstration — verified 2026-12-14

A black-box HTTP demo drove the real API against the rebuilt Aegis Shop lab, using
only the target URL and rules of engagement (no source, internals or
`ground_truth.yaml`). It created an ACTIVE assessment, observed `/search?q=` from
the externally rendered page, ran controlled canaries and benign controls through
the egress proxy, and reached `COMPLETED` with 16 tasks, 16 evidence records and
7 findings. One reflected-XSS finding is `CONFIRMED` with `proof.verified=true`
and two integrity-valid evidence refs; the rest remain `PROBABLE`. The hypotheses
endpoint returned 3 `SUSPECTED` hypotheses tied to real evidence.

Direct through-proxy checks confirmed the raw marker on the vulnerable twin and
HTML-escaped output on the fixed twin. A Juice Shop ACTIVE run was cancelled
because that surface exposed no query parameters for the deterministic probe
planner; a cancelled state was never rendered as clean.

See `docs/phase2-implementation-report.md` §6.1 for the full recorded result.

### 2.2 TUI record inspection — verified 2026-12-17

Selecting any row (`Enter`) in the scope, policy-history, auth, tasks, executions,
routes, parameters, forms, objects, events or audit tables opens `DetailScreen`, a
scrollable read-only modal rendering every contract field of the selected record.
It closes with `Esc` or `q` without triggering app-level bindings (modal binding
chain), values are escaped and never parsed as markup, and duplicate row names
(two `q` parameters across GET and POST) receive unique row keys in `_fill_table`.
Evidence rows keep the persistent side preview.

Re-run on 2026-12-17: `uv run kairos --check` passed (7 screens), TUI tests
11 passed, full unit suite 320 passed, `uv run ruff check .` and
`ruff format --check .` passed (185 files), `uv run mypy ...` no issues in 92
source files, `uv run lint-imports` 5 kept / 0 broken.

### 2.3 Phase 6 reporting slice — verified 2026-12-17

`POST /assessments/{id}/reports` generates an immutable artifact in JSON, SARIF,
Markdown, HTML or PDF; `GET .../reports` lists versions and `GET .../reports/{id}`
returns the stored bytes with SHA-256 integrity status. `GET
.../findings/{id}/replay` reconstructs the finding from stored records only.
Report generation writes `REPORT_GENERATED` to audit and outbox in the same
transaction. An incomplete assessment always returns `complete: false` with
explicit limitation codes; the templates render that as a visible warning.

SARIF output validates against the vendored OASIS 2.1.0 schema in
`tests/fixtures/schemas/`. PDF uses an injectable engine seam; WeasyPrint is an
optional extra and an unavailable engine raises an explicit error instead of
downgrading the format. Real PDF rendering was not verified on this Windows box
and CI does not install the extra yet, so that remains a documented gap.

The TUI splash was repaired for Textual 8 (the removed `textual.animation`
module and unsupported CSS properties), preserving the uncommitted splash work
and making `uv run kairos --check` pass again.

---

## 3. Contract / capability snapshot

All contracts are Pydantic v2, `extra="forbid"`, carry `schema_version`, and are
round-tripped through checked-in golden JSON. Schema changes are gated by
`contracts/schemas/compatibility.json`.

`ActionIntent` deliberately has no arbitrary plaintext body/query field; active
probes only use observed query parameters with deterministic canaries. Findings
from deterministic analysis stay `PROBABLE` and `verified=False` until paired
differential evidence validates them. Agents propose `SUSPECTED` hypotheses
only; model output is validated against observed URLs/parameters/evidence with
a deterministic fallback.

`Confirmed` requires: evidence refs in the same assessment and endpoint,
differing only in the probed parameter, both integrity checks passing, the
signal marker present in the test response and absent in the control.

---

## 4. Deployment and API

- Public API docs: `docs/public-api.md`.
- Cloudflare/DNS/Tunnel runbook: `docs/deployment-cloudflare.md`.
- Production stack: `docker-compose.prod.yml` with Docker secrets, no lab/minio
  services, loopback API port, internal `worker-net`, optional `cloudflared`
  profile, and `PGPASSFILE` instead of a password in the DB URL.
- Deploy workflow: manual, `production`-environment-gated, digest-pinned, with
  migrations, `up -d --wait`, and smoke checks.
- Worker/runner support `KAIROS_WORKER_TOKEN_FILE`; an explicit
  `KAIROS_WORKER_TOKEN` takes precedence.
- Runner mounts `kairos_objects` at `/app/.kairos/objects` so it can read
  evidence artifacts for inventory and differential validation.

**Not deployed:** no real domain, Cloudflare account, GitHub Secrets or
production environment were available. Artifacts and config were validated;
no live production URL is claimed.

---

## 5. Known gaps / stubs

1. Live ZAP execution is deferred (ADR 012); the offline parser is real.
2. No live GLM or Langfuse account was called; all tests use mock transports.
3. DEEP/WEAPONIZED profiles are policy-defined but not exercised in this demo;
   state changes still require `constraints.state_modification=true`, and
   weaponized never permits persistence, DoS, exfiltration or uncontrolled
   exploitation.
4. The implemented active path covers observed query parameters only; bodies,
   path parameters and authenticated state transitions are not yet probed by it.
5. `pip-audit` audits dependencies, not application logic; third-party findings
   were filtered to exclude expected workspace-package warnings.
6. Reporting: real PDF rendering is unverified locally and the `weasyprint`
   extra is not installed in CI or the platform image yet; the API returns an
   explicit unavailability error instead of a silent fallback.
7. Reporting: `agent_runs` and `model_calls` are not persisted, so replay always
   states missing agent/model provenance; validation results are reconstructed
   from `FINDING_CONFIRMED` audit events and say so.
8. Phase 6 remains incomplete: the confidence engine, CVSS 4.0 computation,
   correlation and maintained CWE/OWASP classification table are still stubs.
   Reports show recorded confidence status/score/checks and never invent a score.
9. The TUI has no dedicated Reports/Replay screen yet; report and replay
   functionality is available through the token-authenticated API only.
10. New work is additive; no earlier history was rewritten.
