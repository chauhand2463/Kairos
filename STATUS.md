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
| 4 — Scan profiles and active analysis | **Implemented (deterministic, query + path probes, session replay)** | `contracts/enums.py`, `services/policy_engine/src/policy_engine/validators.py`, `services/orchestrator/src/orchestrator/scan_profiles.py`, `analysis.py`, `discovery.py` |
| 4 — Model gateway | **Implemented (env-wired provider + Langfuse; deterministic without a key)** | `services/model_gateway/src/model_gateway/`, `services/orchestrator/src/orchestrator/model_provider.py` |
| 4 — Agent hypothesis loop | **Implemented (SUSPECTED only; run/model provenance persisted)** | `agents/src/agents/hypothesis.py`, `loop.py`, `services/orchestrator/src/orchestrator/runner.py` |
| 4 — Differential confirmation | **Implemented (paired evidence; query + path slots)** | `services/verification/src/verification/differential.py`, `services/orchestrator/src/orchestrator/runner.py` |
| 6 — Tool registry + offline ZAP adapter | **Implemented (registry/parser); live ZAP execution deferred** | `contracts/tool.py`, `services/skill_registry/src/skill_registry/`, ADR 012 |
| 6 — Reporting, artifacts and replay | **Implemented (JSON/SARIF/Markdown/HTML/PDF; replay reads persisted provenance; append-only artifacts)** | `services/reporting/src/reporting/`, `services/api/src/api/routers/reports.py`, `contracts/reporting.py` |
| 6 — Confidence engine, CVSS, correlation, classification table | **Implemented (blueprint formula + hard gates; library-computed CVSS 4.0; root-cause signatures; drift-tested table)** | `services/correlation/src/correlation/` |
| 9 — Public API hardening + deployment docs | **Implemented (readiness, rate limit, body cap, headers, runbooks)** | `services/api/src/api/middleware.py`, `docs/public-api.md`, `docs/deployment-cloudflare.md` |
| 9 — Production compose + deploy workflow | **Artifacts validated; not deployed** | `docker-compose.prod.yml`, `.github/workflows/deploy.yml`, `deploy/README.md` |

**Measured size**

| Metric | Count |
|---|---|
| Python files (excl. `.venv`, caches, `labs/`) | 191 |
| Pydantic contract models | 53 core + shared API/report DTOs (inventory, auth, health, tool, reporting DTOs included; the in-progress proxy DTOs are not registered for schema export yet) |
| Exported JSON Schemas | 32 (+ compatibility baseline) |
| Golden round-trip fixtures | 31 |
| Database tables | 26 |
| ADRs | 12 |
| Unit tests | 391 passing + 1 real-PDF skip on hosts without native libraries |
| Integration tests | 23 passing against migrated local PostgreSQL |
| TUI screens | 9 |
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

### 2.4 Phase 6 engine, provenance persistence and PDF — verified 2026-12-20

- **Confidence/CVSS/classification/correlation** (`services/correlation/`): the
  blueprint formula with hard gates, library-computed CVSS 4.0 scores from
  maintained per-check vectors, a drift-tested CWE/OWASP table, and
  root-cause-signature grouping. `issues_to_findings` now fills
  `severity.score/cvss_version` and `confidence.score`; the confirmation path
  scores confirmed findings and persists the validator verdict.
- **Provenance persistence**: new append-only `validation_results` table
  (migration `h8b9c0d1e2f3`, trigger-tested); repositories for
  `agent_runs`/`model_calls`; the runner writes all three. Replay and reports
  read them and emit missing-provenance/reconstruction limitations only when
  records are genuinely absent.
- **Active probing**: PATH parameters are recorded from route templates and
  probed on their concrete segment; established sessions replay their own
  observations under secret-reference headers; the differential validator
  attributes `path[i]` slots. DEEP/WEAPONIZED budgets now bind over both
  locations.
- **Model/Langfuse wiring**: `model_provider_from_env` builds the gateway only
  when an API key is present; the dev compose passes `KAIROS_MODEL_*` /
  `KAIROS_LANGFUSE_*` through; no key means a fully deterministic runner.
- **PDF**: the platform image installs Pango/Cairo libs and syncs the `pdf`
  extra; a real render was confirmed inside the built image and through the
  live dev API (`%PDF-1.7`, 28,798 bytes, integrity verified). CI installs the
  libs + extra and runs the real-render test; hosts without the native
  libraries skip it explicitly.
- **TUI**: new Reports/Replay screen (screen 6) with findings, replay modal,
  artifact preview and per-format generation; `uv run kairos --check` mounts
  all 9 screens (the proxy-traffic screen belongs to a separate in-progress
  session).

Measured this round: 391 unit tests passing (+1 real-PDF skip on Windows),
23 integration tests passing against migrated local PostgreSQL, mypy strict
clean on 120 source files, 5/5 import contracts kept, schema export and
compatibility gate passing, `ruff check`/`format` clean on all tracked code.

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

1. Live ZAP execution is still deferred (ADR 012); the offline parser is real.
    Before `enabled_by_default` can change, a live run must satisfy every ADR 012
    obligation: a reviewed bounded automation plan, worker-side routing that
    reaches the target only through the egress proxy, the report stored as hashed
    evidence and parsed via `parse_zap_report`, and a lab-verified differential
    run. No worker-side ZAP runner exists yet.
2. GLM and Langfuse are now env-wired (`KAIROS_MODEL_*`, `KAIROS_LANGFUSE_*`
    passthrough in the dev compose; `model_provider_from_env` builds the gateway
    only when an API key is present), but no live GLM or Langfuse account was
    called; all tests use fake/mock transports. Without a key the runner stays
    fully deterministic.
3. DEEP/WEAPONIZED profiles now plan real work (larger budgets over query and
    path probes, including established-session replays), but they have not been
    exercised in a live lab demo yet; state changes still require
    `constraints.state_modification=true`, and weaponized never permits
    persistence, DoS, exfiltration or uncontrolled exploitation.
4. The active path now covers observed query and path parameters (anonymous and
    established-session identities). FORM/BODY/HEADER/COOKIE probing remains
    structurally blocked: `ActionIntent` carries no plaintext body, so those
    locations can only carry secret references, and the deterministic planner
    never invents values for them.
5. `pip-audit` audits dependencies, not application logic; third-party findings
    were filtered to exclude expected workspace-package warnings.
6. Reporting: real PDF rendering is verified in the platform image (Pango/Cairo
    libs installed, `pdf` extra synced, a real `%PDF` render confirmed inside the
    container) and CI installs the libs + extra and runs the real-render test.
    The test skips explicitly on hosts without the native libraries (Windows dev
    box); an unavailable engine still raises an explicit error instead of a
    silent fallback.
7. Reporting: `validation_results` (append-only, migration `h8b9c0d1e2f3`),
    `agent_runs` and `model_calls` are now persisted by the runner; replay and
    reports read those rows and attribute agent role, model profile/id and full
    marker/reason detail. Missing-provenance and reconstruction limitations are
    emitted only when records are genuinely absent (legacy rows); audit-event
    reconstruction remains as the legacy fallback.
8. Phase 6 is implemented: confidence engine (blueprint formula + hard gates),
    CVSS 4.0 computed by the maintained `cvss` library from maintained per-check
    vectors, maintained CWE/OWASP classification table (drift-tested against the
    platform's checks), and root-cause-signature correlation. Reports show
    status, score and passed/failed checks; scores are never model-invented.
9. The TUI has a dedicated Reports/Replay screen (screen 6): findings with
    severity/CVSS/confidence, replay modal (validations, provenance,
    limitations), artifact list with byte preview, and JSON/Markdown/HTML/PDF/
    SARIF generation. (A separate in-progress session is adding a proxy-traffic
    viewer screen; its contract models are not yet registered for schema export.)
10. New work is additive; no earlier history was rewritten.
