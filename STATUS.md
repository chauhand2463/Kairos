# AI Hacker — Build Status

> **The one status file. Update this, don't create more.**
> Last verified: **2026-11-29** · Windows dev box · Phase **0** (Architecture & Contracts)
> Source of truth for intent: `CLAUDE.md`, `docs/AI_Hacker_Architecture_Blueprint.md`,
> `docs/AI_Hacker_Phase_Build_Plan_and_Knowledge_Ingestion.md`.

---

## 1. At a glance

**Phase 0 is code-complete and green on this machine. Phase 1 has not started.**
Nothing in the repo talks to a non-lab target; there is no target-facing network code
yet. A read-only Phase 0 console (`apps/tui`) launches and renders the artifacts below;
it is a viewer, not the Phase 1 assessment TUI.

| Phase 0 track | State | Where |
|---|---|---|
| 0 · Foundation (workspace, tooling, contracts) | **Done** | `pyproject.toml`, `contracts/` |
| A · Schema export + compatibility gate | **Done** | `scripts/export_schemas.py`, `scripts/check_schema_compat.py`, `contracts/schemas/` |
| B · Database (SQLAlchemy 2 + Alembic, append-only) | **Done** | `infrastructure/database/` |
| C · RoE validators + core Protocols | **Done** | `services/policy_engine/`, `contracts/interfaces.py`, `contracts/fakes.py` |
| D · Skill manifest v1 + fixtures | **Done** | `contracts/skill.py`, `skills/` |
| E · Lab bring-up | **Done** | `docker-compose.dev.yml`, `labs/` |
| F · ADRs 001–009 | **Done** | `docs/adr/` |
| Phase 0 console (read-only TUI) | **Done** | `apps/tui/src/tui/` |

**Measured size**

| Metric | Count |
|---|---|
| Python files (excl. `.venv`, caches) | 76 |
| Python lines | 7,511 |
| Pydantic contract models | 44 |
| Contract enums | 19 |
| Exported JSON Schemas | 19 |
| Golden round-trip fixtures | 17 |
| Database tables | 22 |
| Unit tests | 87 passing |
| Integration tests (live PostgreSQL) | 8 passing |
| TUI screens | 6 |
| TUI tests | 4 |
| Valid sample skills | 3 |
| Invalid skill fixtures (must fail) | 5 |
| Lab targets | 3 (Juice Shop, crAPI, Aegis Shop + fixed twin) |
| Seeded ground-truth issues | 7 (2 / 2 / 3) |
| ADRs | 9 |

---

## 2. Verification — run on 2026-11-29

Every command below was executed in `D:\kairos` against the working tree, not copied
from CI.

| Check | Command | Result |
|---|---|---|
| Lint | `uv run ruff check .` | **All checks passed** |
| Format | `uv run ruff format --check .` | **All files already formatted** |
| Types | `uv run mypy contracts/src services/policy_engine/src services/evidence/src services/orchestrator/src services/api/src workers/src apps/tui/src` | **No issues in 37 source files** |
| Import boundaries | `uv run lint-imports` | **4 kept, 0 broken** |
| Unit + property | `uv run pytest -q tests/unit` | **87 passed** (5.6 s) |
| Integration | `AIHACKER_TEST_DATABASE_URL=… uv run pytest -q tests/integration` | **8 passed** (3.1 s) |
| TUI headless | `uv run kairos --check` | **6 screens mounted, tables populated** |
| Schemas current | `uv run python scripts/export_schemas.py --check` | **schemas are current** |
| Compatibility gate | `uv run python scripts/check_schema_compat.py` | **passed** |
| frozen sync | `uv sync --frozen --all-packages` | **Checked 109 packages** |
| Labs up | `docker compose -f docker-compose.dev.yml up -d` | all 12 containers healthy/running |
| Lab reachability inside `lab-net` | `juice-shop` → `http://aegis-shop:8000/api/health` | **200 `{"status":"ok"}`** |
| Lab egress | `juice-shop` → `http://example.com` | **blocked** (`EAI_AGAIN`) |
| Host ports on labs | `docker port aegis-shop / juice-shop / crapi-web` | **none**, by ADR 009 |
| gitleaks | `uv run python scripts/run_gitleaks.py` | **no leaks found** (1.05 MB) |
| CI on GitHub | — | **never run**: the Git repository has no commits or remote yet |

The four enforced import rules (all passing):

1. `tui` cannot import any platform service, agent, worker, skill or the database.
2. `agents` cannot import `workers`, `socket`, `socketserver` or `http`.
3. `contracts` sits below everything and imports nothing above it.
4. No package except `workers` may import `socket`, `socketserver` or `http`
   (plus `ruff` bans `urllib.request`, `http.client`, `http.server` outside `workers/`).

---

## 3. What is genuinely implemented

### 3.1 `contracts/` — the frozen boundaries

44 Pydantic v2 models, all `extra="forbid"`, immutable where it matters, every model
carrying `schema_version`. Exported surface (`contracts/src/contracts/__init__.py`):

- **Assessment domain** — `Assessment`, `EngagementRules`, `EngagementTarget`,
  `EngagementConstraints`, `AuthorizationGrant`, `ScopeEntry`, `AuthProfile`
- **Action / execution** — `ActionIntent`, `Target`, `ExecutionResult`
- **Decisioning** — `PolicyDecision`, `ValidationResult`
- **Findings** — `Hypothesis`, `Finding` (+ `FindingSeverity`, `FindingConfidence`,
  `FindingProof`, `FindingAffected`, `FindingRemediation`, `FindingClassification`)
- **Evidence** — `Evidence`, `EvidenceArtifacts`, `EvidenceContext`, `EvidenceIntegrity`
- **Audit** — `AuditEvent` with a real hash-chain (`GENESIS_HASH`, `prev_hash`)
- **Model gateway** — `ModelRequest`, `ModelResponse`
- **Skills** — `SkillManifest` with a closed step language
- **Base** — `ContractModel`, `CURRENT_SCHEMA_VERSION`
- **19 enums** — `ActionType`, `RiskLevel`, `AssessmentState`, `TaskStatus`,
  `ErrorCode`, `EvidenceType`, `ConfidenceStatus`, `VerificationLevel`, `Decision`,
  `ExecutionStatus`, `SeverityRating`, `AgentRole`, `ModelOutcome`, `LoginType`,
  `SkillStatus`, `SkillCategory`, `ApplicationType`, `SourceType`, `StepOp`
- **Terminal-state guarantees** — `TERMINAL_ASSESSMENT_STATES`,
  `TERMINAL_TASK_STATUSES`, so "incomplete" can never render as "clean"
- **`RISK_RANK` / `max_risk` / `STEP_OP_RISK`** — risk is derived, never asserted

Cross-boundary Protocols, each with an in-memory fake (`contracts/fakes.py`):
`SecretStore`, `ObjectStore`, `ModelProvider`, `Worker`, `Validator`, `Collector`,
`Parser`.

**Proof it works:** 17 checked-in golden JSON fixtures in `tests/fixtures/golden/`
round-trip through the models; `tests/unit/test_contract_roundtrip.py` fails if any
field drifts.

### 3.2 `services/policy_engine/` — pure rules-of-engagement checks

`validators.py`, 165 lines, no I/O, no clock reads, no DNS — the caller supplies
`now` and any resolved address. Deterministic, so the model never gets a vote.

Enforced today:

- authorization approved and **not expired**
- origin must be in scope, with explicit `scheme://host:port` matching
- wildcard origins rejected unless `allow_wildcard_origins` is set
- **excluded paths win over allowed paths**, matched on segment boundaries
- private / loopback / link-local addresses denied unless `allow_private_ranges`,
  and then only inside `allowed_private_cidrs`
- resolved-address check (defence against DNS rebinding once the proxy exists)
- action type allow-list, permitted auth profiles, per-assessment request budget
- `STATE_CHANGING` denied unless `state_modification=true`
- a category may not be both allowed and prohibited

**Proof:** `tests/unit/test_policy_validators.py` — 181 lines, including Hypothesis
property tests.

### 3.3 `services/evidence/` — content hashing

`hashing.py` (41 lines) implements the stable canonical-bytes → SHA-256 path that
`EvidenceIntegrity` and the append-only `evidence` table both depend on.
**Proof:** `tests/unit/test_evidence_hashing.py`.

### 3.4 `infrastructure/database/` — schema + migrations

SQLAlchemy 2 models for **22 tables**: `assessments`, `scope_entries`,
`auth_profiles`, `assets`, `routes`, `tasks`, `agent_runs`, `action_intents`,
`executions`, `skills`, `skill_versions`, `skill_sources`, `cve_records`,
`evidence`, `hypotheses`, `findings`, `finding_evidence`, `model_calls`,
`audit_events`, `report_artifacts`, `outbox`, `objects`.

- Alembic migration `e71d4ea53cc4` (715 lines) creates the whole schema.
- `audit_events` and `evidence` are **append-only at the database level**:
  `reject_append_only_mutation()` + two triggers reject `UPDATE` and `DELETE`.
- `upgrade → downgrade → upgrade` runs clean on an empty database.
- **Proof:** `tests/integration/test_database.py` — 8 tests, including the trigger
  firing on both tables for both operations.

### 3.5 `skills/` — manifest v1 and the lint gate

- `SkillManifest`: required provenance (source type, source reference, author,
  verification level), semver, signature, honest `risk.level`, and a **closed step
  language** (`StepOp`) — typed steps only, no shell strings, no free-form URLs.
- `skills/src/skills/lint.py` (155 lines) returns typed `LintCode`s:
  `MISSING_PROVENANCE`, `SHELL_STRING_STEP`, `RISK_MISMATCH`, `MISSING_SIGNATURE`,
  `INVALID_SEMVER`, `INVALID_STEP_OP`, `UNSAFE_PARAMETER`, `SCHEMA_INVALID`.
- 3 valid packages: `web.session.cookie-flags`, `web.config.security-headers`,
  `web.authz.object-access`.
- 5 invalid fixtures, each rejected **for the expected reason**:
  `missing_provenance`, `shell_string_step`, `wrong_risk_level`, `unsigned`,
  `bad_semver`.
- **Proof:** `tests/unit/test_skill_lint.py` asserts the reason, not just failure.

### 3.6 `labs/` — three black-box targets

`docker-compose.dev.yml` (382 lines), project `ai-hacker-dev`, three networks:
`control-net` (Postgres, MinIO — normal bridge), `worker-net` (`internal: true`,
reserved for workers), and `lab-net` (`internal: true`, **no route out**).
The scope-aware `egress-proxy` service named in ADR 009 is **not built yet**; it is a
Phase 1 deliverable, so no platform process can reach a lab today.

| Service | Purpose | State |
|---|---|---|
| `postgres` (pgvector) | system of record | healthy |
| `minio` | object store | healthy |
| `juice-shop` | OWASP Juice Shop | healthy (probe fixed 2026-11-29) |
| `crapi-postgres`, `crapi-mongodb`, `mailhog`, `crapi-identity`, `crapi-workshop`, `crapi-community`, `crapi-web` | OWASP crAPI stack | healthy |
| `aegis-shop` | purpose-built FastAPI target, `AEGIS_FIXED=0` | healthy |
| `aegis-shop-fixed` | same app, `AEGIS_FIXED=1` (differential twin) | healthy |

**Aegis Shop** is real, not a placeholder: 410-line FastAPI backend with login,
sessions, `/api/me`, own-orders, order detail, staged checkout
(`cart → address → pay`), and admin user endpoints. Two seeded flaws: BOLA on
`GET /api/orders/{id}` and missing function-level authz on `/api/admin/users`.
The fixed twin returns 403 for non-owner / non-admin callers. A 437-line React/Vite
frontend (`src/App.jsx`, `src/main.jsx`, `src/styles.css`) now exists.

`ground_truth.yaml` exists per lab (2 / 2 / 3 issues) and every file opens with
`# SCORING ONLY - the platform must never read this file`. No Python file anywhere
in the platform references `labs/` or `ground_truth`.

`labs/reset.ps1` and `labs/reset.sh` restart the stateless Aegis targets; crAPI's
reset is documented as intentionally manual because its state is in volumes.

### 3.7 Tooling and CI

- `uv` workspace with 18 member packages; `requires-python >=3.12`
- `ruff` with `S` (bandit) rules and banned-API entries that forbid raw HTTP outside
  `workers/`
- `mypy --strict` on `contracts`, `policy_engine`, `evidence`
- `pytest` + `Hypothesis`, `filterwarnings = ["error"]`, `--strict-markers`
- `pre-commit`: yaml/toml checks, ruff, **gitleaks**, and the strict mypy run
- `.github/workflows/ci.yml`: `lint → types → unit (incl. TUI headless) →
  integration (compose) → schema compatibility`
- `.gitleaks.toml` with allow-lists for the obvious lab-only defaults

### 3.8 `apps/tui/` — the read-only Phase 0 console

A real Textual app (`uv run kairos`, 6 screens, 879 Python lines including tests):

| Screen | What it renders | Live source |
|---|---|---|
| Dashboard | Phase 0 tracks + 8 exit criteria | tables parsed from `STATUS.md` |
| Contracts | 17 exported models, fields, required, enum values | `contracts.registry`, Pydantic schemas |
| Status | the full status document | `STATUS.md` |
| ADRs | 9 decisions with full text | `docs/adr/*.md` |
| Labs | canonical internal endpoints | ADR 009 constants |
| Help | keys, sources, boundary, invariants | inline |

- `tui/phase0.py` resolves the repo root, parses Markdown tables, ADR headers and
  status labels, and reads contract metadata; no socket, no HTTP, no subprocess.
- Nothing is hard-coded as “progress”: the dashboard numbers and both tables come
  from files that exist. The lab screen is documentation and says so.
- `uv run kairos --check` mounts all six screens headlessly and fails if a table is
  empty; `--screenshot PATH` writes an SVG. CI runs the `--check` form.
- **Proof:** `tests/unit/test_tui_phase0.py` — 4 tests (table parser, artifact loader,
  status tables, all six screens with populated tables).
- It imports `contracts` and `tui.*` only, so the `tui` import-linter contract keeps
  it a client. Phase 1 live screens must be fed by the Application API.

---

## 4. What is a stub — named explicitly

Every package below exists, is installed in the workspace, and passes lint, types
and import boundaries — but contains **one docstring line and no logic**.

| Path | State |
|---|---|
| `agents/` | empty. No planner, recon, researcher, tester, validator or reporter |
| `workers/` | empty. No egress proxy, no HTTP worker, no browser worker |
| `services/api/` | empty. No FastAPI app, no endpoints |
| `services/orchestrator/` | empty. No Temporal workflows or activities |
| `services/agent_scheduler/` | empty |
| `services/model_gateway/` | empty. No provider adapters, no prompt redaction |
| `services/skill_registry/` | empty. No package storage, signing or promotion |
| `services/knowledge_ingestion/` | empty. No collectors, parsers or sanitisation |
| `services/cve_intelligence/` | empty. No feeds, no differential testing |
| `services/verification/` | empty. No independent validator, no differential engine |
| `services/correlation/` | empty. No dedup, no chain building |
| `services/reporting/` | empty. No renderers |
| `apps/tui/` Phase 1 screens | **not built**: no API client, event stream, assessment wizard, live execution, evidence viewer or write actions. Only the read-only Phase 0 console exists |
| `infrastructure/database/session.py` | engine factory only; no repository layer |

There is **no** egress proxy, **no** Temporal server, **no** model provider, **no**
browser automation, **no** report generator, and **no** running backend service. The
platform cannot perform an assessment yet — by design, Phase 0 is contracts only. The
TUI console runs, but it only renders local Phase 0 artifacts.

---

## 5. How each invariant is enforced *today*

| Invariant | Current mechanism | Strength |
|---|---|---|
| 1 · No target without authorization | `engagement_violations` (approved + unexpired); no network code exists to bypass it | strong at contract level, not yet wired to a worker |
| 2 · Agents propose, never execute | `import-linter`: `agents` → `workers`/`socket`/`http` forbidden; no agent code yet | structural, holds |
| 3 · Evidence before intelligence | `ConfidenceStatus` enum + `FindingProof` requiring evidence refs; no validator yet | contract-level |
| 4 · Nothing incomplete renders as clean | `TERMINAL_ASSESSMENT_STATES` / `TERMINAL_TASK_STATUSES`, `PARTIAL_FAILURE`, `COMPLETED_WITH_LIMITATIONS` | strong (closed enum) |
| 5 · Workers are network-isolated | Only `workers` may import `socket`/`http`; labs verified on `internal: true` `lab-net` with external egress blocked; the egress proxy is still Phase 1 | structural, holds by absence |
| 6 · Credentials are references | `AuthProfile` holds `secret://` refs; `SecretStore` Protocol; lab defaults are obvious and allow-listed | strong at contract level |
| 7 · Deterministic before probabilistic | policy validators and skill lint are pure functions with property tests | strong |
| 8 · Contracts first | 44 models, `extra="forbid"`, `schema_version`, 17 golden fixtures, compatibility gate | strong |

---

## 6. Phase 0 exit criteria scorecard

| # | Criterion | Status |
|---|---|---|
| 1 | Every contract imports, validates, round-trips against checked-in JSON | **Met** — 17 golden fixtures |
| 2 | Every invalid skill fixture rejected for the expected reason | **Met** — reason asserted per fixture |
| 3 | `audit_events` UPDATE-rejection trigger test passes | **Met** — UPDATE and DELETE, both tables |
| 4 | `import-linter` passes on the skeleton | **Met** — 4 contracts kept |
| 5 | CI green on a fresh clone | **Not verifiable here** — repo has no commits/remote; local pipeline, `uv sync --frozen`, gitleaks and TUI check pass |
| 6 | Lab targets start with one command | **Met** — all 12 containers up; reachable in `lab-net`; no host ports; external egress blocked (§7.1) |
| 7 | No code opens a socket to a real target | **Met** — no target-facing network code exists; TUI opens no socket; enforced statically |
| 8 | Nothing reads lab source/internals as a shortcut | **Met** — zero platform references to `labs/` or `ground_truth`; the TUI shows ADR 009 URLs, not scoring files |

**Verdict: 7 of 8 verified on this machine, 1 unverifiable without a remote CI run.**
Phase 0 is complete as a local gate; exit criterion 5 closes only when the workflow
runs on a pushed commit.

---

## 7. Open gaps and risks

### 7.1 Resolved: labs are internal-only (ADR 009)

The host-reachability conflict is closed. ADR 009 chose the architecturally
consistent option: lab containers stay exclusively on `lab-net` (`internal: true`),
no lab host ports are published, and all lab URLs use canonical service names
(`http://aegis-shop:8000`, `http://juice-shop:3000`, `http://crapi-web:80`).
`ground_truth.yaml` files, the Aegis README, and both reset scripts now agree.

Verified 2026-11-29:

```
from juice-shop container -> http://aegis-shop:8000/api/health  => 200 {"status":"ok"}
from juice-shop container -> http://example.com                => blocked (EAI_AGAIN)
host curl http://127.0.0.1:8080/api/health                     => connection refused
docker port aegis-shop / juice-shop / crapi-web                => no mappings
```

Trade-off: manual browser inspection from the host now needs an authorized proxy or
an explicit developer tunnel. Do not add host ports to fix that — that would weaken
invariant 5.

Operational notes: always `--force-recreate` after editing compose (older containers
caused a `crapi-identity` crash loop on missing `SMTP_AUTH`). `crapi-web` and
`crapi-workshop` can stay in `Created` while dependencies start, so use
`up -d --wait` and re-run `up -d` for stragglers.

### 7.2 Resolved: Juice Shop healthcheck (2026-11-29)

The probe used `node -e …`, but the image's entrypoint is `/nodejs/bin/node` and
`/nodejs/bin` is not on `PATH`. The app answered HTTP 200 while Docker reported
permanent `unhealthy`. The probe now uses the absolute path.

### 7.3 Git repository exists, but CI has still never run

`git init` has been run, so `.gitignore` and `.gitleaks.toml` now have a real index.
But the branch has **no commits and no remote**, so the workflow in
`.github/workflows/ci.yml` has never executed. Consequences:

- "CI green on a fresh clone" remains unproven end to end.
- `uv sync --frozen --all-packages` passes locally, so the lockfile is at least valid.
- `gitleaks` is now a CI step (`scripts/run_gitleaks.py`, pinned container) and passes
  locally (1.05 MB scanned, no leaks); it no longer depends on a developer's local binary.

**Action:** commit, push to a remote, and let the workflow run once. That is the only
way to close exit criterion 5.

### 7.4 Resolved: Aegis Shop frontend source is present

`labs/aegis-shop/frontend/src/` now contains `main.jsx`, `App.jsx` and `styles.css`, so
`index.html` resolves its entry point. The Vite production build is **not** exercised
by the Python test suite; run it before relying on the SPA for browser discovery.

### 7.5 Resolved: duplicate `just.md` removed

Only `CLAUDE.md` remains as the persistent instruction file; there is no second copy
to drift.

### 7.6 Scoring surface is still thin

3 labs with 2 / 2 / 3 seeded issues satisfies "at least one seeded issue", but it is a
narrow benchmark. Consider adding: a session-fixation case to Aegis Shop, an
access-control case to Juice Shop beyond the stock challenges, and a mass-assignment
case to crAPI. Each needs `required_evidence` and a `fixed_twin_expectation` so the
Validator has something deterministic to check.

### 7.7 Invariants 1, 3 and 5 are enforced by *absence*, not by machinery

There is still no worker, no egress proxy and no Validator, so the rules cannot be
violated because nothing can act. That is acceptable for Phase 0 but must not be
mistaken for enforcement. Phase 1 must land the scope-aware egress proxy and the
Validator before any lab traffic is generated.

### 7.8 The TUI is a Phase 0 console, not the Phase 1 assessment UI

`apps/tui` now launches, but it is deliberately read-only. It has no API client, no
WebSocket event stream, no assessment wizard, no write action and no live worker
activity, because the Application API and workflow engine do not exist yet. It reads
local artifacts only. Phase 1 still has to build the API-backed screens described in
ADR 006; do not treat the console as that work.

---

## 8. Where the plan stands

| Phase | Scope | State |
|---|---|---|
| **0** | Architecture, contracts, DB, skills, labs, ADRs, read-only console | **Done, 7/8 criteria verified** |
| 1 | TUI + policy engine + Temporal workflow | **Not started** (the Phase 0 console is not this) |
| 2 | Discovery: HTTP + browser workers, egress proxy | Not started |
| 3 | Authenticated testing, auth profiles, object map | Not started |
| 4 | Model gateway, agents, hypothesis generation | Not started |
| 5 | Verification, evidence validation, confidence gating | Not started |
| 6 | Skill registry, signing, promotion pipeline | Not started |
| 7 | Knowledge ingestion + CVE intelligence | Not started |
| 8 | Correlation, dedup, CVSS, reporting | Not started |
| 9 | Hardening, benchmark runs, scoring against ground truth | Not started |

Phase 0 delivered roughly **10% of the total build**, and close to **100% of the
interfaces** later phases depend on. No later phase should need to change a contract
shape; if it does, that is a `schema_version` bump plus a compatibility note.

---

## 9. How to re-verify this file

```powershell
# from D:\kairos
uv sync --frozen --all-packages
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src services/orchestrator/src services/api/src workers/src apps/tui/src
uv run lint-imports
uv run python scripts/run_gitleaks.py
uv run pytest -q tests/unit
uv run kairos --check
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
docker compose -f docker-compose.dev.yml up -d --force-recreate --wait
$env:AIHACKER_TEST_DATABASE_URL = "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker"
uv run pytest -q tests/integration
```

Expected: every command exits 0; 87 unit + 8 integration tests pass; the TUI mounts
all six screens; gitleaks reports no leaks. To inspect the console interactively run
`uv run kairos` in a real terminal (the headless check is what CI and this file use).

---

## 10. Change log

| Date | Change |
|---|---|
| 2026-11-29 | Initial status file. Verified Phase 0 locally; found lab host-reachability gap, missing git repo, incomplete Aegis frontend, `just.md` duplicate. |
| 2026-11-29 | Added the read-only Textual Phase 0 console (6 screens, headless check, 4 tests); verified labs are internal-only with external egress blocked; confirmed ADR 009, the Aegis frontend and the `just.md` cleanup; refreshed counts, CI checks and remaining gaps. |
