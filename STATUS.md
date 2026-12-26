# Kairos — build status and stubs

This file is the live status record referenced by README.md. It is updated on
each release and is intentionally short: pass counts, environment limitations
and known stubs belong here, not in code comments.

## Build status (current HEAD)

Quality gates all green on a fresh clone:

- `uv run ruff check .` — passed (326 files)
- `uv run ruff format --check .` — passed (326 files)
- `uv run mypy --strict` on all service/contract/worker source trees — passed
  (150 source files)
- `uv run lint-imports` — kept rules hold, none broken
- `uv run python scripts/run_gitleaks.py` — no secrets leaked
- `uv run pytest -q tests/unit tests/security tests/e2e tests/benchmark` —
  **1049 passed, 5 skipped**
  - `tests/unit/test_pdf_render_real.py` (native Pango/Cairo not installed)
  - live Obscura e2e + benchmark, live ZAP e2e, live Langfuse e2e (skipped
    without env vars; Langfuse live test passes with `.env` loaded)
- `uv run pytest -q tests/integration` — requires `AIHACKER_TEST_DATABASE_URL` and a reachable Postgres
- `docker compose -f docker-compose.dev.yml config --quiet` — exit 0
- `docker compose -f docker-compose.prod.yml config --quiet` — exit 0

A skipped test is not a pass.

## Phase status

**Phase 1 (complete):** frozen contracts, rules-of-engagement validators,
SQLAlchemy/Alembic schema with append-only audit/evidence triggers, Application
API, durable orchestrator runner, isolated worker + scope-aware egress proxy,
evidence hashing/validation, deterministic finding analysis, differential
confirmation path, report generation/replay, Textual TUI, dev/prod compose
stacks, lab targets (Juice Shop, crAPI, Aegis Shop), skill lint pipeline.

**Phase 2 (in progress):**
- 2A egress proxy — done (default-deny, DNS pinning, range blocking, budgets,
  rate limits, full request logging)
- 2B browser worker — switched off: its traffic does not go through the egress proxy
  yet, so it refuses to start. No page of any target has been opened with it
- 2C authentication manager — done (profiles, login recipes, session probes,
  expiry detection, isolated contexts)
- 2D discovery — partial (passive discovery, route/form/parameter/object
  inventory work; forms that send to another origin are not listed; browser/JS route extraction
  not demonstrated live)
- 2E evidence capture — done (content-addressed store, atomic commit, redaction,
  evidence viewer); transactional capture crash test not yet implemented
- 2F context model — partial (normalized endpoints, objects, ownership exist;
  the Phase 2 exit gate — anonymous + two-role maps of Juice Shop and Aegis
  Shop at >=90% route recall against ground truth — is NOT demonstrated)

ZAP: `contracts/tool.py` registry + offline Automation Framework report parser
built; live ZAP execution is NOT wired (ADR 012). `execution_wired=false`,
ZAP not installed offline.

Route recall: pure recall framework built (`workers/src/workers/route_recall.py`)
with canonicalization, independent per-role recall, and the 90% combined gate.
Live recall measurement BLOCKED (no live authorized target, no route oracle
populated).

Langfuse: SDK v5 integration (`workers/src/workers/langfuse.py`) called from
`BrowserWorker.execute` only, so no real scan sends traces while the browser is
off. The SDK is not a dependency and the worker network has no route out. One
manual run with made-up values reached Langfuse on 2026-12-27. Values inside web
addresses are hidden before sending. Credentials live in the gitignored `.env` only.

## Known gaps (tracked as findings)

- `services/api/src/api/services/assessment_service.py` — credentials are saved
  together with the profile; an error saves neither (fixed).
- `services/api/src/api/routers/proxy.py` — captured bodies redacted before
  storage (fixed).
- `services/api/src/api/services/report_service.py` — report bytes refused on
  integrity mismatch (fixed).
- `services/correlation/src/correlation/cvss.py` — missing-security-headers now
  scores non-zero CVSS (fixed).
- ADR 004: pgvector image used but extension not enabled in migrations.
- ADR 005: MinIO configured; transactional capture crash test not implemented.
- ADR 010: dev compose now reports `local-durable-runner` (temporal override
  removed).

## Test suites

| Suite | Directory | Status |
|---|---|---|
| Unit | `tests/unit` | passed (1 skip: PDF native libs) |
| Security | `tests/security` | passed |
| Integration | `tests/integration` | requires Postgres + `AIHACKER_TEST_DATABASE_URL` |
| Benchmark | `tests/benchmark` | checks the recall arithmetic on hand-written pages; its 100% is not a measurement of any browser |
| E2E | `tests/e2e` | offline Phase 2 tests passed; live Obscura/ZAP/Langfuse tests skip without env vars (Langfuse live test verified with `.env`) |
