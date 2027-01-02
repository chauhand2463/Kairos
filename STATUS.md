# Kairos — build status and stubs

This file is the live status record referenced by README.md. It is updated on
each release and is intentionally short: pass counts, environment limitations
and known stubs belong here, not in code comments.

## Build status (current HEAD)

Quality gates all green on a fresh clone:

- `uv run ruff check .` — passed (329 files)
- `uv run ruff format --check .` — passed (329 files)
- `uv run mypy --strict` on all service/contract/worker source trees — passed
  (150 source files)
- `uv run lint-imports` — kept rules hold, none broken
- `uv run python scripts/run_gitleaks.py` — no secrets leaked
- `uv run pytest -q tests/unit tests/security tests/e2e tests/benchmark` —
  **1049 passed, 2 skipped**
  - `tests/unit/test_pdf_render_real.py` (native Pango/Cairo not installed)
  - live ZAP e2e (skipped without env vars)
  - `tests/e2e/test_browser.py` needs an installed Chrome or Edge; CI fails without one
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
  rate limits, full request logging). A site that answers 429, or 503 with `Retry-After`, gets
  no request until the time it asked for is over; a scan waits 10 minutes in total, then ends
  with a stated gap. The tool gateway (domain mapping) leaves the site alone too. A request
  waits there for 30 seconds at most and is not repeated, so it may stay a stated gap
- 2B browser — done in the dev stack (ADR 024): it has no network, and the worker fetches
  every page for it through the egress proxy. Production compose now wires a separate
  `browser` service on `browser-net` (`KAIROS_BROWSER_IMAGE`, built from the Dockerfile
  `browser` target and pushed by the deploy workflow); not deployed or verified on a host
- 2C authentication manager — done (profiles, login recipes, session probes,
  expiry detection, isolated contexts)
- 2D discovery — partial (passive discovery, route/form/parameter/object
  inventory work; forms that send to another origin are not listed; addresses that
  scripts ask for are found, see "Lab check" below)
- 2E evidence capture — done (content-addressed store, atomic commit, redaction,
  evidence viewer); crash test added (object promotion failure and killed process
  before metadata commit leave no half-committed evidence)
- 2F context model — partial (normalized endpoints, objects, ownership exist;
  the Phase 2 exit gate — anonymous + two-role maps of Juice Shop and Aegis
  Shop at >=90% route recall against ground truth — is NOT demonstrated)

ZAP: `contracts/tool.py` registry + offline Automation Framework report parser
built; live ZAP execution is NOT wired (ADR 012). `execution_wired=false`,
ZAP not installed offline.

Route recall: pure recall framework built (`workers/src/workers/route_recall.py`)
with canonicalization, independent per-role recall, and the 90% combined gate.
No route oracle is populated, so recall is not measured yet.

Lab check (2026-12-27, Aegis Shop started inside a test, two users, passive scan):
- without the browser: none of the seeded order pages is found, and the scan ends as
  `COMPLETED_WITH_LIMITATIONS`;
- with the browser: `aegis-001` (one user reads another user's order) is reported for both
  orders with the right owner, as `Probable`;
- fixed twin, with the browser: the same requests get 403 and nothing is reported for them.
Admin pages open to normal users (`aegis-002`): checked when the scan has a normal user and
an admin account (roles are taken from the login profiles, and the address must say "admin").
Session fixation (`aegis-003`, CWE-384): checked when a login profile names a pre-login session
page; the worker carries that cookie into the login and reports it if the session id is not
replaced. The token values are compared in the worker and never stored, only hashed evidence.

`scripts/lab_score.py` scans the practice sites and scores Kairos's findings against
each `ground_truth.yaml` (the only reader of those files; nothing from them reaches a
scan). Scans of 2027-01-02: 4 of 4 measured bugs found (11 known in total), and no false
alarms on the fixed twin. Not measured: crAPI and Juice Shop, because the script has no login
for them. An address that answers with the start page, byte for byte, is not a page of its own:
nothing is learned from it and it is probed last (Juice Shop: 4 such pages opened, 21 before).
A start page with a changing part, such as a CSRF token, is not recognized yet.

A scan opens at most 50 pages, and every user opens all of them; pictures, fonts and styles come
last. If it knows more addresses, it ends as `COMPLETED_WITH_LIMITATIONS` and says how many were
not opened. The same goes for requests without a usable answer (timeout, too large, budget used
up); only a scan without any answer fails. Aegis Shop with three logins: all 13 addresses opened
as every user, 109 requests and 5 minutes per scan. Juice Shop without a login: 53 of 132 opened,
300 requests and 9 minutes.

Rehearsal for a first real site (2027-01-02, throwaway lab site over HTTP, `REAL_WORLD` mode,
`PASSIVE` profile, 1 request per second): only GET requests and nothing outside the scope; the
logout and delete links, the excluded folder and the other site were left alone; no start without
proof of permission. Not tried yet: a public address, or HTTPS with a real certificate.

Langfuse: the runner sends one trace per finished scan, with ids, states, counts, models
and times only (`docs/langfuse-integration.md`). Tested with a stand-in for Langfuse; no
real account has received a trace of a real scan yet.

## Known gaps (tracked as findings)

- `services/api/src/api/services/assessment_service.py` — credentials are saved
  together with the profile; an error saves neither (fixed).
- `services/api/src/api/routers/proxy.py` — captured bodies redacted before
  storage (fixed).
- `services/api/src/api/services/report_service.py` — report bytes refused on
  integrity mismatch (fixed).
- `services/correlation/src/correlation/cvss.py` — missing-security-headers now
  scores non-zero CVSS (fixed).
- ADR 004: pgvector extension enabled in migrations; embedding tables and the
  `VectorStore`/`Retriever` protocol are still not implemented.
- ADR 005: MinIO configured in dev; production uses the local content-addressed
  store; transactional capture crash tests are implemented.
- ADR 010: dev compose reports `local-durable-runner`; Temporal workflow adapter
  is still deferred.

## Test suites

| Suite | Directory | Status |
|---|---|---|
| Unit | `tests/unit` | passed (1 skip: PDF native libs) |
| Security | `tests/security` | passed |
| Integration | `tests/integration` | requires Postgres + `AIHACKER_TEST_DATABASE_URL` |
| Benchmark | `tests/benchmark` | empty; the recall arithmetic is tested in `tests/unit/test_route_recall.py` |
| E2E | `tests/e2e` | browser and offline Phase 2 tests passed; the live ZAP test skips without env vars |
