# Phase 2 Implementation Report — 2026-12-14 (verified refresh)

This report records what was audited, what was built, what was actually
verified on this host, and what remains. `STATUS.md` is the single live status
file; this document is the dated report for the increment.

## 1. Audit findings before the increment

The repository already had a working Phase 1 walking skeleton: contracts,
policy engine, PostgreSQL schema with append-only triggers, API, local durable
runner, isolated worker/proxy, evidence hashing/validation, TUI, labs, and the
skill lint pipeline. The following gaps were confirmed by reading the tree:

| Gap | Evidence |
|---|---|
| No readiness endpoint; `/health` was the only probe | `services/api/src/api/routers/health.py` |
| No rate limiting, body cap or security headers | `services/api/src/api/app.py` |
| CORS configured inline; no trusted-proxy handling | same |
| No agent loop: model gateway had no downstream hypothesis surface | `agents/src/agents/`, `services/orchestrator/src/orchestrator/runner.py` |
| No differential validator and no evidence-backed `CONFIRMED` path | `services/verification/src/verification/` |
| No tool contracts or ZAP evaluation | `contracts/` |
| CI had no dependency audit, Docker build or deployment validation | `.github/workflows/ci.yml` |
| No public API runbook or Cloudflare/DNS runbook | `docs/` |
| No post-deploy smoke script or scheduled monitoring | `scripts/`, `.github/workflows/` |

## 2. Branches and commits

- Base: `main` at `4bc73e8`.
- All work in this increment is additive on the existing tree; no history was
  rewritten and no force-push was used.
- The earlier combined scan-profile/model-gateway commit `dc8f29c` is
  documented rather than split, because splitting it would rewrite history.

## 3. Implemented in this increment

### 3.1 API transport hardening

`services/api/src/api/middleware.py`:

- `RequestSizeLimitMiddleware`: `413` over the configured cap, `411` for write
  methods without `Content-Length`.
- `TokenBucketLimiter` + `RateLimitMiddleware`: per-identity bucket, `429` with
  `Retry-After`; health/docs paths exempt.
- `SecurityHeadersMiddleware`: `nosniff`, `DENY`, `no-referrer`,
  `permissions-policy`, `no-store`.
- Trusted-proxy handling: `CF-Connecting-IP`/`X-Forwarded-For` are ignored
  unless `KAIROS_API_TRUST_FORWARDED_FOR=true`.
- CORS is applied only for configured origins and remains the outermost layer.

`/healthz` (liveness), `/health` (dependency booleans) and `/readyz`
(`200` only when database, audit chain, object store and egress proxy all pass;
`503` otherwise) are implemented in `services/api/src/api/routers/health.py`.

### 3.2 Tool registry and ZAP adapter

- `contracts/tool.py`: `ToolKind`, `ToolInstallCheck`, `ToolManifest`,
  `ToolAvailability`, `ToolIssue`.
- `services/skill_registry/src/skill_registry/tools.py`: registry, capability
  lookup, `shutil.which` availability, deterministic finding IDs, and
  evidence-linked conversion that refuses `CONFIRMED`.
- `services/skill_registry/src/skill_registry/zap_adapter.py`: offline parser
  for Automation Framework and traditional ZAP JSON; unmapped alerts are
  skipped, not guessed.
- ADR 012 records the Automation Framework vs CLI vs API decision. Live ZAP
  execution is explicitly **not wired**.

### 3.3 Model gateway, agents and evidence-backed confirmation

`services/model_gateway` provides routing, fallback, retries, timeouts,
structured output, cost metering and Langfuse metadata ingestion. ADR 011
records it as the one designated non-target egress and adds an `import-linter`
rule forbidding `httpx` in packages that must never make outbound calls.

New in this increment:

- `agents/src/agents/hypothesis.py` and `loop.py`: agents produce
  `SUSPECTED` hypotheses from observed URLs/parameters/evidence, never
  confirmations. Model output is validated against the observation set and
  falls back deterministically.
- `services/evidence/src/evidence/http_artifact.py`: one HTTP artifact decoder
  shared by discovery, analysis and verification.
- `services/verification/src/verification/differential.py`: paired
  test/control validator. Confirmation requires same assessment, same endpoint,
  same parameter, two integrity-valid evidence records, the signal marker in
  the test response and absent from the control response.
- `Phase1Runner._confirm_findings`: upgrades deterministic findings only after
  differential validation, sets `FindingProof.verified=True`, confidence
  `CONFIRMED`, and emits `FINDING_CONFIRMED`.
- `GET /assessments/{assessment_id}/hypotheses` exposes agent proposals as a
  read-only surface; it never confirms or executes anything.

### 3.4 CI/CD and deployment documentation

- CI: `lint`, `dependency audit` (pip-audit), `types`, `unit`, `integration`,
  `schema compatibility`, `docker build`, `deployment validation`.
- `monitor.yml`: scheduled readiness/auth checks, gated on
  `KAIROS_MONITORING_ENABLED=true`.
- `post-deploy-verify.yml`: manual, environment-gated smoke checks.
- `deploy.yml`: manual, `production`-environment-gated deployment using a
  lowercase GHCR name, digest-pinned image, pinned `known_hosts`, migrations,
  `up -d --wait`, and smoke checks.
- `docs/public-api.md`: curl examples for every wired endpoint, including
  hypotheses.
- `docs/deployment-cloudflare.md`: DNS, Tunnel, TLS, WAF, secrets, rollback.
- `scripts/check_public_api.py`: readiness + 401/200 auth checks with unit
  tests; fails loudly.
- `scripts/tool_registry_report.py`: read-only registry/availability report.

### 3.5 Lab change for a black-box differential demo

Aegis Shop gained an externally discoverable `/search?q=` page. The vulnerable
twin reflects the query unescaped; the fixed twin HTML-escapes it. The SPA shell
links to it, so the platform discovers the parameter from the external HTTP
surface. `ground_truth.yaml` records it as scoring-only (`aegis-004`); platform
code never reads that file.

## 4. Tool registry results on this host

```json
{
  "tool_count": 2,
  "tools": [
    {
      "tool_id": "builtin_http_analyzer",
      "kind": "HTTP_ANALYZER",
      "installed": true,
      "enabled_by_default": true,
      "requires_network": false,
      "risk_level": "CONTROLLED"
    },
    {
      "tool_id": "zap",
      "kind": "WEB_SCANNER",
      "installed": false,
      "enabled_by_default": false,
      "requires_network": true,
      "risk_level": "CONTROLLED",
      "reason": "executable not found on PATH"
    }
  ]
}
```

ZAP is registered but not installed on this host. No live scan was attempted,
which is consistent with `execution_wired=false` and ADR 012.

## 5. Langfuse and GLM status

- Provider adapter: OpenAI-compatible HTTP adapter with GLM-compatible base URL,
  timeouts, bounded retries and `secret://` API-key resolution.
- Langfuse: batched metadata ingestion (prompt id/version, model, tokens,
  latency, cost, outcome). No prompt text or credential is required.
- Verification: `tests/unit/test_model_gateway.py` uses mock transports; no live
  GLM or Langfuse account was called. A live call is therefore **not claimed**.

## 6. Verification actually run (2026-12-14)

| Check | Result |
|---|---|
| `uv run ruff check .` | passed |
| `uv run ruff format --check .` | 179 files formatted |
| `uv run mypy <11 source trees>` | no issues in 88 files |
| `uv run lint-imports` | 5 kept, 0 broken |
| `uv run pytest -q tests/unit` | **310 passed** |
| `AIHACKER_TEST_DATABASE_URL=... uv run pytest -q tests/integration` | **18 passed** |
| `export_schemas.py --check` | current |
| `check_schema_compat.py` | passed |
| `docker compose -f docker-compose.dev.yml config --quiet` | exit 0 |
| `KAIROS_IMAGE=... docker compose -f docker-compose.prod.yml config --quiet` | exit 0 |
| YAML parse: `ci.yml`, `deploy.yml`, `monitor.yml`, `post-deploy-verify.yml` | all ok |
| `python scripts/run_gitleaks.py` | no leaks found (pinned v8.28.0 scanner) |
| `scripts/tool_registry_report.py` | ran; results above |

### 6.1 Live lab demonstration — verified 2026-12-14

The dev stack was rebuilt and all platform/lab services became healthy. The
API was exercised over HTTP at `http://127.0.0.1:8000` using the token in
`.kairos/api-token` (never printed or committed):

- `GET /healthz` → `200`; `GET /readyz` → `200` with `ready:true` and all four
  checks true.
- `POST /assessments` with only target URL and RoE fields returned `CREATED`;
  a second assessment sharing the same origin was also created, covering the
  former `scope_id` collision with an integration regression test.
- `POST /assessments/{id}/start` with `scan_profile=ACTIVE` against
  `http://aegis-shop:8000` reached `COMPLETED` with 16 tasks, 16 evidence
  records and 7 findings.
- Passive discovery observed `/search?q=` from the external page. Controlled
  `reflected_xss` and `sql_error` probes plus paired benign controls ran
  through the egress proxy.
- One finding, `fnd_96efe93762af87e080af`, is `CONFIRMED` with
  `proof.verified=true`: two hashed evidence refs, the test signal present in
  the test response and absent in the paired control response. The remaining
  findings stay `PROBABLE`/unverified.
- `GET /assessments/{id}/hypotheses` returned 3 `SUSPECTED` hypotheses, all
  tied to real evidence refs; no hypothesis is treated as a finding.
- Direct black-box checks through the egress proxy showed the raw marker in the
  vulnerable twin and HTML-escaped output in the fixed twin.
- A Juice Shop ACTIVE run was cancelled during the demo because that surface
  exposed no query parameters for the deterministic probe planner; this is an
  honest coverage limitation, not a silent clean result.

## 7. Remaining limitations

1. **Temporal is still deferred.** ADR 002 is the target architecture; ADR 010
   records the local durable runner. `/health` reports
   `workflow_engine: "local-durable-runner"`.
2. **Authenticated deep/weaponized workflows are not fully exercised.** The
   declarative auth recipe and secret references are implemented, but this
   demo used only the anonymous profile.
3. **No live ZAP execution.** The parser and registry are real; the worker-side
   runner, automation plan and proxy wiring are not.
4. **No live GLM/Langfuse call.** Provider credentials and a live account are
   not configured; all gateway tests use mock transports.
5. **No production deployment.** `api.<domain>`, Cloudflare DNS/Tunnel, GitHub
   Secrets and the production environment are documented and validated as
   configuration artifacts but were not created from this repository. The
   scheduled monitor is gated off until configured.
6. **No separate branch for the earlier combined commit.** `dc8f29c` contains
   scan profiles and the model gateway together; splitting it would require
   history rewriting, which was avoided.
7. **`pip-audit` is dependency-only.** It does not audit the application logic;
   gitleaks and the import/type/test gates cover different risks.
8. **Limited active coverage.** The deterministic probe planner acts on
   observed query parameters only; bodies, path parameters and authenticated
   state transitions are not yet probed by this path.

## 8. Reproduce

```powershell
uv sync --frozen --all-packages
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src services/verification/src infrastructure/database/src services/api/src services/orchestrator/src services/model_gateway/src services/skill_registry/src workers/src apps/tui/src
uv run lint-imports
uv run pytest -q tests/unit
$env:AIHACKER_TEST_DATABASE_URL="postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker"
uv run pytest -q tests/integration
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
uv run python scripts/run_gitleaks.py
$env:KAIROS_IMAGE="ghcr.io/example/kairos:test"
docker compose -f docker-compose.dev.yml config --quiet
docker compose -f docker-compose.prod.yml config --quiet
uv run python scripts/tool_registry_report.py --pretty
```
