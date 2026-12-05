# Phase 2 Implementation Report — 2026-12-05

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
| `services/model_gateway` was an empty package | `services/model_gateway/src/model_gateway/` |
| `services/skill_registry` was an empty package | `services/skill_registry/src/skill_registry/` |
| No tool contracts or ZAP evaluation | `contracts/` |
| CI had no dependency audit, Docker build or deployment validation | `.github/workflows/ci.yml` |
| No public API runbook or Cloudflare/DNS runbook | `docs/` |
| No post-deploy smoke script or scheduled monitoring | `scripts/`, `.github/workflows/` |

## 2. Branches and commits

- Base branch: `feature/scan-profiles`
- Increment branch: `feature/api-hardening-tooling`
- Commits:
  - `0772585` — API hardening, tool registry, model gateway docs, CI gates
  - `1f5ba73` — verified counts in `STATUS.md`
  - `77bf0e5` — explicit enablement gate for scheduled monitoring

The earlier scan-profile and model-gateway work is in `dc8f29c` on
`feature/scan-profiles`. It could not be split retroactively without rewriting
history, so it is documented rather than force-pushed.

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

### 3.3 Model gateway (already implemented, now documented)

`services/model_gateway` provides routing, fallback, retries, timeouts,
structured output, cost metering and Langfuse metadata ingestion. ADR 011
records it as the one designated non-target egress and adds an `import-linter`
rule forbidding `httpx` in packages that must never make outbound calls.

### 3.4 CI/CD and deployment documentation

- CI: `lint`, `dependency audit` (pip-audit), `types`, `unit`, `integration`,
  `schema compatibility`, `docker build`, `deployment validation`.
- `monitor.yml`: scheduled readiness/auth checks, gated on
  `KAIROS_MONITORING_ENABLED=true`.
- `post-deploy-verify.yml`: manual, environment-gated smoke checks.
- `docs/public-api.md`: curl examples for every wired endpoint.
- `docs/deployment-cloudflare.md`: DNS, Tunnel, TLS, WAF, secrets, rollback.
- `scripts/check_public_api.py`: readiness + 401/200 auth checks with unit
  tests; fails loudly.
- `scripts/tool_registry_report.py`: read-only registry/availability report.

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
  GLM or Langfuse account was called in this increment. A live call is therefore
  **not claimed**.

## 6. Verification actually run (2026-12-05)

| Check | Result |
|---|---|
| `uv run ruff check .` | passed |
| `uv run ruff format --check .` | 169 files formatted |
| `uv run mypy <11 source trees>` | no issues in 86 files |
| `uv run lint-imports` | 5 kept, 0 broken |
| `uv run pytest -q tests/unit` | **284 passed** |
| `export_schemas.py --check` | current |
| `check_schema_compat.py` | passed |
| `scripts/tool_registry_report.py` | ran; results above |
| Integration tests | **not run** (no migrated PostgreSQL) |
| gitleaks / compose / Docker build | **not run** (Docker daemon unavailable) |
| Live lab demonstration | **not run** (no Docker/lab services) |
| Live GLM/Langfuse call | **not run** |

## 7. Remaining limitations

1. **No live lab run in this increment.** Docker Desktop was not running, so
   Aegis Shop/Juice Shop/crAPI were unavailable. Unit tests cover analysis,
   policy, scan profiles and tool normalization, but they are not a substitute
   for a lab demonstration.
2. **Integration tests were not re-run.** They require a migrated PostgreSQL
   (`AIHACKER_TEST_DATABASE_URL`). CI runs them; the local result is from the
   previous increment.
3. **No live ZAP execution.** The parser and registry are real; the worker-side
   runner, automation plan and proxy wiring are not.
4. **No agent loop.** The model gateway is implemented, but agents still cannot
   generate hypotheses end to end.
5. **No `CONFIRMED` path.** Deterministic findings and tool findings remain
   `PROBABLE`; no differential validator exists.
6. **No production deployment.** `api.<domain>`, Cloudflare DNS/Tunnel, GitHub
   Secrets and the production environment are documented but not created from
   this repository. The scheduled monitor is gated off until configured.
7. **No separate branch for the earlier combined commit.** `dc8f29c` contains
   scan profiles and the model gateway together; splitting it would require
   history rewriting, which was avoided.
8. **`pip-audit` is dependency-only.** It does not audit the application logic;
   gitleaks and the import/type/test gates cover different risks.

## 8. Reproduce

```powershell
uv sync --frozen --all-packages
uv run ruff check .
uv run ruff format --check .
uv run mypy contracts/src services/policy_engine/src services/evidence/src services/verification/src infrastructure/database/src services/api/src services/orchestrator/src services/model_gateway/src services/skill_registry/src workers/src apps/tui/src
uv run lint-imports
uv run pytest -q tests/unit
uv run python scripts/export_schemas.py --check
uv run python scripts/check_schema_compat.py
uv run python scripts/tool_registry_report.py --pretty
```
