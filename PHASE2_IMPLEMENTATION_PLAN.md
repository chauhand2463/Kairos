# Phase 2 Completion Implementation Checklist

## Stage 1: Repository baseline (DONE)
- [x] Inspect repository structure
- [x] Read README, ADRs 004/005/010/012, phase2-implementation-report.md
- [x] Run existing test suite: 1007 passed, 1 skipped
- [x] git status: prior audit fix changes uncommitted (8 files), STATUS.md + tests/security/ new

## Stage 2: Scope and data contracts (DONE)
- [x] Existing EngagementRules/intent_violations scope enforcement is robust (authorization, expiry, origins, paths, private ranges, budgets, state modification)
- [x] Route observation + recall contracts added (workers/src/workers/route_recall.py + tests/unit/test_route_recall.py)

## Stage 3: Browser infrastructure (DONE in the dev stack, ADR 024)
- [x] Browser in its own container, fetched for by the worker - workers/src/workers/browser.py
- [x] One new browser per visit, one visit per user and page
- [x] Tested with a real browser - tests/e2e/test_browser.py
- [x] Browser in the production compose stack (`browser` on `browser-net`,
      `KAIROS_BROWSER_IMAGE`; deploy workflow pushes the `browser` target) -
      not deployed or verified on a real host

## Stage 4: ZAP (DONE code, BLOCKED live)
- [x] ZAP Automation Framework report parser - workers/src/workers/zap_adapter.py
- [x] Docker Compose ZAP service (dev profile `browser`; nothing calls it yet)
- [ ] Execute ZAP traffic capture test (BLOCKED: live ZAP execution is not wired)

## Stage 5: Langfuse (DONE code, BLOCKED live)
- [x] Langfuse SDK integration with sanitization - workers/src/workers/langfuse.py
- [x] Trace hierarchy implementation
- [ ] Execute Langfuse trace test (BLOCKED: no Langfuse credentials/endpoint offline)

## Stage 6: Route recall (DONE code)
- [x] Route oracle + canonicalization + recall calculation (pure, testable)
- [ ] Two-role recall benchmark
- [ ] Execute recall against live target (BLOCKED: no live authorized target)

## Stage 7: E2E and benchmarks (PENDING)
- [ ] Populate tests/e2e/
- [ ] Populate tests/benchmark/
- [ ] Execute tests (BLOCKED: no live infra)

## Stage 8: Documentation and final validation (PARTIAL)
- [x] Reconcile ADRs 004, 005, 010; pgvector migration and evidence crash tests added
- [x] Docker Compose updates (production browser service/network)
- [x] .env.example checked (no new dev keys required)
- [ ] Run complete test suite including live infrastructure (host suite run; live
      ZAP, Langfuse, and two-role route-recall exits remain BLOCKED)
