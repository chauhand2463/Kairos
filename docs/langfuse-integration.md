# Langfuse Integration Guide (Phase 2)

## What was built

`workers/src/workers/langfuse.py` implements a non-blocking Langfuse
observability layer with the trace hierarchy:

```
Engagement Execution
+-- Target Validation
+-- Browser Worker
|   +-- Role N Session
|   |   +-- Authentication
|   |   +-- Navigation
|   |   +-- Route Discovery
|   |   +-- Form Discovery
|   |   +-- Evidence Recording
+-- ZAP Integration
|   +-- Proxy Verification
|   +-- Passive Scan
|   +-- Alert Collection
+-- Route Recall Evaluation
+-- Evidence Finalization
```

Key properties:
- **Never blocks execution**: telemetry outages are swallowed; evidence
  collection and browser execution continue regardless.
- **Data minimization**: `sanitize_metadata()` redacts passwords, tokens,
  cookies, authorization headers, API secrets, and any key matching
  `password|secret|token|session|cookie|authorization|api_key|csrf|private_key`.
  Page contents are NOT sent by default. Only a bounded metadata allowlist is
  transmitted.
- **Lazy SDK**: `langfuse` is imported only when a trace is started; if it's
  not installed or credentials are absent, everything is a no-op.
- **Trace association**: every trace/span/event carries `trace_id` that can be
  stored alongside the job and evidence records.

## Configuration (add to `.env`)

```env
# Required to enable Langfuse. Offline default: disabled (degrades gracefully).
LANGFUSE_ENABLED=true
LANGFUSE_PUBLIC_KEY=your-public-key          # never commit
LANGFUSE_SECRET_KEY=your-secret-key          # never commit
LANGFUSE_BASE_URL=https://cloud.langfuse.com   # or your self-hosted URL
LANGFUSE_ENVIRONMENT=lab
LANGFUSE_RELEASE=0.1.0
LANGFUSE_SAMPLE_RATE=1.0
```

Secrets may also be provided via files using the `*_FILE` convention already
used elsewhere in the repo (`LANGFUSE_SECRET_KEY_FILE=/path/to/secret`).

## How to wire it into live execution

In `workers/src/workers/browser.py` (`BrowserWorker.execute`), at the start of
each browser job:

```python
from workers.langfuse import LangfuseTracer

tracer = LangfuseTracer()
trace_id = tracer.start_engagement(
    assessment_id, target_url, metadata={"scan_profile": ...}
)
worker_span = tracer.start_browser_worker(trace_id, backend_name)
role_span = tracer.start_role_session(trace_id, role, parent_span_id=worker_span)
tracer.record_authentication(trace_id, role, success=..., parent_span_id=role_span)
tracer.record_navigation(trace_id, url, status_code=..., parent_span_id=role_span)
tracer.record_route_discovery(trace_id, route, provenance=..., role=role, parent_span_id=role_span)
tracer.record_form_discovery(trace_id, action, method=..., cross_origin=..., role=role, parent_span_id=role_span)
tracer.record_evidence_finalization(trace_id, evidence_count=..., integrity_verified=...)
tracer.score_recall(trace_id, role, recall=...)
tracer.flush()   # best-effort at shutdown; never blocks
tracer.close()
```

For ZAP:

```python
tracer.record_zap_passive_scan(trace_id, alert_count=len(alerts), parent_span_id=zap_span)
```

## How to verify live trace ingestion

1. Set `LANGFUSE_ENABLED=true` and provide real `LANGFUSE_PUBLIC_KEY` /
   `LANGFUSE_SECRET_KEY` (Cloud or self-hosted).
2. Run a browser job against an authorized target (Obscura CDP or Playwright).
3. Open Langfuse → Traces → search for `eng_<assessment_id>`.
4. Confirm you see spans: `browser-worker`, `role-session-<role>`,
   `authentication-<role>`, `navigation`, `route-discovery`, `form-discovery`,
   `zap-passive-scan`, `route-recall`, `evidence-finalization`.
5. Confirm the `route_recall_<role>` score equals the per-role recall
   (e.g. `0.95`).
6. Confirm NO passwords/tokens appear in any trace attribute (data
   minimization).

## What still needs a live run (BLOCKED offline)

| Step | Requirement |
|------|-------------|
| Install Langfuse SDK | `pip install langfuse>=3.0` (offline: unavailable) |
| Configure credentials | `LANGFUSE_PUBLIC_KEY` + `LANGFUSE_SECRET_KEY` |
| Endpoint reachable | `LANGFUSE_BASE_URL` reachable from the worker host |
| Wire into `BrowserWorker.execute` | call `tracer.*` methods above |
| Verify trace appears | open Langfuse UI for `eng_<assessment_id>` |

The SDK import is guarded (`import-not-found` ignored in mypy), so the
platform imports and runs without Langfuse installed — telemetry simply stays
off until you enable it.

## Data minimization checklist

- [ ] Never send `password`, `passwd`, `secret`, `token`, `api_key`,
  `session`, `cookie`, `authorization`, `proxy-authorization`,
  `set-cookie`, `x-api-key`, `x-auth-token`, `x-goog-api-key`,
  `private_key`, `access_token`, `refresh_token`, `csrf`, `csrf_token`.
- [ ] Never send page bodies, DOM snapshots, or unrestricted request/response
  bodies.
- [ ] Only send the allowlisted metadata keys above; all other keys are
  passed through `_sanitize_value` which bounds strings to 500 chars and
  redacts sensitive keys.
- [ ] `LANGFUSE_ENABLED=false` (default) sends nothing.
