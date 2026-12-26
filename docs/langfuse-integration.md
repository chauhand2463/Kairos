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
- **SDK v5**: `Langfuse(...)` client, `start_as_current_observation()` spans,
  `propagate_attributes()` for session/trace metadata, `create_event()` for
  point-in-time events, `score_current_trace()` for recall scores.
- **Trace association**: the engagement trace is named
  `engagement-<assessment_id>` and `session_id` is the assessment id.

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

## How it is wired into live execution

`BrowserWorker.execute` in `workers/src/workers/browser.py` already wraps every
browser action in the trace hierarchy. To use the tracer elsewhere (e.g. ZAP or
route-recall evaluation), use the same context-manager API:

```python
from workers.langfuse import LangfuseTracer

tracer = LangfuseTracer()
with tracer.engagement_trace(assessment_id, target_url, metadata={"scan_profile": ...}) as root:
    with tracer.browser_worker_span(backend_name), tracer.role_session_span(role):
        tracer.record_authentication(role, success=...)
        tracer.record_navigation(url, status_code=...)
        tracer.record_route_discovery(route, provenance=..., role=role)
        tracer.record_form_discovery(action, method=..., cross_origin=..., role=role)
        tracer.record_zap_passive_scan(alert_count=len(alerts))
        tracer.record_route_recall(role, recall=..., expected_count=..., discovered_count=...)
        tracer.score_recall(role, recall=...)  # call inside the active trace
        tracer.record_evidence_finalization(evidence_count=..., integrity_verified=...)
        root.update(output={"status": "ok"})
tracer.flush()  # best-effort at shutdown; never blocks
tracer.close()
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

## Verification status

- SDK: `langfuse` 5.3.0 installed in the local `.venv` (optional import;
  the platform still imports and runs without it — telemetry stays off).
- Wired: `BrowserWorker.execute` emits the engagement → browser-worker →
  role-session → event hierarchy for every browser action.
- Live run (2026-12-27): trace `engagement-eng_e2e_001` ingested with 9
  observations in the expected hierarchy, `session_id` set, numeric score
  `route_recall_role1 = 1.0`, and no secret/password values in the payload.
- Credentials live only in the gitignored `.env`; `.env.example` keeps
  placeholders.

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
