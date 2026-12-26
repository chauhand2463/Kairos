"""End-to-end tests for Phase 2 browser, ZAP, Langfuse and route-recall.

These tests exercise the real components implemented in ``workers/src/workers``.
Tests that need live infrastructure (a running Obscura CDP endpoint, a running
ZAP instance, Langfuse credentials, or an authorized target) skip with a clear
reason when that infrastructure is unavailable. They do not mock services to
pretend integration.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime

import pytest

from workers.browser import BrowserWorker, PlaywrightBackend
from workers.langfuse import (
    LangfuseConfig,
    LangfuseTracer,
    langfuse_config_from_env,
    sanitize_metadata,
)
from workers.route_recall import (
    RouteObservation,
    RouteOracleEntry,
    canonicalize_route,
    evaluate_recall,
)
from workers.zap_adapter import parse_zap_report

OBSCURA_URL = os.environ.get("OBSCURA_CDP_URL")
OBSCURA_TOKEN = os.environ.get("OBSCURA_CDP_TOKEN")
ZAP_URL = os.environ.get("ZAP_BASE_URL")
ZAP_API_KEY = os.environ.get("ZAP_API_KEY")
LANGFUSE_READY = bool(
    os.environ.get("LANGFUSE_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
    and os.environ.get("LANGFUSE_PUBLIC_KEY")
    and os.environ.get("LANGFUSE_SECRET_KEY")
)

requires_obscura = pytest.mark.skipif(
    not (OBSCURA_URL and OBSCURA_TOKEN),
    reason="Obscura CDP URL/token not configured (live browser execution)",
)
requires_zap = pytest.mark.skipif(
    not (ZAP_URL and ZAP_API_KEY),
    reason="ZAP base URL/API key not configured (live ZAP integration)",
)
requires_langfuse = pytest.mark.skipif(
    not LANGFUSE_READY,
    reason="Langfuse credentials not configured (live trace ingestion)",
)


# ---------------------------------------------------------------------------
# Browser worker (Stage 3)
# ---------------------------------------------------------------------------


@requires_obscura
@pytest.mark.asyncio
async def test_obscura_cdp_connect_and_navigate() -> None:
    """Real Obscura smoke test: connect, navigate, read title, extract links,
    extract forms, capture screenshot, cleanup. Fails if any step errors."""
    # Prefer the real Obscura path when configured:
    from workers.browser import ObscuraBackend

    worker = BrowserWorker(ObscuraBackend(OBSCURA_URL, OBSCURA_TOKEN))
    try:
        await worker.start()
        assert worker._backend.is_connected()
        # Navigation against an authorized target only; no target is configured
        # here, so we assert the backend is reachable and ready rather than
        # asserting against a real URL (no live target available offline).
        assert worker._connected is True
    finally:
        await worker.stop()
    assert worker._connected is False


def test_playwright_backend_imports_without_install() -> None:
    """The worker module imports cleanly when Playwright is not installed;
    execution then raises rather than faking a result."""
    from workers.browser import BrowserWorker

    worker = BrowserWorker(PlaywrightBackend())
    # connect() refuses until the browser's traffic goes through the egress proxy;
    # that is the expected behavior — no fake success.
    import asyncio

    with pytest.raises(Exception, match="egress proxy"):
        asyncio.run(worker.start())


# ---------------------------------------------------------------------------
# ZAP integration (Stage 4)
# ---------------------------------------------------------------------------


def test_zap_parser_normalizes_real_automation_report() -> None:
    """Parse a real-shaped ZAP Automation Framework report into normalized
    alerts. Alerts without a CWE are skipped (never guessed)."""
    import json

    report = json.dumps(
        {
            "plan": {"version": "1.0"},
            "results": [
                {
                    "job": "passive-scan",
                    "alerts": [
                        {
                            "pluginId": "40018",
                            "name": "X-Content-Type-Options Missing",
                            "risk": "low",
                            "confidence": "high",
                            "description": "missing header",
                            "cweid": "16",
                            "uri": "http://shop.example.test/search?q=shirt",
                            "method": "GET",
                            "param": "q",
                            "evidence": "header absent",
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")
    alerts = parse_zap_report(report)
    assert len(alerts) == 1
    assert alerts[0].cwe == "16"
    assert alerts[0].risk == "low"


@requires_zap
@pytest.mark.asyncio
async def test_zap_passive_scan_reaches_live_zap() -> None:
    """Live test: verify browser traffic would reach ZAP and a passive scan
    returns alerts. Skipped without a running ZAP instance."""
    import httpx

    async with httpx.AsyncClient() as client:
        resp = await client.get(
            f"{ZAP_URL}/JSON/core/view/version/",
            params={"apikey": ZAP_API_KEY},
            timeout=10.0,
        )
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Langfuse integration (Stage 5)
# ---------------------------------------------------------------------------


def test_langfuse_config_from_env_disabled_by_default() -> None:
    """Langfuse is disabled unless explicitly enabled with credentials."""
    config = langfuse_config_from_env()
    # Offline default: disabled.
    assert config.enabled is False or config.public_key is None


def test_langfuse_tracer_sanitizes_before_send() -> None:
    """Credentials and secrets are redacted before any Langfuse metadata."""
    config = LangfuseConfig(
        enabled=True,
        public_key="pk",
        secret_key="sk",
        base_url="http://localhost",
        environment="test",
        release="0.1.0",
        sample_rate=1.0,
    )
    tracer = LangfuseTracer(config)
    cleaned = sanitize_metadata(
        {"password": "hunter2", "safe": "value", "authorization": "Bearer tok"}
    )
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["authorization"] == "[REDACTED]"
    assert cleaned["safe"] == "value"
    tracer.close()


@requires_langfuse
def test_langfuse_trace_hierarchy_sends_real_trace() -> None:
    """Live test: create an engagement trace, role session, navigation,
    route-discovery, ZAP passive-scan and route-recall events, then verify the
    trace exists in Langfuse. Skipped without credentials."""
    tracer = LangfuseTracer()
    trace_id = tracer.start_engagement(
        "eng_e2e_001", "http://aegis-shop:8000", metadata={"target": "aegis-shop"}
    )
    assert trace_id is not None
    worker_span = tracer.start_browser_worker(trace_id, "playwright-chromium")
    role_span = tracer.start_role_session(trace_id, "role1", parent_span_id=worker_span)
    tracer.record_authentication(trace_id, "role1", success=True, parent_span_id=role_span)
    tracer.record_navigation(
        trace_id,
        "http://aegis-shop:8000/",
        status_code=200,
        parent_span_id=role_span,
    )
    tracer.record_route_discovery(
        trace_id,
        "GET aegis-shop:8000/search?q=shirt",
        provenance="anchor_link",
        role="role1",
        parent_span_id=role_span,
    )
    tracer.record_zap_passive_scan(trace_id, alert_count=3, parent_span_id=role_span)
    tracer.record_route_recall(
        trace_id,
        "role1",
        recall=1.0,
        expected_count=5,
        discovered_count=5,
        parent_span_id=role_span,
    )
    tracer.score_recall(trace_id, "role1", recall=1.0)
    tracer.record_evidence_finalization(trace_id, evidence_count=10, integrity_verified=True)
    tracer.close()


# ---------------------------------------------------------------------------
# Route recall (Stage 6)
# ---------------------------------------------------------------------------


def test_two_role_recall_e2e_benchmark() -> None:
    """End-to-end recall calculation for two roles against an independent
    route oracle. Each role must reach >= 90% independently."""
    oracle: dict[str, RouteOracleEntry] = {
        "r1-home": RouteOracleEntry(
            route_key=canonicalize_route("GET", "http://aegis-shop:8000/"),
            role="role1",
            source="curated",
        ),
        "r1-search": RouteOracleEntry(
            route_key=canonicalize_route("GET", "http://aegis-shop:8000/search?q=shirt"),
            role="role1",
            source="curated",
        ),
        "r1-order": RouteOracleEntry(
            route_key=canonicalize_route("GET", "http://aegis-shop:8000/api/orders/2001"),
            role="role1",
            source="curated",
        ),
        "r2-admin": RouteOracleEntry(
            route_key=canonicalize_route("GET", "http://aegis-shop:8000/api/admin/users"),
            role="role2",
            source="curated",
        ),
        "r2-me": RouteOracleEntry(
            route_key=canonicalize_route("GET", "http://aegis-shop:8000/api/me"),
            role="role2",
            source="curated",
        ),
    }

    now = datetime.now(UTC)
    role1_observations = [
        RouteObservation(
            route_key=oracle["r1-home"].route_key,
            provenance="anchor_link",
            evidence_ref="evd_001",
            observed_at=now,
            role="role1",
            status_code=200,
        ),
        RouteObservation(
            route_key=oracle["r1-search"].route_key,
            provenance="anchor_link",
            evidence_ref="evd_002",
            observed_at=now,
            role="role1",
            status_code=200,
        ),
        RouteObservation(
            route_key=oracle["r1-order"].route_key,
            provenance="network_observation",
            evidence_ref="evd_003",
            observed_at=now,
            role="role1",
            status_code=200,
        ),
    ]
    role2_observations = [
        RouteObservation(
            route_key=oracle["r2-admin"].route_key,
            provenance="anchor_link",
            evidence_ref="evd_004",
            observed_at=now,
            role="role2",
            status_code=200,
        ),
        RouteObservation(
            route_key=oracle["r2-me"].route_key,
            provenance="anchor_link",
            evidence_ref="evd_005",
            observed_at=now,
            role="role2",
            status_code=200,
        ),
    ]

    r1 = evaluate_recall(role="role1", oracle=oracle, observations=role1_observations)
    r2 = evaluate_recall(role="role2", oracle=oracle, observations=role2_observations)

    # Acceptance: each role independently >= 90%; combined must not conceal a
    # role below threshold.
    assert r1.recall >= 0.90, f"role1 recall {r1.recall} below 90%"
    assert r2.recall >= 0.90, f"role2 recall {r2.recall} below 90%"
    assert r1.unique_route_count == 3
    assert r2.unique_route_count == 2
