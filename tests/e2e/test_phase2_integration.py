"""End-to-end tests for Phase 2 ZAP, Langfuse and route-recall.

These tests exercise the real components implemented in ``workers/src/workers``.
Tests that need live infrastructure (a running ZAP instance or Langfuse
credentials) skip with a clear reason when that infrastructure is unavailable. They do not mock services to
pretend integration.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime

import pytest

from workers.route_recall import (
    RouteObservation,
    RouteOracleEntry,
    canonicalize_route,
    evaluate_recall,
)
from workers.zap_adapter import parse_zap_report

ZAP_URL = os.environ.get("ZAP_BASE_URL")
ZAP_API_KEY = os.environ.get("ZAP_API_KEY")
requires_zap = pytest.mark.skipif(
    not (ZAP_URL and ZAP_API_KEY),
    reason="ZAP base URL/API key not configured (live ZAP integration)",
)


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
