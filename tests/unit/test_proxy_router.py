"""Unit tests for the proxy traffic router and proxy-to-API endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from api.deps import get_settings, get_uow_factory
from api.errors import install_error_handlers
from api.routers.proxy import router
from api.settings import Settings
from fastapi import FastAPI
from fastapi.testclient import TestClient

from contracts.assessment import (
    AuthorizationGrant,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import AssessmentState
from tests.unit.phase1_fakes import UNIT_TEST_NOW, FakeUnitOfWorkFactory, InMemoryWorkflowStore

AUTH = {"Authorization": "Bearer unit-token"}
PROXY_AUTH = {"Authorization": "Bearer unit-proxy-token"}


def _rules() -> EngagementRules:
    return EngagementRules(
        engagement_id="eng_001",
        target=EngagementTarget(
            origins=["http://shop.example.test:8000"],
            allowed_paths=["/", "/api/"],
        ),
        authorization=AuthorizationGrant(
            approved=True,
            approved_by="security-owner",
            expires_at=UNIT_TEST_NOW.replace(year=UNIT_TEST_NOW.year + 1),
        ),
        constraints=EngagementConstraints(allowed_categories=["reconnaissance"]),
        permitted_profiles=["anonymous"],
    )


def _settings() -> Settings:
    return Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        api_token="unit-token",
        proxy_api_token="unit-proxy-token",
        token_file=Path("unused-token"),
        vault_path=Path("unused-vault"),
        vault_key_path=Path("unused-key"),
        object_root=Path("unused-objects"),
        worker_url="http://127.0.0.1:9",
        worker_token=None,
    )


def _client(store: InMemoryWorkflowStore) -> TestClient:
    settings = _settings()
    factory = FakeUnitOfWorkFactory(store)
    app = FastAPI()
    app.state.settings = settings
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_uow_factory] = lambda: factory
    install_error_handlers(app)
    app.include_router(router)
    return TestClient(app)


def _traffic_event(exchange_id: str = "px_001") -> dict[str, Any]:
    return {
        "exchange_id": exchange_id,
        "assessment_id": "asmt_001",
        "action_id": "action_001",
        "method": "GET",
        "url": "http://shop.example.test:8000/api/ping",
        "status_code": 200,
        "response_time_ms": 12,
        "request_headers": {"accept": "*/*"},
        "request_body_b64": None,
        "response_headers": {"content-type": "application/json"},
        "response_body_b64": None,
        "resolved_ips": ["93.184.216.34"],
        "decision": "ALLOW",
        "error_code": None,
        "created_at": UNIT_TEST_NOW.isoformat(),
    }


def test_proxy_routes_require_bearer_token() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    with _client(store) as client:
        assert client.get("/proxy/traffic").status_code == 401
        assert client.post("/proxy/audit", json={}).status_code == 401
        assert (
            client.get(
                "/proxy/rules/asmt_001", headers={"Authorization": "Bearer wrong"}
            ).status_code
            == 401
        )
        # The operator token does not open proxy service endpoints, and the
        # proxy token does not open operator read endpoints.
        assert client.get("/proxy/rules/asmt_001", headers=AUTH).status_code == 401
        assert client.post("/proxy/audit", json={}, headers=AUTH).status_code == 401
        assert client.get("/proxy/traffic", headers=PROXY_AUTH).status_code == 401


def test_proxy_traffic_round_trip_and_list_filters() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    with _client(store) as client:
        assert (
            client.post("/proxy/traffic", json=_traffic_event(), headers=PROXY_AUTH).status_code
            == 200
        )
        listed = client.get("/proxy/traffic", headers=AUTH)
        assert listed.status_code == 200
        body = listed.json()
        assert body["total"] == 1
        assert body["items"][0]["exchange_id"] == "px_001"
        assert body["items"][0]["response_time_ms"] == 12

        filtered = client.get("/proxy/traffic", params={"method": "POST"}, headers=AUTH).json()
        assert filtered["total"] == 0

        detail = client.get("/proxy/traffic/px_001", headers=AUTH)
        assert detail.status_code == 200
        assert detail.json()["url"] == "http://shop.example.test:8000/api/ping"

        assert client.get("/proxy/traffic/px_missing", headers=AUTH).status_code == 404


def test_proxy_traffic_har_export_is_gzipped_har_1_2() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    with _client(store) as client:
        client.post("/proxy/traffic", json=_traffic_event(), headers=PROXY_AUTH)
        response = client.get("/proxy/traffic/export.har", headers=AUTH)
    assert response.status_code == 200
    assert response.headers["content-encoding"] == "gzip"
    assert response.headers["x-kairos-har-format"] == "1.2"
    har = json.loads(response.content)
    assert har["log"]["version"] == "1.2"
    assert len(har["log"]["entries"]) == 1
    entry = har["log"]["entries"][0]
    assert entry["request"]["method"] == "GET"
    assert entry["response"]["status"] == 200
    assert entry["_kp_resolved_ips"] == ["93.184.216.34"]


def test_proxy_to_api_writes_audit_outbox_and_requests() -> None:
    store = InMemoryWorkflowStore(rules=_rules(), state=AssessmentState.EXECUTION)
    with _client(store) as client:
        assert (
            client.post(
                "/proxy/audit",
                json={
                    "event_type": "POLICY_DECISION",
                    "actor": "egress-proxy",
                    "action": "forward",
                    "timestamp": UNIT_TEST_NOW.isoformat(),
                    "assessment_id": "asmt_001",
                    "decision": "ALLOW",
                    "policy_version": "v1",
                    "payload": {"reasons": ["WITHIN_SCOPE"]},
                },
                headers=PROXY_AUTH,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/proxy/outbox",
                json={
                    "assessment_id": "asmt_001",
                    "event_type": "policy.evaluated",
                    "payload": {},
                    "created_at": UNIT_TEST_NOW.isoformat(),
                },
                headers=PROXY_AUTH,
            ).status_code
            == 200
        )
        increment = client.post(
            "/proxy/assessments/asmt_001/requests",
            json={"max_total": 10},
            headers=PROXY_AUTH,
        )
        assert increment.status_code == 200
        assert increment.json()["consumed"] == 1
    assert len(store.audit) == 1
    assert store.audit[0]["event_type"] == "POLICY_DECISION"
    assert store.event_types == ["policy.evaluated"]
    assert store.requests_used == 1


def test_proxy_rules_and_state_endpoints_return_usage() -> None:
    store = InMemoryWorkflowStore(
        rules=_rules(),
        state=AssessmentState.EXECUTION,
        requests_used=3,
        started_at=UNIT_TEST_NOW,
    )
    with _client(store) as client:
        rules = client.get("/proxy/rules/asmt_001", headers=PROXY_AUTH)
        assert rules.status_code == 200
        assert rules.json()["engagement_id"] == "eng_001"

        state = client.get("/proxy/assessments/asmt_001/state", headers=PROXY_AUTH)
        assert state.status_code == 200
        assert state.json() == {
            "state": "EXECUTION",
            "paused": False,
            "requests_used": 3,
            "started_at": UNIT_TEST_NOW.isoformat(),
            "created_at": UNIT_TEST_NOW.isoformat(),
        }
        assert client.get("/proxy/rules/asmt_missing", headers=PROXY_AUTH).status_code == 404
        assert (
            client.get("/proxy/assessments/asmt_missing/state", headers=PROXY_AUTH).status_code
            == 404
        )
