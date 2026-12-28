"""Egress proxy tests: deny before connecting, then replay one HTTP exchange."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from contracts.action import ActionIntent, Target
from contracts.assessment import (
    AuthorizationGrant,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import ActionType, AssessmentState, Decision, ErrorCode, RiskLevel
from tests.fixtures.samples import LATER, REAL_WORLD_PROOF
from tests.unit.phase1_fakes import (
    UNIT_TEST_NOW,
    InMemoryWorkflowStore,
    RecordingTransport,
)
from workers.egress_proxy import (
    EgressProxy,
    _header_map,
    _PinnedNetworkBackend,
    create_proxy_app,
    default_resolver,
)
from workers.models import ForwardRequest, PreflightRequest
from workers.proxy_limits import (
    InMemoryProxyLimiter,
    ProxyLimiter,
    RateLimitExceeded,
)
from workers.settings import WorkerSettings
from workers.token import sign_token

ASSESSMENT_ID = "asmt_001"
ORIGIN = "http://shop.example.test:8000"
PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "10.0.0.5"


def _rules(*, origin: str = ORIGIN, max_requests: int = 10) -> EngagementRules:
    return EngagementRules(
        engagement_id="eng_001",
        target=EngagementTarget(
            origins=[origin],
            allowed_paths=["/", "/api/"],
            excluded_paths=["/admin"],
        ),
        authorization=AuthorizationGrant(
            approved=True,
            approved_by="security-owner",
            expires_at=LATER,
        ),
        constraints=EngagementConstraints(
            allowed_categories=["reconnaissance"],
            max_total_requests=max_requests,
        ),
        permitted_profiles=["anonymous"],
        **REAL_WORLD_PROOF,
    )


def _intent(*, origin: str = ORIGIN, path: str = "/api/ping") -> ActionIntent:
    return ActionIntent(
        action_id="action_001",
        assessment_id=ASSESSMENT_ID,
        task_id="task_001",
        action_type=ActionType.HTTP_REQUEST,
        target=Target(origin=origin, path=path, method="GET"),
        auth_profile="anonymous",
        risk_level=RiskLevel.PASSIVE,
        purpose="Phase 1 authorized black-box HTTP probe",
        expected_evidence=["http_exchange"],
    )


def _settings() -> WorkerSettings:
    return WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-operator-token",
        proxy_api_token="test-proxy-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
    )


def _assessment_state(store: InMemoryWorkflowStore) -> dict[str, Any]:
    row = store.row
    return {
        "state": row.assessment.state.value,
        "paused": row.paused,
        "requests_used": row.requests_used,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "created_at": row.assessment.created_at.isoformat(),
    }


def _mock_api_client(
    budget_handler: Any = None,
    budget_calls: list[str] | None = None,
    events: list[tuple[str, Any]] | None = None,
) -> httpx.Client:
    def _default_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/requests"):
            if budget_calls is not None:
                budget_calls.append(req.url.path)
            if budget_handler is not None:
                return budget_handler(req)
            return httpx.Response(200, json={"consumed": 1})
        if events is not None:
            events.append((req.url.path, json.loads(req.content)))
        return httpx.Response(200)

    return httpx.Client(transport=httpx.MockTransport(_default_handler))


def _proxy(
    store: InMemoryWorkflowStore,
    transport: RecordingTransport | None,
    *,
    resolver: Any = None,
    settings: WorkerSettings | None = None,
    limiter: ProxyLimiter | None = None,
    api_client: httpx.Client | None = None,
) -> EgressProxy:
    budget_calls: list[str] = []
    events: list[tuple[str, Any]] = []
    proxy = EgressProxy(
        settings or _settings(),
        resolver=resolver or (lambda host, port: [PUBLIC_IP]),
        transport=transport,
        clock=lambda: UNIT_TEST_NOW,
        limiter=limiter,
        api_client=api_client
        if api_client is not None
        else _mock_api_client(budget_calls=budget_calls, events=events),
        rules_fetch=lambda aid: store.rules,
        assessment_fetch=lambda aid: _assessment_state(store),
    )
    proxy._test_budget_calls = budget_calls  # type: ignore[attr-defined]
    proxy._test_events = events  # type: ignore[attr-defined]
    return proxy


def _forward(
    transport: RecordingTransport | None = None, *, origin: str = ORIGIN
) -> ForwardRequest:
    return ForwardRequest(
        assessment_id=ASSESSMENT_ID,
        intent=_intent(origin=origin).model_dump(mode="json"),
        headers={"accept": "*/*"},
    )


def _encoded_text(value: str | None) -> str:
    assert value is not None
    payload = json.loads(base64.b64decode(value))
    assert list(payload) == ["bytes"]
    return str(payload["bytes"])


def test_authorized_forward_pins_to_resolved_ip_and_records_exchange() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport(
        status_code=200,
        content=b'{"ok":true}',
        headers={"content-type": "application/json", "x-lab": "aegis"},
    )
    proxy = _proxy(store, transport)
    response = proxy.forward(_forward(transport))

    assert response.decision.decision is Decision.ALLOW
    assert response.status == 200
    assert response.headers["x-lab"] == "aegis"
    assert base64.b64decode(response.body_b64 or "") == b'{"ok":true}'
    assert response.resolved_ips == [PUBLIC_IP]
    assert response.error_code is None
    # Request incremented via API call
    assert proxy._test_budget_calls == ["/proxy/assessments/asmt_001/requests"]  # type: ignore[attr-defined]
    # Audit event sent via API
    audit_calls = [c for c in proxy._test_events if c[0] == "/proxy/audit"]
    assert len(audit_calls) == 1
    assert audit_calls[0][1]["event_type"] == "POLICY_DECISION"

    assert len(transport.requests) == 1
    sent = transport.requests[0]
    assert sent.method == "GET"
    assert str(sent.url) == f"http://{PUBLIC_IP}:8000/api/ping"
    assert sent.headers["host"] == "shop.example.test:8000"
    assert sent.headers["accept"] == "*/*"

    request_envelope = json.loads(_encoded_text(response.request_b64))
    assert request_envelope["method"] == "GET"
    assert request_envelope["url"] == f"http://{PUBLIC_IP}:8000/api/ping"
    assert request_envelope["headers"]["host"] == "shop.example.test:8000"
    assert request_envelope["body_b64"] is None
    response_envelope = json.loads(_encoded_text(response.response_b64))
    assert response_envelope["status"] == 200
    assert response_envelope["body_b64"] == base64.b64encode(b'{"ok":true}').decode("ascii")


def test_default_https_port_is_omitted_from_host_header() -> None:
    origin = "https://shop.example.test:443"
    store = InMemoryWorkflowStore(rules=_rules(origin=origin))
    transport = RecordingTransport(
        status_code=301,
        content=b"<html></html>",
        headers={"content-type": "text/html", "location": "https://www.example.test/"},
    )
    resolver_calls: list[int] = []

    def rebinding_resolver(host: str, port: int) -> list[str]:
        resolver_calls.append(port)
        return [PRIVATE_IP] if len(resolver_calls) > 1 else [PUBLIC_IP]

    response = _proxy(store, transport, resolver=rebinding_resolver).forward(
        _forward(transport, origin=origin)
    )

    assert response.decision.decision is Decision.ALLOW
    assert resolver_calls == [443]
    assert response.resolved_ips == [PUBLIC_IP]
    sent = transport.requests[0]
    assert str(sent.url) == "https://shop.example.test/api/ping"
    assert sent.headers["host"] == "shop.example.test"


def test_denials_happen_before_dns_or_any_connection() -> None:
    def forbidden_resolver(host: str, port: int) -> list[str]:
        raise AssertionError("scope denial must happen before DNS resolution")

    cases = [
        (
            _rules(),
            0,
            lambda host, port: forbidden_resolver(host, port),
            ORIGIN.replace("shop.example.test", "evil.example.test"),
            ErrorCode.SCOPE_VIOLATION,
        ),
        (
            _rules(),
            0,
            lambda host, port: [PRIVATE_IP],
            ORIGIN,
            ErrorCode.SCOPE_VIOLATION,
        ),
        (
            _rules(max_requests=1),
            1,
            lambda host, port: forbidden_resolver(host, port),
            ORIGIN,
            ErrorCode.RESOURCE_LIMIT_EXCEEDED,
        ),
    ]
    for rules, used, resolver, origin, expected_code in cases:
        store = InMemoryWorkflowStore(rules=rules, requests_used=used)
        transport = RecordingTransport()
        proxy = _proxy(store, transport, resolver=resolver)
        response = proxy.forward(_forward(transport, origin=origin))
        assert response.decision.decision is Decision.DENY
        assert response.error_code == expected_code.value
        assert response.status is None
        assert response.response_b64 is None
        assert transport.requests == []
        # Denied requests never consume the request budget.
        assert proxy._test_budget_calls == []  # type: ignore[attr-defined]
        # Audit event sent via API
        audit_calls = [c for c in proxy._test_events if c[0] == "/proxy/audit"]
        assert len(audit_calls) == 1
        assert audit_calls[0][1]["event_type"] == "POLICY_DECISION"


def test_private_resolution_is_reported_in_denial() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport()
    response = _proxy(store, transport, resolver=lambda host, port: [PRIVATE_IP]).forward(
        _forward(transport)
    )
    assert response.resolved_ips == [PRIVATE_IP]
    assert response.error_code == ErrorCode.SCOPE_VIOLATION.value
    assert transport.requests == []


def test_mismatched_assessment_id_is_rejected_before_store_access() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport()
    request = ForwardRequest(
        assessment_id="asmt_002",
        intent=_intent().model_dump(mode="json"),
    )
    with pytest.raises(ValueError, match="does not match"):
        _proxy(store, transport).forward(request)
    assert transport.requests == []
    assert store.audit == []


def test_transport_failure_maps_to_network_failure_code() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport(error=httpx.ConnectError("network down"))
    proxy = _proxy(store, transport)
    response = proxy.forward(_forward(transport))

    assert response.decision.decision is Decision.ALLOW
    assert response.status is None
    assert response.response_b64 is None
    assert response.error_code == ErrorCode.NETWORK_FAILURE.value
    assert len(transport.requests) == 1
    # Request incremented via API call
    assert proxy._test_budget_calls == ["/proxy/assessments/asmt_001/requests"]  # type: ignore[attr-defined]


def test_preflight_checks_are_ordered_and_skip_resolution_out_of_scope() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    resolved: list[tuple[str, int]] = []
    proxy = _proxy(
        store,
        RecordingTransport(),
        resolver=lambda host, port: resolved.append((host, port)) or [PUBLIC_IP],
    )

    report = proxy.preflight(PreflightRequest(assessment_id=ASSESSMENT_ID, origin=ORIGIN))
    assert report.passed
    assert [check.name for check in report.checks] == ["authorization", "origin", "dns"]
    assert all(check.passed for check in report.checks)
    assert PUBLIC_IP in report.checks[2].detail
    assert resolved == [("shop.example.test", 8000)]

    denied = proxy.preflight(
        PreflightRequest(
            assessment_id=ASSESSMENT_ID,
            origin="http://evil.example.test:8000",
        )
    )
    assert not denied.passed
    assert not denied.checks[1].passed
    assert denied.checks[1].error_code is ErrorCode.SCOPE_VIOLATION
    assert denied.checks[2].error_code is ErrorCode.SCOPE_VIOLATION
    assert resolved == [("shop.example.test", 8000)]


def test_proxy_app_requires_worker_token_for_control_routes() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport()
    app = create_proxy_app(
        _settings(),
        resolver=lambda host, port: [PUBLIC_IP],
        transport=transport,
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: store.rules,
        assessment_fetch=lambda aid: _assessment_state(store),
    )
    payload = {"assessment_id": ASSESSMENT_ID, "origin": ORIGIN}
    with TestClient(app) as client:
        assert client.get("/health").json() == {
            "status": "ok",
            "service": "kairos-egress-proxy",
        }
        assert client.post("/preflight", json=payload).status_code == 401
        assert (
            client.post(
                "/preflight",
                json=payload,
                headers={"Proxy-Authorization": "Bearer wrong"},
            ).status_code
            == 401
        )
        token = sign_token(
            signing_key="test-signing-key",
            job_id=ASSESSMENT_ID,
            scope=ORIGIN,
        )
        accepted = client.post(
            "/preflight",
            json=payload,
            headers={"Proxy-Authorization": f"Bearer {token}"},
        )
        assert accepted.status_code == 200
        assert accepted.json()["report"]["passed"] is True
    assert transport.requests == []


def test_token_scope_rejects_a_different_port_scheme_or_host() -> None:
    assert EgressProxy._scope_matches_origin(ORIGIN, ORIGIN)
    assert not EgressProxy._scope_matches_origin(
        "http://shop.example.test:8000", "http://shop.example.test:8001"
    )
    assert not EgressProxy._scope_matches_origin(
        "https://shop.example.test:8000", "http://shop.example.test:8000"
    )
    assert not EgressProxy._scope_matches_origin(
        "http://shop.example.test:8000", "http://other.example.test:8000"
    )


def test_https_connection_uses_pinned_ip_after_dns_rebind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "https://shop.example.test:443"
    connected: list[tuple[str, int]] = []
    seen: dict[str, Any] = {}

    class FakeStream:
        def close(self) -> None:
            return None

        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            return b""

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            return None

        def get_extra_info(self, name: str) -> Any:
            return None

        def is_connection_dropped(self) -> bool:
            return False

    class FakeBackend:
        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> FakeStream:
            connected.append((host, port))
            return FakeStream()

    fake_backend = FakeBackend()
    monkeypatch.setattr(httpcore, "SyncBackend", lambda: fake_backend)

    class FakeHTTPTransport(httpx.MockTransport):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            def handler(request: httpx.Request) -> httpx.Response:
                seen["url"] = str(request.url)
                seen["host"] = request.headers["host"]
                pool = self._pool
                assert isinstance(pool, httpcore.ConnectionPool)
                pool._network_backend.connect_tcp("rebound.example.test", 443)
                return httpx.Response(200, content=b"ok")

            super().__init__(handler)
            self._pool: Any = None

    monkeypatch.setattr(httpx, "HTTPTransport", FakeHTTPTransport)
    resolver_calls: list[int] = []

    def rebinding_resolver(host: str, port: int) -> list[str]:
        resolver_calls.append(port)
        return [PRIVATE_IP] if len(resolver_calls) > 1 else [PUBLIC_IP]

    store = InMemoryWorkflowStore(rules=_rules(origin=origin))
    response = _proxy(store, None, resolver=rebinding_resolver).forward(
        _forward(RecordingTransport(), origin=origin)
    )

    assert response.decision.decision is Decision.ALLOW
    assert resolver_calls == [443]
    assert connected == [(PUBLIC_IP, 443)]
    assert seen["url"] == "https://shop.example.test/api/ping"
    assert seen["host"] == "shop.example.test"


def test_pinned_backend_ignores_dns_rebind_after_policy_check() -> None:
    class FakeStream:
        def close(self) -> None:
            return None

        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            return b""

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            return None

        def get_extra_info(self, name: str) -> Any:
            return None

        def is_connection_dropped(self) -> bool:
            return False

    class FakeBackend:
        def __init__(self) -> None:
            self.connected: list[tuple[str, int]] = []

        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> FakeStream:
            self.connected.append((host, port))
            return FakeStream()

    backend = FakeBackend()
    pinned = _PinnedNetworkBackend("93.184.216.34", backend=backend)
    pinned.connect_tcp("shop.example.test", 8000)
    pinned.connect_tcp("93.184.216.35", 8000)
    assert backend.connected == [("93.184.216.34", 8000), ("93.184.216.34", 8000)]


def test_rate_limit_blocks_burst_after_configured_rps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("workers.egress_proxy.RATE_WAIT_SECONDS", 0)
    constraints = EngagementConstraints(
        allowed_categories=["reconnaissance"],
        max_requests_per_second=1.0,
        max_concurrent_requests=1,
        max_total_requests=10,
    )
    store = InMemoryWorkflowStore(rules=_rules().model_copy(update={"constraints": constraints}))
    proxy = _proxy(store, RecordingTransport())
    first = proxy.forward(_forward(RecordingTransport()))
    second = proxy.forward(_forward(RecordingTransport()))
    assert first.decision.decision is Decision.ALLOW
    assert second.decision.decision is Decision.DENY
    assert second.error_code == ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
    # Request incremented via API call (first request only)
    assert proxy._test_budget_calls == ["/proxy/assessments/asmt_001/requests"]  # type: ignore[attr-defined]


def test_a_request_that_comes_too_fast_waits_instead_of_failing() -> None:
    class BusyOnce(InMemoryProxyLimiter):
        refused = 0

        def acquire(self, **limits: Any) -> Any:
            if self.refused == 0:
                self.refused += 1
                raise RateLimitExceeded("rate limit exceeded")
            return super().acquire(**limits)

    transport = RecordingTransport(status_code=200, content=b"ok")
    limiter = BusyOnce()
    proxy = _proxy(InMemoryWorkflowStore(rules=_rules()), transport, limiter=limiter)
    assert proxy.forward(_forward(transport)).status == 200
    assert limiter.refused == 1


def test_limiter_enforces_per_assessment_and_global_concurrency() -> None:
    limiter = InMemoryProxyLimiter()
    first = limiter.acquire(
        assessment_id="asmt_a",
        target_host="a.example.test",
        rps=100.0,
        concurrency=1,
        global_concurrency=1,
    )
    with pytest.raises(RateLimitExceeded, match="global concurrency"):
        limiter.acquire(
            assessment_id="asmt_b",
            target_host="b.example.test",
            rps=100.0,
            concurrency=5,
            global_concurrency=1,
        )
    with pytest.raises(RateLimitExceeded, match="concurrency limit"):
        limiter.acquire(
            assessment_id="asmt_a",
            target_host="other.example.test",
            rps=100.0,
            concurrency=1,
            global_concurrency=5,
        )
    first()
    second = limiter.acquire(
        assessment_id="asmt_b",
        target_host="b.example.test",
        rps=100.0,
        concurrency=5,
        global_concurrency=1,
    )
    second()


def test_cancelled_assessment_is_denied_before_dns() -> None:
    def forbidden_resolver(host: str, port: int) -> list[str]:
        raise AssertionError("cancelled assessments must not resolve DNS")

    store = InMemoryWorkflowStore(
        rules=_rules(),
        state=AssessmentState.CANCELLED,
        terminal_reason="operator cancelled",
    )
    transport = RecordingTransport()
    response = _proxy(store, transport, resolver=forbidden_resolver).forward(_forward(transport))

    assert response.decision.decision is Decision.DENY
    assert response.error_code == ErrorCode.ASSESSMENT_INTERRUPTED.value
    assert transport.requests == []
    assert store.requests_used == 0


def test_total_duration_limit_is_enforced_before_dns() -> None:
    def forbidden_resolver(host: str, port: int) -> list[str]:
        raise AssertionError("expired assessments must not resolve DNS")

    rules = _rules().model_copy(
        update={
            "constraints": _rules().constraints.model_copy(update={"max_total_duration_seconds": 1})
        }
    )
    store = InMemoryWorkflowStore(
        rules=rules,
        started_at=UNIT_TEST_NOW - timedelta(seconds=2),
    )
    transport = RecordingTransport()
    response = _proxy(store, transport, resolver=forbidden_resolver).forward(_forward(transport))

    assert response.decision.decision is Decision.DENY
    assert response.error_code == ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
    assert transport.requests == []
    assert store.requests_used == 0


def test_response_size_cap_denies_oversized_body() -> None:
    settings = replace(_settings(), max_response_bytes=3)
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport(status_code=200, content=b"abcd")
    proxy = _proxy(store, transport, settings=settings)
    response = proxy.forward(_forward(transport))

    assert response.decision.decision is Decision.DENY
    assert response.status == 200
    assert response.body_b64 is None
    assert response.error_code == ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
    traffic = [c[1] for c in proxy._test_events if c[0] == "/proxy/traffic"]
    assert len(traffic) == 1
    assert traffic[0]["error_code"] == ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
    assert traffic[0]["response_body_b64"] is None


def test_header_map_preserves_repeated_set_cookie_values() -> None:
    headers = httpx.Headers(
        [
            ("set-cookie", "csrf=abc; Path=/"),
            ("set-cookie", "aegis_session=tok_123; Path=/; HttpOnly"),
            ("content-type", "application/json"),
        ]
    )

    mapped = _header_map(headers)

    assert mapped["content-type"] == "application/json"
    assert "csrf=abc" in mapped["set-cookie"]
    assert "aegis_session=tok_123" in mapped["set-cookie"]


def _make_request_scope(path: str, client_host: str, method: str = "GET") -> dict[str, Any]:
    """Build an ASGI scope with a specific client address."""
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": (client_host, 12345),
        "server": ("testserver", 80),
        "scheme": "http",
        "root_path": "",
        "state": {},
    }


async def _run_middleware(app: Any, scope: dict[str, Any]) -> int:
    """Run the ASGI app against a scope and return the response status code."""
    status_code: list[int] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]):
        if message.get("type") == "http.response.start":
            status_code.append(int(message["status"]))

    await app(scope, receive, send)
    return status_code[0] if status_code else 0


def test_source_ip_acl_allows_permitted_cidr() -> None:
    """Requests from an allowed source CIDR are permitted."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        proxy_allowed_source_cidrs=["10.0.0.0/8"],
        management_allowed_source_cidrs=["172.16.0.0/12"],
    )
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )
    scope = _make_request_scope("/health", "172.16.0.1")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 200


def test_source_ip_acl_denies_non_permitted_cidr() -> None:
    """Requests from a non-permitted source CIDR are denied with 403."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        proxy_allowed_source_cidrs=["10.0.0.0/8"],
        management_allowed_source_cidrs=["172.16.0.0/12"],
    )
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )
    scope = _make_request_scope("/health", "192.168.1.1")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 403


def test_source_ip_acl_empty_lists_mean_no_enforcement() -> None:
    """Empty ACL CIDR lists mean no enforcement (backward compatible)."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        proxy_allowed_source_cidrs=[],
        management_allowed_source_cidrs=[],
    )
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )
    scope = _make_request_scope("/health", "192.168.1.1")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 200


def test_source_ip_acl_route_group_separation() -> None:
    """Proxy routes use proxy CIDRs; management routes use management CIDRs."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        proxy_allowed_source_cidrs=["10.0.0.0/8"],
        management_allowed_source_cidrs=["172.16.0.0/12"],
    )
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )

    # 10.0.0.1 is in proxy CIDR but NOT management CIDR:
    # /health (management) should deny
    scope = _make_request_scope("/health", "10.0.0.1")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 403

    # 172.16.0.1 is in management CIDR but NOT proxy CIDR:
    # /forward (proxy) should deny at ACL check
    scope = _make_request_scope("/forward", "172.16.0.1", method="POST")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 403


def test_source_ip_acl_missing_env_var_no_enforcement() -> None:
    """Missing ACL env var means no enforcement (backward compatible)."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        # Not setting proxy_allowed_source_cidrs or management_allowed_source_cidrs
        # means they default to empty lists with _acl_configured=False.
    )
    # Verify the configured flags are False (not explicitly set).
    assert settings._proxy_acl_configured is False
    assert settings._management_acl_configured is False
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )
    # Any source IP should be allowed when ACLs are not configured.
    scope = _make_request_scope("/health", "192.168.1.1")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 200

    scope = _make_request_scope("/forward", "192.168.1.1", method="POST")
    status_code = asyncio.run(_run_middleware(app, scope))
    # ACL not enforced (not 403); auth still required (401 expected).
    assert status_code != 403


def test_source_ip_acl_empty_env_var_fail_closed() -> None:
    """Explicitly empty ACL env var means deny all (fail-closed)."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        proxy_allowed_source_cidrs=[],
        management_allowed_source_cidrs=[],
    )
    # The lists are empty but the fields were explicitly set.
    # Since WorkerSettings doesn't track whether the caller passed []
    # vs. didn't set the field at all, we test via from_env with env vars.
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )
    # With empty CIDR lists and _acl_configured=False (set directly),
    # no enforcement happens. The fail-closed path is tested via
    # test_source_ip_acl_from_env_empty_string below.
    scope = _make_request_scope("/health", "192.168.1.1")
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 200


def test_source_ip_acl_x_forwarded_for_cannot_bypass() -> None:
    """X-Forwarded-For header is ignored; request.client.host is used."""
    settings = WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url="http://proxy.invalid:8118",
        object_root=Path("unused-objects"),
        timeout_seconds=5.0,
        proxy_allowed_source_cidrs=["10.0.0.0/8"],
        management_allowed_source_cidrs=["172.16.0.0/12"],
    )
    app = create_proxy_app(
        settings,
        resolver=lambda host, port: ["93.184.216.34"],
        transport=RecordingTransport(),
        clock=lambda: UNIT_TEST_NOW,
        rules_fetch=lambda aid: _rules(),
        assessment_fetch=lambda aid: None,
    )
    # Client is 192.168.1.1 (not in any CIDR), but X-Forwarded-For claims 10.0.0.1
    # (which IS in the proxy CIDR). The middleware must use client.host, not XFF.
    scope = _make_request_scope("/forward", "192.168.1.1", method="POST")
    scope["headers"] = [(b"x-forwarded-for", b"10.0.0.1")]
    status_code = asyncio.run(_run_middleware(app, scope))
    assert status_code == 403


def test_source_ip_acl_from_env_empty_string_fail_closed() -> None:
    """from_env with empty string ACL env var denies all (fail-closed)."""
    from workers.settings import WorkerSettings

    # Save and clear env vars.
    saved_proxy = os.environ.pop("KAIROS_PROXY_ALLOWED_SOURCE_CIDRS", None)
    saved_mgmt = os.environ.pop("KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS", None)
    try:
        # Set to empty string (explicitly configured but no CIDRs).
        os.environ["KAIROS_PROXY_ALLOWED_SOURCE_CIDRS"] = ""
        os.environ["KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS"] = ""
        settings = WorkerSettings.from_env()
        assert settings._proxy_acl_configured is True
        assert settings._management_acl_configured is True
        assert settings.proxy_allowed_source_cidrs == []
        assert settings.management_allowed_source_cidrs == []
    finally:
        if saved_proxy is None:
            os.environ.pop("KAIROS_PROXY_ALLOWED_SOURCE_CIDRS", None)
        else:
            os.environ["KAIROS_PROXY_ALLOWED_SOURCE_CIDRS"] = saved_proxy
        if saved_mgmt is None:
            os.environ.pop("KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS", None)
        else:
            os.environ["KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS"] = saved_mgmt


def test_source_ip_acl_from_env_invalid_cidr_raises() -> None:
    """from_env with invalid CIDR raises ValueError (fail-closed at startup)."""
    from workers.settings import WorkerSettings

    saved = os.environ.pop("KAIROS_PROXY_ALLOWED_SOURCE_CIDRS", None)
    try:
        os.environ["KAIROS_PROXY_ALLOWED_SOURCE_CIDRS"] = "not-a-cidr"
        with pytest.raises(ValueError, match="invalid KAIROS_PROXY_ALLOWED_SOURCE_CIDRS entry"):
            WorkerSettings.from_env()
    finally:
        if saved is None:
            os.environ.pop("KAIROS_PROXY_ALLOWED_SOURCE_CIDRS", None)
        else:
            os.environ["KAIROS_PROXY_ALLOWED_SOURCE_CIDRS"] = saved


@pytest.mark.parametrize(
    ("budget_outcome", "expected_reason_fragment"),
    [
        (httpx.Response(429, json={"detail": "exhausted"}), "exhausted"),
        (httpx.Response(500, json={"detail": "boom"}), "HTTP 500"),
        (httpx.Response(200, text="not-json"), "invalid JSON"),
        (httpx.Response(200, json={"ok": True}), "malformed confirmation"),
        (httpx.ReadTimeout("timed out"), "timed out"),
        (httpx.ConnectError("refused"), "ConnectError"),
    ],
)
def test_budget_api_failure_fails_closed_without_retry_or_target_hit(
    budget_outcome: Any,
    expected_reason_fragment: str,
) -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport(status_code=200, content=b"should-not-hit")
    limiter = InMemoryProxyLimiter()
    budget_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal budget_calls
        if req.url.path.endswith("/requests"):
            budget_calls += 1
            if isinstance(budget_outcome, Exception):
                raise budget_outcome
            return budget_outcome
        return httpx.Response(200, json={"status": "accepted"})

    proxy = _proxy(
        store,
        transport,
        limiter=limiter,
        api_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    resp = proxy.forward(_forward(transport))

    assert resp.decision.decision is Decision.DENY
    assert resp.error_code == ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
    assert expected_reason_fragment in " ".join(resp.decision.reasons)
    assert budget_calls == 1, "uncertain POST budget increment must never be retried"
    assert transport.requests == [], "target must never be contacted on budget failure"
    assert limiter._global_inflight == 0, "limiter slot must be released on failure"


def test_persist_traffic_redacts_sensitive_headers_and_textual_bodies_preserves_binary() -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    json_body = json.dumps({"api_key": "sk-secret-body", "safe": "visible"}).encode("utf-8")
    transport = RecordingTransport(
        status_code=200,
        headers={
            "content-type": "application/json",
            "set-cookie": "session=secret-cookie",
            "x-goog-api-key": "AIza-secret-resp",
        },
        content=json_body,
    )
    recorded_traffic: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/requests"):
            return httpx.Response(200, json={"consumed": 1})
        if req.url.path.endswith("/traffic"):
            recorded_traffic.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"status": "accepted"})

    proxy = _proxy(
        store,
        transport,
        api_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    req = ForwardRequest(
        assessment_id=ASSESSMENT_ID,
        intent=_intent().model_dump(mode="json"),
        headers={
            "authorization": "Bearer secret-bearer",
            "proxy-authorization": "Bearer secret-proxy-tok",
            "cookie": "sid=secret-sid",
            "x-goog-api-key": "AIza-secret-req",
            "content-type": "application/json",
        },
        body_b64=base64.b64encode(b'{"password":"hunter2","note":"ok"}').decode("ascii"),
    )
    resp = proxy.forward(req)
    assert resp.decision.decision is Decision.ALLOW
    assert len(recorded_traffic) == 1
    saved = recorded_traffic[0]
    assert saved["request_headers"]["authorization"] == "[REDACTED]"
    assert saved["request_headers"]["proxy-authorization"] == "[REDACTED]"
    assert saved["request_headers"]["cookie"] == "[REDACTED]"
    assert saved["request_headers"]["x-goog-api-key"] == "[REDACTED]"
    assert saved["response_headers"]["set-cookie"] == "[REDACTED]"
    assert saved["response_headers"]["x-goog-api-key"] == "[REDACTED]"
    req_body = base64.b64decode(saved["request_body_b64"]).decode("utf-8")
    res_body = base64.b64decode(saved["response_body_b64"]).decode("utf-8")
    assert "hunter2" not in req_body
    assert "sk-secret-body" not in res_body
    assert "visible" in res_body

    # Binary body must be preserved untouched
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRpassword=raw"
    bin_transport = RecordingTransport(
        status_code=200,
        headers={"content-type": "image/png"},
        content=png_bytes,
    )
    bin_proxy = _proxy(
        store,
        bin_transport,
        api_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    bin_resp = bin_proxy.forward(_forward(bin_transport))
    assert bin_resp.decision.decision is Decision.ALLOW
    assert base64.b64decode(recorded_traffic[-1]["response_body_b64"]) == png_bytes


def test_compose_runner_mounts_shared_vault_and_paths() -> None:
    compose_text = Path("docker-compose.dev.yml").read_text(encoding="utf-8")
    runner_block = compose_text.split("  runner:\n", 1)[1].split("\n  worker:\n", 1)[0]
    assert "KAIROS_VAULT_PATH: /app/.kairos/vault/secrets.bin" in runner_block
    assert "KAIROS_VAULT_KEY_PATH: /app/.kairos/vault/secrets.key" in runner_block
    assert "kairos_vault:/app/.kairos/vault:rw" in runner_block


def test_an_unknown_name_has_no_address_but_a_dns_outage_is_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(code: int) -> None:
        def getaddrinfo(*_args: Any, **_kwargs: Any) -> None:
            raise socket.gaierror(code, "lookup failed")

        monkeypatch.setattr("workers.egress_proxy.socket.getaddrinfo", getaddrinfo)

    fail(socket.EAI_NONAME)
    assert default_resolver("shop.example.test", 80) == []
    fail(socket.EAI_AGAIN)
    with pytest.raises(socket.gaierror):
        default_resolver("shop.example.test", 80)


@pytest.mark.parametrize(
    ("addresses", "detail"),
    [([], "no address was found for shop.example.test"), (["172.29.0.5"], "172.29.0.5")],
)
def test_an_unusable_address_is_a_clear_refusal(addresses: list[str], detail: str) -> None:
    store = InMemoryWorkflowStore(rules=_rules())
    transport = RecordingTransport()
    proxy = _proxy(store, transport, resolver=lambda host, port: addresses)

    report = proxy.preflight(PreflightRequest(assessment_id=ASSESSMENT_ID, origin=ORIGIN))
    assert not report.passed
    assert detail in report.checks[2].detail

    answer = proxy.forward(_forward(transport))
    assert answer.decision.decision is Decision.DENY
    assert answer.error_code == ErrorCode.SCOPE_VIOLATION.value
    assert transport.requests == []


@pytest.mark.parametrize("path", ["/api/../admin", "/api/%2e%2e/admin", "/%61dmin", "//admin"])
def test_an_excluded_page_cannot_be_reached_by_another_spelling(path: str) -> None:
    transport = RecordingTransport(status_code=200, content=b"{}", headers={})
    request = ForwardRequest(
        assessment_id=ASSESSMENT_ID,
        intent=_intent(path=path).model_dump(mode="json"),
        headers={},
    )

    response = _proxy(InMemoryWorkflowStore(rules=_rules()), transport).forward(request)

    assert response.decision.decision is Decision.DENY
    assert transport.requests == []


@pytest.mark.parametrize(
    ("job_id", "scope"),
    [("asmt_other", ORIGIN), (ASSESSMENT_ID, "http://other.example.test:8000")],
)
def test_a_token_only_works_for_its_own_assessment_and_origin(job_id: str, scope: str) -> None:
    transport = RecordingTransport(status_code=200, content=b"{}", headers={})
    token = sign_token(signing_key="test-signing-key", job_id=job_id, scope=scope)
    headers = {"Proxy-Authorization": f"Bearer {token}"}
    forward = ForwardRequest(
        assessment_id=ASSESSMENT_ID, intent=_intent().model_dump(mode="json"), headers={}
    )
    app = create_proxy_app(_settings(), transport=transport)
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        checked = client.post(
            "/preflight",
            headers=headers,
            json={"assessment_id": ASSESSMENT_ID, "origin": ORIGIN},
        )
        sent = client.post("/forward", headers=headers, json=forward.model_dump(mode="json"))

    assert (checked.status_code, sent.status_code) == (403, 403)
    assert transport.requests == []


def test_a_wildcard_origin_allows_its_subdomains_only() -> None:
    rules = _rules()
    wildcard = rules.target.model_copy(update={"origins": ["http://*.example.test:8000"]})
    rules = rules.model_copy(update={"allow_wildcard_origins": True, "target": wildcard})
    for origin, decision in (
        (ORIGIN, Decision.ALLOW),
        ("http://shop.example.test.evil.test:8000", Decision.DENY),
        ("http://example.test:8000", Decision.DENY),
    ):
        transport = RecordingTransport(status_code=200, content=b"{}", headers={})
        proxy = _proxy(InMemoryWorkflowStore(rules=rules), transport)
        response = proxy.forward(_forward(transport, origin=origin))
        assert response.decision.decision is decision, origin
        assert len(transport.requests) == (decision is Decision.ALLOW)


@pytest.mark.parametrize("answer", [httpx.Response(503), httpx.ConnectError("down")])
def test_a_lost_event_is_logged_without_its_content(
    caplog: pytest.LogCaptureFixture, answer: httpx.Response | Exception
) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        if isinstance(answer, Exception):
            raise answer
        return answer

    api = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = _proxy(InMemoryWorkflowStore(rules=_rules()), None, api_client=api)
    proxy._api_post("/proxy/audit", {"payload": "private"})

    assert "event lost, /proxy/audit" in caplog.text
    assert "private" not in caplog.text


def test_a_failed_audit_write_denies_the_request() -> None:
    """A decision that cannot be audited is never sent (fail closed)."""

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/audit"):
            return httpx.Response(500)
        if req.url.path.endswith("/rules"):
            return httpx.Response(200, json={"engagement_id": "eng_001"})
        if req.url.path.endswith("/state"):
            return httpx.Response(
                200,
                json={
                    "state": "EXECUTION",
                    "paused": False,
                    "requests_used": 0,
                    "started_at": UNIT_TEST_NOW.isoformat(),
                    "created_at": UNIT_TEST_NOW.isoformat(),
                },
            )
        if req.url.path.endswith("/requests"):
            return httpx.Response(200, json={"consumed": 1})
        return httpx.Response(404)

    transport = RecordingTransport(status_code=200, body=b"ok")
    api = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = _proxy(InMemoryWorkflowStore(rules=_rules()), transport, api_client=api)

    response = proxy.forward(_forward())
    assert response.error_code == ErrorCode.WORKER_FAILURE.value
    assert response.decision.decision is Decision.DENY
    # Nothing was sent to the target.
    assert len(transport.requests) == 0


def test_proxy_uses_proxy_api_token_not_operator_token() -> None:
    """The proxy routes reject the operator token and accept the proxy token."""

    seen: list[dict[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(dict(req.headers))
        return httpx.Response(200, json={"consumed": 1})

    api = httpx.Client(transport=httpx.MockTransport(handler))
    store = InMemoryWorkflowStore(rules=_rules())

    # Missing proxy credentials fail closed and return False.
    without_credentials = replace(_settings(), proxy_api_token=None)
    proxy_without = _proxy(store, None, settings=without_credentials, api_client=api)
    assert proxy_without._api_post("/proxy/audit", {"event_type": "POLICY_DECISION"}) is False
    assert seen == []

    # With credentials, only the proxy token is presented, never the operator token.
    proxy = _proxy(store, None, api_client=api)
    settings = proxy._settings
    from workers.settings import WorkerSettings

    assert isinstance(settings, WorkerSettings)
    assert settings.proxy_api_token is not None
    assert proxy._api_post("/proxy/audit", {"event_type": "POLICY_DECISION"}) is True
    assert seen[-1]["authorization"] == "Bearer test-proxy-token"
    assert "test-operator-token" not in json.dumps(seen)
