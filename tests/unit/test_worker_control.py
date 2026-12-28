"""Worker control tests: proxy transport mapping and canonical evidence storage."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from evidence.hashing import canonical_json_bytes, sha256_hex
from evidence.object_store import LocalContentObjectStore
from fastapi.testclient import TestClient

from contracts.action import ActionIntent, Target
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.enums import ActionType, Decision, ErrorCode, ExecutionStatus, RiskLevel
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.fakes import InMemorySecretStore
from contracts.interfaces import StoredObject
from contracts.policy import PolicyDecision
from tests.unit.phase1_fakes import UNIT_TEST_NOW, InMemoryObjectStore, RecordingTransport
from workers.browser import Visit
from workers.control import ProxyClient, Worker, create_worker_app
from workers.models import ForwardResponse, PreflightRequest
from workers.settings import WorkerSettings
from workers.token import verify_token

ASSESSMENT_ID = "asmt_001"
ORIGIN = "http://shop.example.test:8000"
PROXY_URL = "http://proxy.invalid:8118/"


def _settings() -> WorkerSettings:
    return WorkerSettings(
        api_url="http://proxy.invalid:8000",
        api_token="test-api-token",
        worker_token="unit-token",
        token_signing_key="test-signing-key",
        control_plane_deny_list=["172.29.0.0/16"],
        proxy_url=PROXY_URL,
        object_root=Path("unused-objects"),
        worker_id="worker-unit",
        timeout_seconds=5.0,
    )


def _intent() -> ActionIntent:
    return ActionIntent(
        action_id="action_001",
        assessment_id=ASSESSMENT_ID,
        task_id="task_001",
        action_type=ActionType.HTTP_REQUEST,
        target=Target(origin="http://shop.example.test:8000", path="/api/ping", method="GET"),
        auth_profile="anonymous",
        risk_level=RiskLevel.PASSIVE,
        purpose="Phase 1 authorized black-box HTTP probe",
        expected_evidence=["http_exchange"],
    )


def _decision(decision: Decision = Decision.ALLOW) -> PolicyDecision:
    return PolicyDecision(
        decision_id="dec_001",
        intent_id="action_001",
        assessment_id=ASSESSMENT_ID,
        decision=decision,
        reasons=(
            ["WITHIN_SCOPE: verified"]
            if decision is Decision.ALLOW
            else ["SCOPE_VIOLATION: origin is outside the engagement"]
        ),
        policy_version="policy-1.0.0",
        decided_at=UNIT_TEST_NOW,
    )


def _response_payload(
    *,
    decision: Decision = Decision.ALLOW,
    status: int | None = 200,
    error_code: str | None = None,
    with_response: bool = True,
    body: bytes = b'{"ok":true}',
) -> tuple[ForwardResponse, bytes, bytes | None]:
    request_bytes = canonical_json_bytes(
        {
            "method": "GET",
            "url": "http://93.184.216.34:8000/api/ping",
            "headers": {"host": "shop.example.test:8000"},
        }
    )
    response_bytes = canonical_json_bytes(
        {"status": 200, "body_b64": base64.b64encode(body).decode("ascii")}
    )
    response = ForwardResponse(
        decision=_decision(decision),
        status=status,
        headers={"content-type": "application/json"},
        request_b64=base64.b64encode(request_bytes).decode("ascii"),
        response_b64=(base64.b64encode(response_bytes).decode("ascii") if with_response else None),
        resolved_ips=["93.184.216.34"],
        error_code=error_code,
    )
    return response, request_bytes, response_bytes if with_response else None


def _proxy_client(response: ForwardResponse) -> tuple[ProxyClient, RecordingTransport]:
    transport = RecordingTransport(content=response.model_dump_json().encode("utf-8"))
    return ProxyClient(PROXY_URL, "unit-token", transport=transport), transport


def _worker(proxy: ProxyClient, store: InMemoryObjectStore | LocalContentObjectStore) -> Worker:
    return Worker(proxy, store, _settings(), clock=UNIT_TEST_NOW)


def test_proxy_client_sends_auth_and_typed_payloads() -> None:
    response, _, _ = _response_payload()
    proxy, transport = _proxy_client(response)

    forwarded = proxy.forward(
        {
            "assessment_id": ASSESSMENT_ID,
            "intent": _intent().model_dump(mode="json"),
            "headers": {"accept": "*/*"},
            "body_b64": None,
        }
    )
    assert forwarded == response
    assert len(transport.requests) == 1
    sent = transport.requests[0]
    assert sent.method == "POST"
    assert str(sent.url) == "http://proxy.invalid:8118/forward"
    scheme, _, signed = sent.headers["Proxy-Authorization"].partition(" ")
    assert scheme == "Bearer"
    claims = verify_token(signing_key="unit-token", token=signed)
    assert claims["job_id"] == ASSESSMENT_ID
    assert claims["scope"] == ORIGIN
    assert json.loads(sent.content)["assessment_id"] == ASSESSMENT_ID

    report = PreflightReport(
        assessment_id=ASSESSMENT_ID,
        passed=True,
        checks=[PreflightCheck(name="scope", passed=True, detail="within scope")],
        checked_at=UNIT_TEST_NOW,
    )
    preflight_transport = RecordingTransport(
        content=json.dumps({"report": report.model_dump(mode="json")}).encode("utf-8")
    )
    preflight_proxy = ProxyClient(PROXY_URL, "unit-token", transport=preflight_transport)
    assert preflight_proxy.preflight(
        PreflightRequest(assessment_id=ASSESSMENT_ID, origin=ORIGIN)
    ) == report.model_dump(mode="json")
    assert str(preflight_transport.requests[0].url) == "http://proxy.invalid:8118/preflight"
    assert json.loads(preflight_transport.requests[0].content) == {
        "schema_version": "1.0",
        "assessment_id": ASSESSMENT_ID,
        "origin": ORIGIN,
        "proxy_token": None,
    }


@pytest.mark.parametrize(
    ("transport", "message"),
    [
        (RecordingTransport(status_code=503, content=b"{}"), "returned 503"),
        (RecordingTransport(error=httpx.ConnectError("offline")), "unavailable"),
        (RecordingTransport(content=b"[1,2]"), "non-object response"),
    ],
)
def test_proxy_client_error_mapping(transport: RecordingTransport, message: str) -> None:
    proxy = ProxyClient(PROXY_URL, None, transport=transport)
    with pytest.raises(RuntimeError, match=message):
        proxy.preflight(
            PreflightRequest(assessment_id=ASSESSMENT_ID, origin="http://shop.test:8000")
        )


def test_evidence_is_hashed_and_stored_for_allowed_exchange() -> None:
    response, request_bytes, response_bytes = _response_payload()
    proxy, transport = _proxy_client(response)
    store = InMemoryObjectStore()
    result = _worker(proxy, store).execute(_intent())

    execution = ExecutionResult.model_validate(result["execution"])
    evidence = Evidence.model_validate(result["evidence"])
    assert execution.status is ExecutionStatus.SUCCEEDED
    assert execution.error_code is None
    assert execution.http_status == 200
    assert execution.metadata["decision"] == "ALLOW"
    assert execution.execution_id == (
        f"exe_{sha256_hex(canonical_json_bytes(['action_001', 'worker-unit']))[:20]}"
    )

    request_key = f"raw/{ASSESSMENT_ID}/action_001/{sha256_hex(request_bytes)[:16]}/request.json"
    assert response_bytes is not None
    response_key = f"raw/{ASSESSMENT_ID}/action_001/{sha256_hex(response_bytes)[:16]}/response.json"
    assert execution.request_ref == f"object://{request_key}"
    assert execution.response_ref == f"object://{response_key}"
    assert execution.evidence_refs == [evidence.evidence_id]
    redacted_key = store.puts[-1][0]
    redacted_hash = sha256_hex(store.objects[redacted_key])
    assert redacted_key == f"raw/{ASSESSMENT_ID}/action_001/{redacted_hash[:16]}/redacted.txt"
    assert set(store.objects) == {request_key, response_key, redacted_key}
    assert store.objects[request_key] == request_bytes
    assert store.objects[response_key] == response_bytes
    assert evidence.redacted_ref == f"object://{redacted_key}"
    assert [(key, content_type) for key, _, content_type in store.puts] == [
        (request_key, "application/json"),
        (response_key, "application/json"),
        (redacted_key, "text/plain; charset=utf-8"),
    ]

    assert evidence.evidence_id == (
        f"evd_{sha256_hex(canonical_json_bytes(['action_001', 'http']))[:20]}"
    )
    assert evidence.type.value == "HTTP_EXCHANGE"
    assert evidence.target.url == "http://shop.example.test:8000/api/ping"
    assert evidence.context.auth_profile == "anonymous"
    assert evidence.integrity.request_hash == sha256_hex(request_bytes)
    assert evidence.integrity.response_hash == sha256_hex(response_bytes)
    assert evidence.artifacts.request_ref == f"object://{request_key}"
    assert evidence.artifacts.response_ref == f"object://{response_key}"
    assert result["decision"]["decision"] == "ALLOW"
    assert len(transport.requests) == 1


def test_a_repeated_action_with_another_answer_keeps_both_previews(tmp_path: Path) -> None:
    store = LocalContentObjectStore(tmp_path / "objects")
    previews = []
    for body in (b"first answer", b"second answer"):
        response, _, _ = _response_payload(body=body)
        proxy, _ = _proxy_client(response)
        evidence = Evidence.model_validate(_worker(proxy, store).execute(_intent())["evidence"])
        assert evidence.redacted_ref is not None
        previews.append(asyncio.run(store.get(evidence.redacted_ref.removeprefix("object://"))))
    assert previews[0] != previews[1]
    assert base64.b64encode(b"first answer") in previews[0]
    assert base64.b64encode(b"second answer") in previews[1]


def test_denied_forward_stores_request_only_and_blocks_execution() -> None:
    response, request_bytes, response_bytes = _response_payload(
        decision=Decision.DENY,
        status=None,
        error_code=ErrorCode.SCOPE_VIOLATION.value,
        with_response=False,
    )
    assert response_bytes is None
    proxy, _ = _proxy_client(response)
    store = InMemoryObjectStore()
    result = _worker(proxy, store).execute(_intent())

    execution = ExecutionResult.model_validate(result["execution"])
    assert result["evidence"] is None
    assert execution.status is ExecutionStatus.BLOCKED
    assert execution.error_code is ErrorCode.SCOPE_VIOLATION
    assert execution.evidence_refs == []
    assert execution.response_ref is None
    assert execution.http_status is None
    assert list(store.objects) == [
        f"raw/{ASSESSMENT_ID}/action_001/{sha256_hex(request_bytes)[:16]}/request.json"
    ]


def test_worker_refuses_to_reference_bytes_the_store_did_not_confirm() -> None:
    class WrongDigestStore(InMemoryObjectStore):
        async def put(self, key: str, data: bytes, content_type: str) -> StoredObject:
            stored = await super().put(key, data, content_type)
            return StoredObject(
                object_ref=stored.object_ref,
                sha256="0" * 64,
                size_bytes=stored.size_bytes,
                content_type=content_type,
            )

    proxy, _ = _proxy_client(_response_payload()[0])
    worker = Worker(proxy, WrongDigestStore(), _settings(), clock=UNIT_TEST_NOW)
    with pytest.raises(RuntimeError, match="different digest"):
        worker._store("raw/asmt_001/action_001/deadbeef/request.json", b"{}", "application/json")


def test_unknown_proxy_error_code_falls_back_to_worker_failure() -> None:
    assert Worker._error_code("NOT_A_REAL_CODE") is ErrorCode.WORKER_FAILURE
    assert Worker._error_code(None) is ErrorCode.WORKER_FAILURE
    assert Worker._error_code("NETWORK_FAILURE") is ErrorCode.NETWORK_FAILURE


def test_worker_app_requires_token_and_validates_intent() -> None:
    response, _, _ = _response_payload()
    proxy, transport = _proxy_client(response)
    store = InMemoryObjectStore()
    app = create_worker_app(
        _settings(), proxy=proxy, object_store=store, secrets=InMemorySecretStore()
    )
    payload: dict[str, Any] = {"intent": _intent().model_dump(mode="json")}

    with TestClient(app) as client:
        assert client.get("/health").json() == {"status": "ok", "service": "kairos-worker"}
        assert client.post("/execute", json=payload).status_code == 401
        not_ascii = {"X-Kairos-Worker-Token": "\u00fcnit-token".encode("latin-1")}
        assert client.post("/execute", json=payload, headers=not_ascii).status_code == 401
        assert (
            client.post(
                "/execute",
                json=payload,
                headers={"X-Kairos-Worker-Token": "wrong"},
            ).status_code
            == 401
        )
        invalid = client.post(
            "/execute",
            json={"intent": {"action_id": 42}},
            headers={"X-Kairos-Worker-Token": "unit-token"},
        )
        assert invalid.status_code == 422
        accepted = client.post(
            "/execute",
            json=payload,
            headers={"X-Kairos-Worker-Token": "unit-token"},
        )
        assert accepted.status_code == 200
        assert accepted.json()["execution"]["status"] == "SUCCEEDED"
    assert len(transport.requests) == 1
    assert len(store.puts) == 3


def test_proxy_host_uses_its_own_environment_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KAIROS_WORKER_HOST", "10.0.0.1")
    monkeypatch.setenv("KAIROS_PROXY_HOST", "10.0.0.2")
    settings = WorkerSettings.from_env()
    assert settings.host == "10.0.0.1"
    assert settings.proxy_host == "10.0.0.2"


def test_proxy_host_falls_back_to_worker_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KAIROS_PROXY_HOST", raising=False)
    monkeypatch.setenv("KAIROS_WORKER_HOST", "10.0.0.1")
    assert WorkerSettings.from_env().proxy_host == "10.0.0.1"


def test_worker_preflight_exposes_exactly_one_report_wrapper() -> None:
    """Regression: the runner validates response['report'] as a PreflightReport."""
    report = PreflightReport(
        assessment_id=ASSESSMENT_ID,
        passed=True,
        checks=[PreflightCheck(name="scope", passed=True, detail="within scope")],
        checked_at=UNIT_TEST_NOW,
    )
    transport = RecordingTransport(
        content=json.dumps({"report": report.model_dump(mode="json")}).encode("utf-8")
    )
    proxy = ProxyClient(PROXY_URL, "unit-token", transport=transport)
    app = create_worker_app(
        _settings(),
        proxy=proxy,
        object_store=InMemoryObjectStore(),
        secrets=InMemorySecretStore(),
    )

    with TestClient(app) as client:
        response = client.post(
            "/preflight",
            json={"assessment_id": ASSESSMENT_ID, "origin": ORIGIN},
            headers={"X-Kairos-Worker-Token": "unit-token"},
        )

    assert response.status_code == 200
    assert PreflightReport.model_validate(response.json()["report"]) == report


@pytest.mark.parametrize(
    ("error_code", "incomplete"),
    [(ErrorCode.TARGET_UNAVAILABLE, True), (ErrorCode.SCOPE_VIOLATION, False)],
)
def test_a_page_whose_script_could_not_be_fetched_is_not_complete(
    monkeypatch: pytest.MonkeyPatch, error_code: ErrorCode, incomplete: bool
) -> None:
    def browse(_browser: str, url: str, first: Any, fetch: Any, *, deadline: float) -> Visit:
        assert fetch("/app.js") is None
        return Visit(url, fetch, deadline, {"/": first})

    monkeypatch.setattr("workers.control.browse", browse)
    refused, _, _ = _response_payload(status=None, error_code=error_code.value)
    page, _, _ = _response_payload()
    page = page.model_copy(update={"body_b64": base64.b64encode(b"<script>").decode()})
    settings = replace(_settings(), browser_url="ws://browser.invalid:3000/")
    worker = Worker(_proxy_client(refused)[0], InMemoryObjectStore(), settings)
    captured, stopped_early = worker._browse(_intent(), page, {}, None, 0.0)
    assert captured is not None
    assert stopped_early is incomplete
