"""Control-plane worker client tests using a replaying httpx transport."""

from __future__ import annotations

import json

import httpx
import pytest
from orchestrator.worker_client import WORKER_AUTH_HEADER, WorkerClient, WorkerUnavailable

from tests.unit.phase1_fakes import RecordingTransport


def _client(transport: RecordingTransport, *, token: str | None = "unit-token") -> WorkerClient:
    return WorkerClient("http://worker.invalid:8120/", token=token, transport=transport)


def test_health_sends_authenticated_get_and_returns_object() -> None:
    transport = RecordingTransport(content=b'{"status":"ok","service":"kairos-worker"}')
    assert _client(transport).health() == {"status": "ok", "service": "kairos-worker"}

    assert len(transport.requests) == 1
    request = transport.requests[0]
    assert request.method == "GET"
    assert str(request.url) == "http://worker.invalid:8120/health"
    assert request.headers[WORKER_AUTH_HEADER] == "unit-token"


def test_preflight_and_execute_post_expected_json_bodies() -> None:
    transport = RecordingTransport(content=b'{"report":{"passed":true}}')
    client = _client(transport, token=None)

    assert client.preflight(assessment_id="asmt_001", origin="http://shop.test:8000") == {
        "report": {"passed": True}
    }
    assert client.execute(intent={"action_id": "action_001"}) == {"report": {"passed": True}}

    assert [request.method for request in transport.requests] == ["POST", "POST"]
    assert [str(request.url) for request in transport.requests] == [
        "http://worker.invalid:8120/preflight",
        "http://worker.invalid:8120/execute",
    ]
    assert [json.loads(request.content) for request in transport.requests] == [
        {"assessment_id": "asmt_001", "origin": "http://shop.test:8000", "proxy_token": None},
        {"intent": {"action_id": "action_001"}, "proxy_token": None},
    ]


def test_signing_key_mints_verifiable_per_request_proxy_tokens() -> None:
    from workers.token import verify_token

    transport = RecordingTransport(content=b'{"report":{"passed":true}}')
    client = WorkerClient(
        "http://worker.invalid:8120/",
        token=None,
        transport=transport,
        signing_key="unit-signing-key",
    )
    client.execute(
        intent={"assessment_id": "asmt_001", "target": {"origin": "https://t.example:443"}}
    )

    payload = json.loads(transport.requests[0].content)
    claims = verify_token(signing_key="unit-signing-key", token=payload["proxy_token"])
    assert claims["job_id"] == "asmt_001"
    assert claims["scope"] == "https://t.example:443"

    client.preflight(assessment_id="asmt_002", origin="http://shop.test:8000")
    preflight_payload = json.loads(transport.requests[1].content)
    claims = verify_token(signing_key="unit-signing-key", token=preflight_payload["proxy_token"])
    assert claims["scope"] == "http://shop.test:8000"
    assert all(request.headers[WORKER_AUTH_HEADER] == "" for request in transport.requests)


@pytest.mark.parametrize("status_code", [400, 401, 404, 500, 503])
def test_unexpected_status_maps_to_worker_unavailable(status_code: int) -> None:
    transport = RecordingTransport(status_code=status_code, content=b"{}")
    with pytest.raises(WorkerUnavailable) as exc_info:
        _client(transport).health()
    assert f"worker returned {status_code} for GET /health" in str(exc_info.value)
    assert len(transport.requests) == 1


def test_transport_failure_maps_to_worker_unavailable() -> None:
    transport = RecordingTransport(error=httpx.ConnectError("offline"))
    with pytest.raises(WorkerUnavailable, match="offline") as exc_info:
        _client(transport).health()
    assert isinstance(exc_info.value.__cause__, httpx.ConnectError)


def test_non_object_response_is_rejected() -> None:
    transport = RecordingTransport(content=b'[{"status":"ok"}]')
    with pytest.raises(WorkerUnavailable, match="non-object response"):
        _client(transport).health()


def test_the_client_waits_longer_for_a_task_that_takes_longer() -> None:
    transport = RecordingTransport(content=b"{}")
    client = _client(transport)
    client.execute(intent={"timeout_seconds": 15})
    client.execute(intent={"timeout_seconds": 60})
    waits = [request.extensions["timeout"]["read"] for request in transport.requests]
    assert waits == [40.0, 85.0]
