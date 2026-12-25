"""Gateway control plane on PostgreSQL, and the real gateway binary against it.

The end-to-end tests need ``KAIROS_GATEWAY_BINARY``, the path of a gateway built
with ``cargo build`` in ``workers/tool-gateway``. They contact only servers that
the test itself starts on this machine.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import socketserver
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import uvicorn
from api.app import create_app
from api.services.gateway_service import GatewayService, GrantRejected
from api.services.tool_run_service import ToolRunService
from api.settings import Settings
from evidence.object_store import LocalContentObjectStore
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from aihacker_database import UnitOfWorkFactory, make_session_factory
from contracts.assessment import (
    Assessment,
    AuthorizationGrant,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import (
    AssessmentState,
    Decision,
    EvidenceType,
    GatewayOutcome,
    RiskLevel,
    TaskStatus,
)
from contracts.gateway import (
    GatewayDnsQuery,
    GatewayQuestion,
    GatewayResult,
    GatewayWebRequest,
)
from contracts.task import Task
from tests.fixtures.samples import REAL_WORLD_PROOF

pytestmark = pytest.mark.integration

GATEWAY_TOKEN = "gateway-token-for-tests"
RUNNER_TOKEN = "runner-token-for-tests"
PUBLIC = "93.184.216.34"


def _create(
    factory: UnitOfWorkFactory,
    *,
    origins: list[str] | None = None,
    private_cidrs: list[str] | None = None,
    state: AssessmentState = AssessmentState.EXECUTION,
    **constraints: object,
) -> None:
    now = datetime.now(UTC)
    limits = {
        "allowed_categories": ["recon"],
        "max_requests_per_second": 1000.0,
        "max_total_requests": 1000,
    } | constraints
    rules = EngagementRules(
        engagement_id="eng_1",
        target=EngagementTarget(
            origins=origins or ["https://app.example.test:443"],
            allowed_paths=["/"],
            excluded_paths=["/admin"],
        ),
        authorization=AuthorizationGrant(
            approved=True, approved_by="owner", expires_at=now + timedelta(hours=1)
        ),
        constraints=EngagementConstraints.model_validate(limits),
        allow_private_ranges=bool(private_cidrs),
        allowed_private_cidrs=private_cidrs or [],
        discovery=DiscoveryScope(root_domains=["example.test"]),
        **REAL_WORLD_PROOF,
    )
    with factory() as unit:
        unit.assessments.create(
            Assessment(
                assessment_id="asmt_1",
                name="gateway",
                state=state,
                engagement_id="eng_1",
                created_at=now,
                updated_at=now,
            ),
            rules,
        )
        unit.tasks.create(
            Task(
                task_id="task_1",
                assessment_id="asmt_1",
                status=TaskStatus.QUEUED,
                objective="recon",
                auth_profile_id="anonymous",
                risk_level=RiskLevel.PASSIVE,
                expected_evidence=[EvidenceType.TOOL_OUTPUT],
                created_at=now,
                updated_at=now,
            )
        )


@pytest.fixture
def factory(migrated_engine: Engine) -> UnitOfWorkFactory:
    return UnitOfWorkFactory(make_session_factory(migrated_engine))


def _web(path: str = "/", *, host: str = "app.example.test", ips: list[str]) -> GatewayQuestion:
    return GatewayQuestion(
        web=GatewayWebRequest(
            method="GET", scheme="https", host=host, port=443, path=path, resolved_ips=ips
        )
    )


def _audit(factory: UnitOfWorkFactory) -> list[tuple[str, str | None, str]]:
    with factory() as unit:
        assert unit.audit.verify()[0], "the audit chain must stay valid"
        return [
            (event.event_type, event.decision, event.action)
            for event in unit.audit.list(assessment_id="asmt_1", limit=1000)
        ]


def test_decisions_are_counted_and_audited(factory: UnitOfWorkFactory) -> None:
    _create(factory)
    service = GatewayService(factory)
    grant = service.issue_grant("asmt_1", "task_1", "httpx")
    assert grant.token not in repr(grant)
    assert service.session(grant.token).max_concurrent_requests == 5

    lookup = service.decide(grant.token, _web(ips=[]))
    allowed = service.decide(grant.token, _web(ips=[PUBLIC]))
    denied = service.decide(grant.token, _web("/admin", ips=[PUBLIC]))
    assert [item.decision for item in (lookup, allowed, denied)] == [
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.DENY,
    ]
    service.record(
        grant.token,
        GatewayResult(
            decision_id=allowed.decision_id, outcome=GatewayOutcome.COMPLETED, duration_ms=3
        ),
    )
    with factory() as unit:
        row = unit.assessments.get("asmt_1")
        assert row is not None
        assert row.requests_used == 1, "only the allowed connection uses the budget"
    assert _audit(factory) == [
        ("POLICY_DECISION", "ALLOW", "tool_grant"),
        ("POLICY_DECISION", "ALLOW", "tool_egress"),
        ("POLICY_DECISION", "DENY", "tool_egress"),
        ("GATEWAY_RESULT", None, "tool_egress"),
    ]


def test_a_refused_grant_is_audited(factory: UnitOfWorkFactory) -> None:
    _create(factory)
    with pytest.raises(GrantRejected, match="not approved"):
        GatewayService(factory).issue_grant("asmt_1", "task_1", "nmap")
    assert _audit(factory) == [("POLICY_DECISION", "DENY", "tool_grant")]


def test_a_grant_ends_when_revoked_or_expired(factory: UnitOfWorkFactory) -> None:
    _create(factory)
    service = GatewayService(factory)
    revoked = service.issue_grant("asmt_1", "task_1", "httpx")
    service.revoke_grant(revoked.grant_id)
    expired = service.issue_grant("asmt_1", "task_1", "httpx", ttl_seconds=60)
    later = GatewayService(factory, clock=lambda: datetime.now(UTC) + timedelta(seconds=61))
    for holder, token in ((service, revoked.token), (later, expired.token), (service, "x" * 40)):
        with pytest.raises(GrantRejected):
            holder.session(token)
        with pytest.raises(GrantRejected):
            holder.decide(token, _web(ips=[PUBLIC]))
    # A result that arrives late is still evidence.
    result = GatewayResult(decision_id="dec_1", outcome=GatewayOutcome.COMPLETED, duration_ms=1)
    service.record(revoked.token, result)


@pytest.mark.parametrize("change", ["pause", "cancel"])
def test_stopping_the_assessment_stops_the_tool(factory: UnitOfWorkFactory, change: str) -> None:
    _create(factory)
    service = GatewayService(factory)
    grant = service.issue_grant("asmt_1", "task_1", "dnsx")
    question = GatewayQuestion(dns=GatewayDnsQuery(name="example.test", record_type="A"))
    assert service.decide(grant.token, question).decision is Decision.ALLOW
    with factory() as unit:
        if change == "pause":
            unit.assessments.set_paused("asmt_1", True)
        else:
            unit.assessments.transition(
                "asmt_1",
                expected=[AssessmentState.EXECUTION],
                new_state=AssessmentState.CANCELLED,
                terminal_reason="stopped",
            )
    assert service.decide(grant.token, question).decision is Decision.DENY
    with pytest.raises(GrantRejected, match="not active"):
        service.issue_grant("asmt_1", "task_1", "dnsx")


def test_a_tool_cannot_run_before_the_assessment_starts(factory: UnitOfWorkFactory) -> None:
    _create(factory, state=AssessmentState.AUTHORIZED)
    with pytest.raises(GrantRejected, match="not active"):
        GatewayService(factory).issue_grant("asmt_1", "task_1", "httpx")


def test_the_request_budget_is_a_hard_limit(factory: UnitOfWorkFactory) -> None:
    _create(factory, max_total_requests=2)
    service = GatewayService(factory)
    grant = service.issue_grant("asmt_1", "task_1", "httpx")
    verdicts = [service.decide(grant.token, _web(ips=[PUBLIC])) for _ in range(3)]
    assert [item.decision for item in verdicts] == [Decision.ALLOW, Decision.ALLOW, Decision.DENY]
    assert "budget" in verdicts[2].reasons[0]


def test_requests_queue_behind_the_rate_limit(factory: UnitOfWorkFactory) -> None:
    _create(factory, max_requests_per_second=0.1)
    service = GatewayService(factory)
    grant = service.issue_grant("asmt_1", "task_1", "httpx")
    verdicts = [service.decide(grant.token, _web(ips=[PUBLIC])) for _ in range(4)]
    waits = [verdict.wait_ms for verdict in verdicts]
    assert waits[0] == 0
    assert 8_000 < waits[1] <= 10_000
    assert 17_000 < waits[2] <= 20_000
    assert verdicts[3].decision is Decision.DENY
    assert "queue is full" in verdicts[3].reasons[0]


def _settings(engine: Engine, path: Path) -> Settings:
    return Settings(
        database_url=str(engine.url),
        api_token="api-token",
        token_file=path / "api-token",
        vault_path=path / "vault.bin",
        vault_key_path=path / "vault.key",
        object_root=path / "objects",
        worker_url="http://127.0.0.1:9",
        worker_token=None,
        rate_limit_per_minute=1,
        rate_limit_burst=1,
        gateway_token=GATEWAY_TOKEN,
        runner_token=RUNNER_TOKEN,
    )


def test_the_endpoints_need_the_gateway_credential(
    migrated_engine: Engine, factory: UnitOfWorkFactory, tmp_path: Path
) -> None:
    _create(factory)
    service = GatewayService(factory)
    grant = service.issue_grant("asmt_1", "task_1", "httpx")
    app = create_app(_settings(migrated_engine, tmp_path))
    app.state.gateway_service = service
    client = TestClient(app)
    headers = {"X-Kairos-Gateway-Token": GATEWAY_TOKEN, "X-Kairos-Tool-Grant": grant.token}
    # More calls than the API's own per-client limit of one.
    for _ in range(3):
        assert client.get("/gateway/session", headers=headers).status_code == 200
    unknown = headers | {"X-Kairos-Tool-Grant": "y" * 40}
    assert client.get("/gateway/session", headers=unknown).status_code == 403
    wrong = headers | {"X-Kairos-Gateway-Token": "api-token"}
    assert client.get("/gateway/session", headers=wrong).status_code == 401
    assert client.get("/gateway/session", headers=wrong).status_code == 429


# --- end to end ----------------------------------------------------------------


def _own_address() -> str:
    """A non-loopback address of this machine; connecting UDP sends nothing."""

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        return str(probe.getsockname()[0])


@dataclass
class _Stack:
    gateway_port: int
    target_port: int
    service: GatewayService
    factory: UnitOfWorkFactory
    runs: ToolRunService
    objects: LocalContentObjectStore
    paths: list[str] = field(default_factory=list)
    lookups: list[str] = field(default_factory=list)

    def call(self, method: str, url: str, **headers: str) -> tuple[int, bytes]:
        connection = HTTPConnection("127.0.0.1", self.gateway_port, timeout=15)
        try:
            connection.request(method, url, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def session(self, method: str, token: str) -> dict[str, object]:
        status, body = self.call(method, "/session", **{"X-Kairos-Tool-Grant": token})
        assert status == 200, body
        return dict(json.loads(body))

    def fetch(self, token: str, host: str, path: str) -> tuple[int, bytes]:
        credentials = base64.b64encode(f"run:{token}".encode()).decode()
        return self.call(
            "GET",
            f"http://{host}:{self.target_port}{path}",
            **{"Proxy-Authorization": f"Basic {credentials}"},
        )


def _dns_answer(query: bytes, address: str) -> bytes:
    is_a = query[-4:-2] == b"\x00\x01"
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(address)
    header = query[:2] + b"\x81\x80\x00\x01" + (b"\x00\x01" if is_a else b"\x00\x00")
    return header + b"\x00\x00\x00\x00" + query[12:] + (answer if is_a else b"")


def _dns_name(query: bytes) -> str:
    labels, offset = [], 12
    while query[offset]:
        labels.append(query[offset + 1 : offset + 1 + query[offset]].decode())
        offset += 1 + query[offset]
    return ".".join(labels)


def _wait_for(ready: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 20
    while not ready():
        assert time.monotonic() < deadline, "the stack did not start"
        time.sleep(0.05)


@pytest.fixture
def stack(migrated_engine: Engine, factory: UnitOfWorkFactory, tmp_path: Path) -> Iterator[_Stack]:
    binary = os.environ.get("KAIROS_GATEWAY_BINARY")
    if not binary:
        pytest.skip("KAIROS_GATEWAY_BINARY is not set")
    address = _own_address()
    paths: list[str] = []
    lookups: list[str] = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"hello")

        def log_message(self, format: str, *args: object) -> None:
            pass

    class Resolver(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            query, reply = self.request
            lookups.append(_dns_name(query))
            reply.sendto(_dns_answer(query, address), self.client_address)

    target = ThreadingHTTPServer((address, 0), Target)
    resolver = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Resolver)
    service = GatewayService(factory)
    app = create_app(_settings(migrated_engine, tmp_path))
    app.state.gateway_service = service
    objects = LocalContentObjectStore(tmp_path / "objects")
    runs = ToolRunService(factory, service, objects)
    app.state.tool_run_service = runs
    api = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="off"))
    for run in (target.serve_forever, resolver.serve_forever, api.run):
        threading.Thread(target=run, daemon=True).start()
    _wait_for(lambda: api.started)
    api_port = api.servers[0].sockets[0].getsockname()[1]
    with socket.create_server(("127.0.0.1", 0)) as free:
        gateway_port = free.getsockname()[1]
    gateway = subprocess.Popen(  # noqa: S603 - the binary under test
        [binary],
        env={
            "KAIROS_GATEWAY_LISTEN": f"127.0.0.1:{gateway_port}",
            "KAIROS_GATEWAY_CONTROL_URL": f"http://127.0.0.1:{api_port}",
            "KAIROS_GATEWAY_TOKEN": GATEWAY_TOKEN,
            "KAIROS_GATEWAY_DNS_UPSTREAM": f"127.0.0.1:{resolver.server_address[1]}",
        },
    )
    built = _Stack(
        gateway_port, target.server_port, service, factory, runs, objects, paths, lookups
    )

    def healthy() -> bool:
        assert gateway.poll() is None, "the gateway exited"
        try:
            return built.call("GET", "/health")[0] == 200
        except OSError:
            return False

    try:
        _wait_for(healthy)
        port = target.server_port
        _create(
            factory,
            origins=[f"http://app.example.test:{port}"],
            private_cidrs=[f"{address}/32"],
        )
        yield built
    finally:
        gateway.terminate()
        gateway.wait(timeout=10)
        api.should_exit = True
        target.shutdown()
        resolver.shutdown()
        target.server_close()
        resolver.server_close()


def test_a_web_tool_reaches_only_what_policy_allows(stack: _Stack) -> None:
    grant = stack.service.issue_grant("asmt_1", "task_1", "httpx")
    stack.session("POST", grant.token)
    assert stack.fetch(grant.token, "app.example.test", "/login") == (200, b"hello")
    for host, path in [
        ("app.example.test", "/admin"),
        ("app.example.test", "/%61dmin"),
        ("other.example.test", "/"),
        ("127.0.0.1", "/"),
    ]:
        with pytest.raises((HTTPException, ConnectionError)):
            stack.fetch(grant.token, host, path)
    assert stack.paths == ["/login"]
    assert set(stack.lookups) == {"app.example.test"}, "denied hosts are never looked up"

    report = stack.session("DELETE", grant.token)
    assert (report["completed"], report["denied"], report["complete"]) == (1, 4, False)
    events = _audit(stack.factory)
    assert events.count(("POLICY_DECISION", "DENY", "tool_egress")) == 4
    assert events.count(("GATEWAY_RESULT", None, "tool_egress")) == 1


def test_a_dns_tool_resolves_only_the_discovery_scope(stack: _Stack) -> None:
    grant = stack.service.issue_grant("asmt_1", "task_1", "dnsx")
    port = stack.session("POST", grant.token)["dns_port"]

    def ask(name: str) -> int:
        labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
        query = b"\x12\x34\x01\x00\x00\x01" + b"\x00" * 6 + labels + b"\x00\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(10)
            client.sendto(query, ("127.0.0.1", port))
            answer = client.recv(1024)
        assert answer[:2] == b"\x12\x34"
        return answer[3] & 0x0F

    assert ask("new.example.test") == 0
    assert ask("other.test") == 5
    assert stack.lookups == ["new.example.test"]
    report = stack.session("DELETE", grant.token)
    assert (report["completed"], report["denied"]) == (1, 1)


def test_a_grant_that_was_revoked_stops_working_at_once(stack: _Stack) -> None:
    grant = stack.service.issue_grant("asmt_1", "task_1", "httpx")
    stack.session("POST", grant.token)
    stack.service.revoke_grant(grant.grant_id)
    with pytest.raises((HTTPException, ConnectionError)):
        stack.fetch(grant.token, "app.example.test", "/")
    assert (stack.paths, stack.lookups) == ([], [])
