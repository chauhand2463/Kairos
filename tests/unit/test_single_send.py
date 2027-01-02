"""A form action reaches the target once, whatever happens to its answer (ADR 022).
A target that says "slow down" is left alone for as long as it asks.

The runner, worker, proxy and control-plane API are the real ones; only the
target and the database are replaced.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from api.deps import get_settings, get_uow_factory
from api.errors import install_error_handlers
from api.routers.proxy import router
from api.settings import Settings
from fastapi import FastAPI
from fastapi.testclient import TestClient
from orchestrator.runner import (
    DEFAULT_CLAIM_LEASE_GRACE_SECONDS,
    MAX_HOLD_SECONDS,
    Phase1Runner,
)
from orchestrator.settings import RunnerSettings
from orchestrator.worker_client import WorkerUnavailable

from contracts.action import ActionIntent, Target
from contracts.assessment import EngagementRules
from contracts.enums import (
    ActionType,
    AssessmentState,
    EngagementType,
    ErrorCode,
    RiskLevel,
    ScanProfile,
    TaskStatus,
)
from tests.fixtures.samples import REAL_WORLD_PROOF, sample_engagement_rules
from tests.unit.phase1_fakes import (
    UNIT_TEST_NOW,
    FakeUnitOfWorkFactory,
    InMemoryObjectStore,
    InMemoryWorkflowStore,
    RecordingTransport,
)
from workers.control import ProxyClient, Worker
from workers.egress_proxy import EgressProxy, _slow_down_seconds
from workers.models import ForwardRequest, ForwardResponse
from workers.settings import WorkerSettings

ASSESSMENT_ID = "asmt_001"
TOKEN = "unit-token"
PROXY_TOKEN = "proxy-unit-token"


def _rules(max_requests: int = 10) -> EngagementRules:
    base = sample_engagement_rules()
    constraints = base.constraints.model_copy(
        update={"state_modification": True, "max_total_requests": max_requests}
    )
    return base.model_copy(
        update=REAL_WORLD_PROOF
        | {
            "engagement_type": EngagementType.REAL_WORLD,
            "constraints": constraints,
            "scan_profile": ScanProfile.WEAPONIZED,
            "allow_weaponized": True,
        }
    )


def _form(action_id: str = "act_form_1") -> ActionIntent:
    return ActionIntent(
        action_id=action_id,
        assessment_id=ASSESSMENT_ID,
        task_id=f"tsk_{action_id}",
        action_type=ActionType.HTTP_REQUEST,
        target=Target(origin="https://shop.example.test:443", path="/api/orders", method="POST"),
        auth_profile="anonymous",
        risk_level=RiskLevel.STATE_CHANGING,
        purpose="submit a form",
        expected_evidence=["http_exchange"],
        body_values={"note": "canary"},
    )


@pytest.fixture
def store() -> InMemoryWorkflowStore:
    return InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=_rules())


@pytest.fixture
def api(store: InMemoryWorkflowStore) -> Iterator[TestClient]:
    settings = Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        api_token=TOKEN,
        proxy_api_token=PROXY_TOKEN,
        token_file=Path("unused-token"),
        vault_path=Path("unused-vault"),
        vault_key_path=Path("unused-key"),
        object_root=Path("unused-objects"),
        worker_url="http://127.0.0.1:9",
        worker_token=None,
    )
    factory = FakeUnitOfWorkFactory(store)
    app = FastAPI()
    app.state.settings = settings
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_uow_factory] = lambda: factory
    install_error_handlers(app)
    app.include_router(router)
    with TestClient(app) as client:
        yield client


def _proxy(
    api: TestClient, store: InMemoryWorkflowStore, target: httpx.BaseTransport
) -> EgressProxy:
    return EgressProxy(
        WorkerSettings(
            api_url="http://testserver",
            api_token=TOKEN,
            proxy_api_token=PROXY_TOKEN,
            worker_token=None,
            token_signing_key=None,
            control_plane_deny_list=[],
            proxy_url="http://proxy.invalid:8118",
            object_root=Path("unused-objects"),
        ),
        resolver=lambda host, port: ["93.184.216.34"],
        transport=target,
        clock=lambda: UNIT_TEST_NOW,
        api_client=api,
    )


class _WorkerClient:
    """Calls the real worker, and loses its answer the first ``lost`` times."""

    def __init__(self, proxy: EgressProxy, *, lost: int = 0, unreachable: int = 0) -> None:
        class _Direct(ProxyClient):
            def forward(
                self, payload: dict[str, Any], *, proxy_token: str | None = None
            ) -> ForwardResponse:
                return proxy.forward(ForwardRequest.model_validate(payload))

        settings = cast("WorkerSettings", proxy._settings)
        self._worker = Worker(
            _Direct("http://proxy.invalid", None),
            cast("Any", InMemoryObjectStore()),
            settings,
            clock=UNIT_TEST_NOW,
        )
        self.lost = lost
        self.unreachable = unreachable

    def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
        if self.unreachable:
            self.unreachable -= 1
            raise WorkerUnavailable("worker is offline")
        answer = self._worker.execute(ActionIntent.model_validate(intent))
        if self.lost:
            self.lost -= 1
            raise WorkerUnavailable("timed out")
        return answer


class _FormRunner(Phase1Runner):
    """Plans one form action instead of a whole scan."""

    def _build_intents(self, *_args: Any, **_kwargs: Any) -> list[ActionIntent]:
        return [_form()]

    def _left_out(self, *_args: Any) -> None:
        return None


def _runner(store: InMemoryWorkflowStore, worker: _WorkerClient) -> _FormRunner:
    return _FormRunner(
        cast("Any", FakeUnitOfWorkFactory(store)),
        cast("Any", worker),
        clock=lambda: UNIT_TEST_NOW,
    )


def test_a_form_whose_answer_was_lost_is_not_sent_again(
    store: InMemoryWorkflowStore, api: TestClient
) -> None:
    target = RecordingTransport()
    runner = _runner(store, _WorkerClient(_proxy(api, store, target), lost=1))

    assert runner.run_once() == 0, "the first answer is lost after the form was sent"
    assert len(target.requests) == 1
    assert store.assessment.state is AssessmentState.EXECUTION

    assert runner.run_once() == 1
    assert len(target.requests) == 1, "the retry must not submit the form again"
    assert store.requests_used == 1, "a refused retry costs no request"
    task = store.tasks[_form().task_id]
    assert (task.status, task.error_code) == (
        TaskStatus.BLOCKED,
        ErrorCode.VALIDATION_INCONCLUSIVE,
    )
    assert store.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS
    assert "result is unknown" in (store.assessment.terminal_reason or "")
    assert runner.run_once() == 0


def test_a_form_that_never_left_is_still_sent(
    store: InMemoryWorkflowStore, api: TestClient
) -> None:
    target = RecordingTransport()
    runner = _runner(store, _WorkerClient(_proxy(api, store, target), unreachable=1))

    assert runner.run_once() == 0
    assert target.requests == []
    assert runner.run_once() == 1
    assert len(target.requests) == 1
    assert store.assessment.state is AssessmentState.COMPLETED


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (httpx.ReadTimeout("no answer"), ErrorCode.VALIDATION_INCONCLUSIVE),
        (httpx.RemoteProtocolError("closed"), ErrorCode.VALIDATION_INCONCLUSIVE),
        (httpx.ConnectError("refused"), ErrorCode.NETWORK_FAILURE),
        (httpx.ConnectTimeout("no route"), ErrorCode.NETWORK_FAILURE),
    ],
)
def test_a_timeout_is_only_inconclusive_when_the_form_may_have_arrived(
    store: InMemoryWorkflowStore, api: TestClient, error: Exception, code: ErrorCode
) -> None:
    target = RecordingTransport(error=error)
    runner = _runner(store, _WorkerClient(_proxy(api, store, target)))
    assert runner.run_once() == 1
    assert store.tasks[_form().task_id].error_code is code
    assert store.assessment.state is (
        AssessmentState.COMPLETED_WITH_LIMITATIONS
        if code is ErrorCode.VALIDATION_INCONCLUSIVE
        else AssessmentState.FAILED
    )
    assert runner.run_once() == 0
    assert len(target.requests) == 1


def _send(proxy: EgressProxy, intent: ActionIntent) -> ForwardResponse:
    return proxy.forward(
        ForwardRequest(
            assessment_id=ASSESSMENT_ID, intent=intent.model_dump(mode="json"), headers={}
        )
    )


def test_an_action_nobody_recorded_is_refused(
    store: InMemoryWorkflowStore, api: TestClient
) -> None:
    target = RecordingTransport()
    answer = _send(_proxy(api, store, target), _form("act_unknown"))
    assert answer.decision.decision.value == "DENY"
    assert "404" in answer.decision.reasons[0]
    assert target.requests == []
    assert store.requests_used == 0


def test_reading_a_page_twice_is_still_allowed(
    store: InMemoryWorkflowStore, api: TestClient
) -> None:
    target = RecordingTransport()
    proxy = _proxy(api, store, target)
    page = _form().model_copy(
        update={
            "target": Target(origin="https://shop.example.test:443", path="/api/", method="GET"),
            "risk_level": RiskLevel.PASSIVE,
        }
    )
    assert [_send(proxy, page).status for _ in range(2)] == [200, 200]
    assert store.requests_used == 2


def test_a_dripping_target_cannot_hold_a_request_open(
    store: InMemoryWorkflowStore, api: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = {"now": 0.0}
    monkeypatch.setattr("workers.egress_proxy.time.monotonic", lambda: clock["now"])

    class _Drip(httpx.SyncByteStream):
        read = 0

        def __iter__(self) -> Iterator[bytes]:
            for _ in range(1000):
                self.read += 1
                clock["now"] += 1.0
                yield b"."

    body = _Drip()

    class _Target(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=body)

    proxy = _proxy(api, store, _Target())
    page = _form().model_copy(
        update={
            "target": Target(origin="https://shop.example.test:443", path="/api/", method="GET"),
            "risk_level": RiskLevel.PASSIVE,
        }
    )
    assert _send(proxy, page).error_code == ErrorCode.NETWORK_FAILURE.value
    assert body.read <= 17


def _page(path: str) -> ActionIntent:
    return _form(f"act_{path.strip('/')}").model_copy(
        update={
            "target": Target(origin="https://shop.example.test:443", path=path, method="GET"),
            "risk_level": RiskLevel.PASSIVE,
            "body_values": {},
        }
    )


Answers = Callable[[str, float], httpx.Response]


@pytest.fixture
def scan(
    store: InMemoryWorkflowStore, api: TestClient, monkeypatch: pytest.MonkeyPatch
) -> Callable[[list[ActionIntent], Answers], list[tuple[str, float]]]:
    """Run a whole scan on a fake clock. Returns each request and the second it was sent."""

    clock = {"now": 0.0}

    def sleep(seconds: float) -> None:
        clock["now"] += seconds

    monkeypatch.setattr("workers.egress_proxy.time.monotonic", lambda: clock["now"])
    monkeypatch.setattr("workers.egress_proxy.time.sleep", sleep)
    rules = _rules(max_requests=100)
    paths = rules.target.model_copy(update={"allowed_paths": ["/"]})
    store.rules = rules.model_copy(update={"target": paths})

    def run(intents: list[ActionIntent], answers: Answers) -> list[tuple[str, float]]:
        sent: list[tuple[str, float]] = []

        class _Target(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                sent.append((request.url.path, clock["now"]))
                return answers(request.url.path, clock["now"])

        class _Plan(Phase1Runner):
            def _build_intents(self, *_args: Any, **_kwargs: Any) -> list[ActionIntent]:
                return intents

            def _left_out(self, *_args: Any) -> None:
                return None

        runner = _Plan(
            cast("Any", FakeUnitOfWorkFactory(store)),
            cast("Any", _WorkerClient(_proxy(api, store, _Target()))),
            clock=lambda: UNIT_TEST_NOW + timedelta(seconds=clock["now"]),
        )
        while store.assessment.state is AssessmentState.EXECUTION:
            assert clock["now"] < 2 * MAX_HOLD_SECONDS, "the scan never ends"
            runner.run_once()
            clock["now"] += 1
        return sent

    return run


def test_a_site_that_says_slow_down_is_left_alone_as_long_as_it_asks(
    store: InMemoryWorkflowStore, scan: Any
) -> None:
    def answers(path: str, now: float) -> httpx.Response:
        if path == "/a" and now < 60:
            return httpx.Response(429, headers={"Retry-After": "60"})
        return httpx.Response(200, text="ok")

    sent = scan([_page("/a"), _page("/b")], answers)
    assert [path for path, _ in sent] == ["/a", "/a", "/b"]
    assert sent[1][1] >= 60, "nothing may be sent before the time the site named"
    assert store.requests_used == 3, "a request that was held back costs nothing"
    assert store.assessment.state is AssessmentState.COMPLETED
    assert len(store.evidence) == 2


@pytest.mark.parametrize("other_page", [200, 429])
def test_a_site_that_never_lets_up_ends_the_scan_with_a_gap(
    store: InMemoryWorkflowStore, scan: Any, other_page: int
) -> None:
    sent = scan(
        [_page("/a"), _page("/b")],
        lambda path, _now: httpx.Response(429 if path == "/a" else other_page),
    )
    times = [now for path, now in sent if path == "/a"]
    waits = [later - first for first, later in pairwise(times)]
    assert len(waits) >= 5
    assert all(later > 1.5 * first for first, later in pairwise(waits))
    assert store.tasks[_page("/a").task_id].error_code is ErrorCode.TARGET_UNAVAILABLE
    assert len(store.evidence) == (1 if other_page == 200 else 0), "a refusal is not evidence"
    if other_page == 200:
        assert store.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS
        assert "asked Kairos to slow down, so 1 request" in (store.assessment.terminal_reason or "")
    else:
        assert store.assessment.state is AssessmentState.FAILED, "nothing was seen at all"


@pytest.mark.parametrize("problem", ["timeout", "too big"])
@pytest.mark.parametrize("other_page", [True, False])
def test_one_page_without_an_answer_does_not_spoil_the_scan(
    store: InMemoryWorkflowStore, scan: Any, problem: str, other_page: bool
) -> None:
    def answers(path: str, _now: float) -> httpx.Response:
        if path == "/b" and other_page:
            return httpx.Response(200, text="ok")
        if problem == "timeout":
            raise httpx.ReadTimeout("no answer")
        return httpx.Response(200, content=b"x" * 20_000_000)

    scan([_page("/a"), _page("/b")], answers)
    code = "NETWORK_FAILURE" if problem == "timeout" else "RESOURCE_LIMIT_EXCEEDED"
    assert store.assessment.state is (
        AssessmentState.COMPLETED_WITH_LIMITATIONS if other_page else AssessmentState.FAILED
    )
    gap = f"1 request(s) got no usable answer ({code})" if other_page else code
    assert store.assessment.terminal_reason == gap


def test_a_form_that_was_told_to_slow_down_is_not_sent_again(
    store: InMemoryWorkflowStore, scan: Any
) -> None:
    sent = scan(
        [_page("/a"), _form()], lambda path, _now: httpx.Response(429 if "api" in path else 200)
    )
    assert [path for path, _ in sent] == ["/a", "/api/orders"]
    assert store.tasks[_form().task_id].error_code is ErrorCode.TARGET_UNAVAILABLE
    assert store.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS


@pytest.mark.parametrize(
    ("status", "asked", "seconds"),
    [
        (429, None, 5),
        (429, "120", 120),
        (429, "-3", 5),
        (429, "soon", 5),
        (429, "99999999", 86_400),
        (429, "9" * 400, 5),
        (503, "30", 30),
        (503, None, None),
        (200, "30", None),
        (429, "LATER", 90),
    ],
)
def test_the_wait_is_read_from_the_answer(
    status: int, asked: str | None, seconds: float | None
) -> None:
    if asked == "LATER":
        later = UNIT_TEST_NOW + timedelta(seconds=90)
        asked = later.strftime("%a, %d %b %Y %H:%M:%S GMT")
    headers = {} if asked is None else {"Retry-After": asked}
    found = _slow_down_seconds(status, headers, UNIT_TEST_NOW)
    assert found == (None if seconds is None else pytest.approx(seconds, abs=1))


def test_each_caller_waits_longer_than_the_one_it_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KAIROS_PROXY_TIMEOUT", "KAIROS_RUNNER_WORKER_TIMEOUT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AIHACKER_DATABASE_URL", "postgresql+psycopg://u:p@localhost/db")
    worker = WorkerSettings.from_env()
    lease = _form().timeout_seconds + DEFAULT_CLAIM_LEASE_GRACE_SECONDS
    assert (
        worker.timeout_seconds
        < worker.proxy_answer_seconds
        < RunnerSettings.from_env().worker_timeout_seconds
        < lease
    )
