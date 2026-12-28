"""A form action reaches the target once, whatever happens to its answer (ADR 022).

The runner, worker, proxy and control-plane API are the real ones; only the
target and the database are replaced.
"""

from __future__ import annotations

from collections.abc import Iterator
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
from orchestrator.runner import DEFAULT_CLAIM_LEASE_GRACE_SECONDS, Phase1Runner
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
from workers.egress_proxy import EgressProxy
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
