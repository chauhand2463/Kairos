"""PostgreSQL integration tests for Phase1Runner durability and concurrency."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from orchestrator.runner import (
    DEFAULT_CLAIM_LEASE_GRACE_SECONDS,
    Phase1Runner,
    build_intents,
    deterministic_id,
)
from orchestrator.worker_client import WorkerUnavailable
from sqlalchemy import Engine

from aihacker_database import UnitOfWorkFactory, make_session_factory
from contracts.action import ActionIntent
from contracts.assessment import Assessment
from contracts.enums import (
    AssessmentState,
    Decision,
    ErrorCode,
    EvidenceType,
    ExecutionStatus,
    TaskStatus,
)
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.policy import PolicyDecision
from tests.fixtures.samples import sample_engagement_rules

pytestmark = pytest.mark.integration

ASSESSMENT_ID = "asmt_pg_runner_001"


def _seed_assessment(
    factory: UnitOfWorkFactory,
    *,
    assessment_id: str = ASSESSMENT_ID,
    state: AssessmentState = AssessmentState.EXECUTION,
) -> tuple[ActionIntent, datetime]:
    now = datetime.now(UTC)
    rules = sample_engagement_rules()
    target = rules.target.model_copy(update={"allowed_paths": ["/api/"]})
    rules = rules.model_copy(update={"target": target})
    intent = build_intents(assessment_id, rules)[0]
    with factory() as unit:
        unit.assessments.create(
            Assessment(
                assessment_id=assessment_id,
                name="PostgreSQL runner concurrency test",
                state=state,
                engagement_id="eng_pg_runner",
                created_at=now,
                updated_at=now,
            ),
            rules,
        )
    return intent, now


def _worker_response(intent: ActionIntent, now: datetime) -> dict[str, Any]:
    evidence = Evidence(
        evidence_id=deterministic_id("evd", intent.action_id, "http"),
        assessment_id=intent.assessment_id,
        task_id=intent.task_id,
        type=EvidenceType.HTTP_EXCHANGE,
        target={
            "url": f"{intent.target.origin}{intent.target.path}",
            "method": intent.target.method,
        },
        context={"auth_profile": intent.auth_profile},
        artifacts={
            "request_ref": "object://raw/pg/request.json",
            "response_ref": "object://raw/pg/response.json",
        },
        integrity={"request_hash": "a" * 64, "response_hash": "b" * 64},
        observed_at=now,
    )
    execution = ExecutionResult(
        execution_id=deterministic_id("exe", intent.action_id, "worker-pg"),
        action_id=intent.action_id,
        assessment_id=intent.assessment_id,
        task_id=intent.task_id,
        status=ExecutionStatus.SUCCEEDED,
        error_code=None,
        started_at=now,
        finished_at=now,
        http_status=200,
        request_ref="object://raw/pg/request.json",
        response_ref="object://raw/pg/response.json",
        evidence_refs=[evidence.evidence_id],
        worker_id="worker-pg",
        metadata={"decision": "ALLOW"},
    )
    decision = PolicyDecision(
        decision_id=deterministic_id("dec", intent.action_id),
        intent_id=intent.action_id,
        assessment_id=intent.assessment_id,
        decision=Decision.ALLOW,
        reasons=["WITHIN_SCOPE: verified"],
        policy_version="policy-1.0.0",
        decided_at=now,
    )
    return {
        "execution": execution.model_dump(mode="json"),
        "evidence": evidence.model_dump(mode="json"),
        "decision": decision.model_dump(mode="json"),
    }


def test_postgres_concurrent_advancement_dispatches_once(migrated_engine: Engine) -> None:
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    intent, now = _seed_assessment(factory, assessment_id="asmt_pg_concurrent")
    entered = threading.Event()
    release = threading.Event()
    calls: list[str] = []
    calls_lock = threading.Lock()

    class BlockingWorker:
        def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
            raise AssertionError("not expected")

        def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
            raise AssertionError("not expected")

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            with calls_lock:
                calls.append(str(intent["action_id"]))
            entered.set()
            assert release.wait(timeout=5.0)
            return _worker_response(ActionIntent.model_validate(intent), now)

    worker = BlockingWorker()
    runner_a = Phase1Runner(factory, worker, clock=lambda: now)  # type: ignore[arg-type]
    runner_b = Phase1Runner(factory, worker, clock=lambda: now)  # type: ignore[arg-type]

    outcomes: dict[str, str] = {}

    def _run_a() -> None:
        outcomes["a"] = runner_a.process_assessment("asmt_pg_concurrent")

    thread_a = threading.Thread(target=_run_a)
    thread_a.start()
    assert entered.wait(timeout=5.0)

    # Second runner must see the committed RUNNING claim and NOT dispatch a duplicate.
    assert runner_b.run_once() == 0
    release.set()
    thread_a.join(timeout=5.0)

    assert outcomes["a"] == AssessmentState.COMPLETED.value
    assert calls == [intent.action_id]
    with factory() as unit:
        row = unit.assessments.get("asmt_pg_concurrent")
        assert row is not None
        assert row.assessment.state is AssessmentState.COMPLETED
        assert unit.executions.count("asmt_pg_concurrent") == 1
        assert unit.evidence.count("asmt_pg_concurrent") == 1


def test_postgres_claim_released_on_worker_failure_and_reclaimed_after_restart(
    migrated_engine: Engine,
) -> None:
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    intent, now = _seed_assessment(factory, assessment_id="asmt_pg_retry")
    attempts = 0

    class FlakyWorker:
        def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
            raise AssertionError("not expected")

        def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
            raise AssertionError("not expected")

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise WorkerUnavailable("worker offline")
            return _worker_response(ActionIntent.model_validate(intent), now)

    worker = FlakyWorker()
    first_runner = Phase1Runner(factory, worker, clock=lambda: now)  # type: ignore[arg-type]
    assert first_runner.run_once() == 0

    with factory() as unit:
        task = unit.tasks.get_by_task_id(intent.task_id)
        assert task is not None
        assert task.status is TaskStatus.PENDING
        assert unit.executions.count("asmt_pg_retry") == 0

    restarted = Phase1Runner(factory, worker, clock=lambda: now)  # type: ignore[arg-type]
    assert restarted.run_once() == 1
    assert attempts == 2
    with factory() as unit:
        row = unit.assessments.get("asmt_pg_retry")
        assert row is not None
        assert row.assessment.state is AssessmentState.COMPLETED
        assert unit.executions.count("asmt_pg_retry") == 1


def test_postgres_expired_running_lease_is_reclaimed_after_crash(
    migrated_engine: Engine,
) -> None:
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    intent, now = _seed_assessment(factory, assessment_id="asmt_pg_lease")

    class SucceedingWorker:
        def __init__(self) -> None:
            self.calls = 0

        def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
            raise AssertionError("not expected")

        def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
            raise AssertionError("not expected")

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            self.calls += 1
            return _worker_response(ActionIntent.model_validate(intent), now)

    worker = SucceedingWorker()
    runner = Phase1Runner(factory, worker, clock=lambda: now)  # type: ignore[arg-type]

    # Seed the task via a failed run first, then simulate a crashed runner holding a RUNNING claim.
    class FailingOnce:
        def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
            raise AssertionError("not expected")

        def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
            raise AssertionError("not expected")

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            raise WorkerUnavailable("simulated crash before release")

    Phase1Runner(factory, FailingOnce(), clock=lambda: now).run_once()  # type: ignore[arg-type]
    with factory() as unit:
        unit.tasks.update_status(
            intent.task_id, TaskStatus.RUNNING, error_code=ErrorCode.WORKER_FAILURE
        )

    # Fresh clock right after claim sees the lease as active.
    assert runner.run_once() == 0
    assert worker.calls == 0

    # Advancing past timeout + grace reclaims the task and completes it once.
    future = now + timedelta(seconds=intent.timeout_seconds + DEFAULT_CLAIM_LEASE_GRACE_SECONDS + 5)
    future_runner = Phase1Runner(factory, worker, clock=lambda: future)  # type: ignore[arg-type]
    assert future_runner.run_once() == 1
    assert worker.calls == 1
    with factory() as unit:
        row = unit.assessments.get("asmt_pg_lease")
        assert row is not None
        assert row.assessment.state is AssessmentState.COMPLETED
        assert unit.executions.count("asmt_pg_lease") == 1
