"""Runner tests with in-memory units of work and a fake worker control client."""

from __future__ import annotations

from typing import Any

import pytest
from orchestrator.runner import Phase1Runner, build_intent, build_intents, deterministic_id
from orchestrator.worker_client import WorkerUnavailable

from contracts.action import ActionIntent
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.assessment import EngagementRules
from contracts.enums import (
    AssessmentState,
    Decision,
    ErrorCode,
    EvidenceType,
    ExecutionStatus,
    RiskLevel,
    TaskStatus,
)
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.policy import PolicyDecision
from contracts.task import Task
from tests.fixtures.samples import sample_engagement_rules
from tests.unit.phase1_fakes import (
    UNIT_TEST_NOW,
    FakeUnitOfWorkFactory,
    InMemoryWorkflowStore,
)

ASSESSMENT_ID = "asmt_001"


class FakeWorkerClient:
    """Records control calls; never opens a connection."""

    def __init__(
        self,
        *,
        report: PreflightReport | None = None,
        response: dict[str, Any] | None = None,
        responses: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.report = report
        self.response = response
        self.responses = responses or {}
        self.preflight_calls: list[dict[str, str]] = []
        self.execute_calls: list[dict[str, Any]] = []

    def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
        self.preflight_calls.append({"assessment_id": assessment_id, "origin": origin})
        assert self.report is not None
        return {"report": self.report.model_dump(mode="json")}

    def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
        self.execute_calls.append(intent)
        action_id = str(intent["action_id"])
        if action_id in self.responses:
            return self.responses[action_id]
        if self.response is not None:
            return self.response
        return _worker_response(ActionIntent.model_validate(intent))


def _report(*, passed: bool = True, detail: str = "authorization valid") -> PreflightReport:
    return PreflightReport(
        assessment_id=ASSESSMENT_ID,
        passed=passed,
        checks=[
            PreflightCheck(
                name="authorization",
                passed=passed,
                detail=detail,
                error_code=None if passed else ErrorCode.SCOPE_VIOLATION,
            )
        ],
        checked_at=UNIT_TEST_NOW,
    )


def _execution(
    intent: ActionIntent,
    *,
    status: ExecutionStatus = ExecutionStatus.SUCCEEDED,
    error_code: ErrorCode | None = None,
) -> ExecutionResult:
    succeeded = status is ExecutionStatus.SUCCEEDED
    return ExecutionResult(
        execution_id=deterministic_id("exe", intent.action_id, "worker-unit"),
        action_id=intent.action_id,
        assessment_id=intent.assessment_id,
        task_id=intent.task_id,
        status=status,
        error_code=error_code,
        started_at=UNIT_TEST_NOW,
        finished_at=UNIT_TEST_NOW,
        http_status=200 if succeeded else None,
        request_ref="object://raw/asmt_001/request.json",
        response_ref="object://raw/asmt_001/response.json" if succeeded else None,
        evidence_refs=[deterministic_id("evd", intent.action_id, "http")] if succeeded else [],
        worker_id="worker-unit",
        metadata={"decision": "ALLOW" if succeeded else "DENY"},
    )


def _evidence(intent: ActionIntent) -> Evidence:
    return Evidence(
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
            "request_ref": "object://raw/asmt_001/request.json",
            "response_ref": "object://raw/asmt_001/response.json",
        },
        integrity={"request_hash": "a" * 64, "response_hash": "b" * 64},
        observed_at=UNIT_TEST_NOW,
    )


def _decision(intent: ActionIntent, decision: Decision = Decision.ALLOW) -> PolicyDecision:
    return PolicyDecision(
        decision_id=deterministic_id("dec", intent.action_id),
        intent_id=intent.action_id,
        assessment_id=intent.assessment_id,
        decision=decision,
        reasons=(
            ["WITHIN_SCOPE: verified"]
            if decision is Decision.ALLOW
            else ["SCOPE_VIOLATION: origin is outside the engagement"]
        ),
        policy_version="policy-1.0.0",
        decided_at=UNIT_TEST_NOW,
    )


def _worker_response(
    intent: ActionIntent,
    *,
    status: ExecutionStatus = ExecutionStatus.SUCCEEDED,
    error_code: ErrorCode | None = None,
    decision: Decision = Decision.ALLOW,
    evidence: bool = True,
) -> dict[str, Any]:
    return {
        "execution": _execution(intent, status=status, error_code=error_code).model_dump(
            mode="json"
        ),
        "evidence": (
            _evidence(intent).model_dump(mode="json")
            if evidence and status is ExecutionStatus.SUCCEEDED
            else None
        ),
        "decision": _decision(intent, decision).model_dump(mode="json"),
    }


def _single_target_rules() -> EngagementRules:
    rules = sample_engagement_rules()
    target = rules.target.model_copy(update={"allowed_paths": ["/api/"]})
    return rules.model_copy(update={"target": target})


def _runner(store: InMemoryWorkflowStore, worker: FakeWorkerClient) -> Phase1Runner:
    return Phase1Runner(
        FakeUnitOfWorkFactory(store),
        worker,
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
    )


def test_build_intent_is_deterministic_passive_and_inside_scope() -> None:
    rules = sample_engagement_rules()
    first = build_intent(ASSESSMENT_ID, rules)
    second = build_intent(ASSESSMENT_ID, rules)
    assert first == second
    assert first.action_id.startswith("act_")
    assert first.task_id.startswith("tsk_")
    assert first.risk_level is RiskLevel.PASSIVE
    assert first.target.origin == "https://shop.example.test:443"
    assert first.target.path == "/api/"
    assert first.target.method == "GET"
    assert first.auth_profile == "anonymous"


def test_bounded_discovery_creates_one_passive_task_per_allowed_path() -> None:
    rules = sample_engagement_rules()
    intents = build_intents(ASSESSMENT_ID, rules)
    store = InMemoryWorkflowStore(state=AssessmentState.AUTHORIZED, rules=rules)
    worker = FakeWorkerClient()
    runner = _runner(store, worker)

    assert [intent.target.path for intent in intents] == ["/", "/api/"]
    assert all(intent.risk_level is RiskLevel.PASSIVE for intent in intents)
    assert len({intent.action_id for intent in intents}) == len(intents)

    assert runner.run_once() == 1
    assert store.assessment.state is AssessmentState.EXECUTION
    assert set(store.tasks) == {intent.task_id for intent in intents}
    assert len(store.intent_rows) == len(intents)
    assert all(task.status is TaskStatus.PENDING for task in store.tasks.values())
    assert store.executions == {}
    assert worker.execute_calls == []
    assert store.event_types == [
        "TASK_STATUS_CHANGED",
        "TASK_STATUS_CHANGED",
        "PASSIVE_TARGETS_DISCOVERED",
        "ASSESSMENT_STATE_CHANGED",
    ]


def test_happy_path_executes_each_target_once_then_finishes() -> None:
    rules = sample_engagement_rules()
    intents = build_intents(ASSESSMENT_ID, rules)
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    for intent in intents:
        store.tasks[intent.task_id] = Task(
            task_id=intent.task_id,
            assessment_id=ASSESSMENT_ID,
            status=TaskStatus.PENDING,
            objective=intent.purpose,
            auth_profile_id=intent.auth_profile,
            risk_level=intent.risk_level,
            expected_evidence=[EvidenceType.HTTP_EXCHANGE],
            created_at=UNIT_TEST_NOW,
            updated_at=UNIT_TEST_NOW,
        )
    worker = FakeWorkerClient()
    runner = _runner(store, worker)

    assert runner.run_once() == 1
    assert store.assessment.state is AssessmentState.EXECUTION
    assert len(store.executions) == 1
    assert len(store.evidence) == 1
    assert len(worker.execute_calls) == 1

    assert runner.run_once() == 1
    assert store.assessment.state is AssessmentState.COMPLETED
    assert store.assessment.terminal_reason is None
    assert all(task.status is TaskStatus.SUCCEEDED for task in store.tasks.values())
    assert len(store.executions) == 2
    assert len(store.evidence) == 2
    assert worker.execute_calls == [intent.model_dump(mode="json") for intent in intents]
    assert store.event_types == [
        "TASK_STATUS_CHANGED",
        "POLICY_DECISION",
        "EXECUTION_COMPLETED",
        "EVIDENCE_CAPTURED",
        "TASK_STATUS_CHANGED",
        "POLICY_DECISION",
        "EXECUTION_COMPLETED",
        "EVIDENCE_CAPTURED",
        "ASSESSMENT_STATE_CHANGED",
        "ASSESSMENT_COMPLETED",
    ]
    assert [event["event_type"] for event in store.audit] == store.event_types
    assert all(event["actor"] == "runner" for event in store.audit)
    assert all(
        event["payload"] == outbox["payload"]
        for event, outbox in zip(store.audit, store.outbox, strict=True)
    )

    assert runner.run_once() == 0
    assert store.transitions[-1][1] is AssessmentState.COMPLETED
    assert len(worker.execute_calls) == 2
    assert len(store.executions) == 2
    assert len(store.evidence) == 2


def test_stored_executions_finalize_without_reinvoking_worker() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intents = build_intents(ASSESSMENT_ID, rules)
    intent = intents[0]
    store.tasks[intent.task_id] = Task(
        task_id=intent.task_id,
        assessment_id=ASSESSMENT_ID,
        status=TaskStatus.SUCCEEDED,
        objective=intent.purpose,
        auth_profile_id=intent.auth_profile,
        risk_level=intent.risk_level,
        expected_evidence=[EvidenceType.HTTP_EXCHANGE],
        created_at=UNIT_TEST_NOW,
        updated_at=UNIT_TEST_NOW,
    )
    store.executions[intent.action_id] = _execution(intent)
    worker = FakeWorkerClient()

    assert _runner(store, worker).process(store.row) is True
    assert store.assessment.state is AssessmentState.COMPLETED
    assert worker.execute_calls == []
    assert len(store.executions) == 1
    assert store.evidence == {}
    assert "TASK_STATUS_CHANGED" not in store.event_types
    assert store.event_types.count("ASSESSMENT_COMPLETED") == 1


def test_failed_preflight_blocks_without_any_execution() -> None:
    store = InMemoryWorkflowStore(
        state=AssessmentState.PREFLIGHT,
        rules=sample_engagement_rules(),
    )
    worker = FakeWorkerClient(
        report=_report(passed=False, detail="authorization has expired"),
        response=None,
    )

    assert _runner(store, worker).run_once() == 1
    assert store.assessment.state is AssessmentState.BLOCKED
    assert store.assessment.terminal_reason is not None
    assert "authorization has expired" in store.assessment.terminal_reason
    assert store.preflight is not None
    assert store.preflight["passed"] is False
    assert worker.preflight_calls == [
        {"assessment_id": ASSESSMENT_ID, "origin": "https://shop.example.test:443"}
    ]
    assert worker.execute_calls == []
    assert store.event_types == [
        "ASSESSMENT_STATE_CHANGED",
        "PREFLIGHT_FAILED",
    ]


def test_missing_rules_and_paused_rows_are_skipped_safely() -> None:
    missing_rules = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT, rules=None)
    paused = InMemoryWorkflowStore(
        state=AssessmentState.PREFLIGHT,
        rules=sample_engagement_rules(),
        paused=True,
    )
    for store in (missing_rules, paused):
        worker = FakeWorkerClient(report=_report())
        runner = _runner(store, worker)
        assert runner.run_once() == 0
        assert worker.preflight_calls == []
        assert store.assessment.state is AssessmentState.PREFLIGHT
        assert store.audit == []
        assert store.outbox == []


@pytest.mark.parametrize(
    ("status", "error_code", "decision", "task_status"),
    [
        (ExecutionStatus.BLOCKED, ErrorCode.SCOPE_VIOLATION, Decision.DENY, TaskStatus.BLOCKED),
        (ExecutionStatus.FAILED, ErrorCode.NETWORK_FAILURE, Decision.ALLOW, TaskStatus.FAILED),
    ],
)
def test_unsuccessful_execution_ends_in_failed_terminal_state(
    status: ExecutionStatus,
    error_code: ErrorCode,
    decision: Decision,
    task_status: TaskStatus,
) -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.AUTHORIZED, rules=rules)
    intents = build_intents(ASSESSMENT_ID, rules)
    intent = intents[0]
    worker = FakeWorkerClient(
        responses={
            intent.action_id: _worker_response(
                intent,
                status=status,
                error_code=error_code,
                decision=decision,
                evidence=False,
            )
        }
    )
    runner = _runner(store, worker)

    assert runner.run_once() == 1
    assert runner.run_once() == 1
    assert store.assessment.state is AssessmentState.FAILED
    assert store.assessment.terminal_reason is not None
    assert error_code.value in store.assessment.terminal_reason
    assert store.tasks[intent.task_id].status is task_status
    assert store.tasks[intent.task_id].error_code is error_code
    assert store.evidence == {}
    assert store.event_types[-1] == "ASSESSMENT_FAILED"
    assert len(worker.execute_calls) == 1
    assert runner.run_once() == 0


def test_worker_unavailable_leaves_assessment_incomplete_not_clean() -> None:
    class FailingWorkerClient:
        def __init__(self) -> None:
            self.calls = 0

        def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
            raise WorkerUnavailable("worker is offline")

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            self.calls += 1
            raise WorkerUnavailable("worker is offline")

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.AUTHORIZED, rules=rules)
    worker = FailingWorkerClient()
    runner = _runner(store, worker)  # type: ignore[arg-type]

    assert runner.run_once() == 1  # task creation and EXECUTION transition
    assert runner.run_once() == 0  # execution failed and was caught, not reported clean
    assert worker.calls == 1
    assert store.assessment.state is AssessmentState.EXECUTION
    assert store.assessment.terminal_reason is None
    assert store.executions == {}
    assert store.evidence == {}
    assert "ASSESSMENT_COMPLETED" not in store.event_types
    assert "ASSESSMENT_FAILED" not in store.event_types


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        (AssessmentState.COMPLETED, None),
        (AssessmentState.FAILED, "previous failure"),
        (AssessmentState.BLOCKED, "out of scope"),
        (AssessmentState.CANCELLED, "operator cancelled"),
        (AssessmentState.COMPLETED_WITH_LIMITATIONS, "partial coverage"),
    ],
)
def test_terminal_states_are_never_processed(state: AssessmentState, reason: str | None) -> None:
    store = InMemoryWorkflowStore(
        state=state,
        rules=sample_engagement_rules(),
        terminal_reason=reason,
    )
    worker = FakeWorkerClient(report=_report(), response=None)
    runner = _runner(store, worker)

    assert runner.process(store.row) is False
    assert runner.run_once() == 0
    assert worker.preflight_calls == []
    assert worker.execute_calls == []
    assert store.audit == []
    assert store.outbox == []
