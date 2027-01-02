"""Runner tests with in-memory units of work and a fake worker control client."""

from __future__ import annotations

import base64
import re
from datetime import timedelta
from typing import Any

import pytest
from evidence.hashing import build_integrity, canonical_json_bytes
from orchestrator.analysis import CHECK_REFLECTED_XSS, SecurityIssue, issues_to_findings
from orchestrator.discovery import observed_targets
from orchestrator.mapping import mapping_task_id
from orchestrator.runner import Phase1Runner, build_intent, build_intents, deterministic_id
from orchestrator.scan_profiles import (
    PROFILE_MAX_PROBES,
    ProbeCandidate,
    control_action_id,
    plan_active_probes,
    plan_control_probes,
    probe_signal,
)
from orchestrator.temporal_workflow import TERMINAL_STATE_NAMES
from orchestrator.worker_client import WorkerUnavailable

from contracts.action import ActionIntent
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.assessment import EngagementRules
from contracts.auth import AuthenticationResult
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    AssessmentState,
    AuthenticationStatus,
    ConfidenceStatus,
    Decision,
    ErrorCode,
    EvidenceType,
    ExecutionStatus,
    ParameterLocation,
    ParameterType,
    RiskLevel,
    ScanProfile,
    TaskStatus,
)
from contracts.evidence import Evidence, EvidenceArtifacts, EvidenceContext, EvidenceTarget
from contracts.execution import ExecutionResult
from contracts.policy import PolicyDecision
from contracts.task import Task
from tests.fixtures.samples import sample_auth_profile, sample_engagement_rules, sample_task
from tests.unit.phase1_fakes import (
    UNIT_TEST_NOW,
    FakeAssessmentRepository,
    FakeUnitOfWorkFactory,
    InMemoryObjectStore,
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
        authentications: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.report = report
        self.response = response
        self.responses = responses or {}
        self.authentications = authentications or {}
        self.preflight_calls: list[dict[str, str]] = []
        self.execute_calls: list[dict[str, Any]] = []
        self.authenticate_calls: list[dict[str, Any]] = []

    def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
        self.preflight_calls.append({"assessment_id": assessment_id, "origin": origin})
        assert self.report is not None
        return {"report": self.report.model_dump(mode="json")}

    def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
        self.authenticate_calls.append(profile)
        profile_id = str(profile["profile_id"])
        if profile_id in self.authentications:
            return self.authentications[profile_id]
        failed = AuthenticationResult(
            assessment_id=assessment_id,
            profile_id=profile_id,
            status=AuthenticationStatus.FAILED,
            error_code=ErrorCode.WORKER_FAILURE,
            observed_at=UNIT_TEST_NOW,
        )
        return {"authentication": failed.model_dump(mode="json"), "evidence": []}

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
    evidence_override: Evidence | None = None,
) -> dict[str, Any]:
    payload_evidence = (
        evidence_override
        if evidence_override is not None
        else _evidence(intent)
        if evidence and status is ExecutionStatus.SUCCEEDED
        else None
    )
    return {
        "execution": _execution(intent, status=status, error_code=error_code).model_dump(
            mode="json"
        ),
        "evidence": (
            payload_evidence.model_dump(mode="json") if payload_evidence is not None else None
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
        "OBSERVED_TARGET_DISCOVERED",
        "TASK_STATUS_CHANGED",
        "OBSERVED_TARGET_DISCOVERED",
        "PASSIVE_TARGETS_DISCOVERED",
        # The lifecycle chain: AUTHENTICATION -> CONTEXT_BUILD -> PLANNING -> EXECUTION.
        "ASSESSMENT_STATE_CHANGED",
        "ASSESSMENT_STATE_CHANGED",
        "ASSESSMENT_STATE_CHANGED",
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
        # Completion walks VALIDATION -> CORRELATION -> REPORTING -> COMPLETED.
        "ASSESSMENT_STATE_CHANGED",
        "ASSESSMENT_STATE_CHANGED",
        "ASSESSMENT_STATE_CHANGED",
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


def test_repeated_runner_errors_end_the_assessment_after_the_limit() -> None:
    class BrokenWorkerClient:
        def __init__(self) -> None:
            self.preflight_calls = 0

        def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
            self.preflight_calls += 1
            raise RuntimeError("unexpected worker bug")

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            raise AssertionError("execution must not start")

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT, rules=rules)
    worker = BrokenWorkerClient()
    runner = _runner(store, worker)  # type: ignore[arg-type]
    limit = Phase1Runner.MAX_ASSESSMENT_FAILURES

    for _ in range(limit - 1):
        assert runner.run_once() == 0
        assert store.assessment.state is AssessmentState.PREFLIGHT
    assert runner.run_once() == 0
    assert store.assessment.state is AssessmentState.FAILED
    assert store.assessment.terminal_reason is not None
    assert store.assessment.terminal_reason.startswith("WORKER_FAILURE:")
    assert store.audit[-1]["event_type"] == "ASSESSMENT_FAILED"
    assert store.audit[-1]["payload"]["consecutive_failures"] == limit
    assert worker.preflight_calls == limit
    assert runner.run_once() == 0
    assert worker.preflight_calls == limit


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


def _response_artifact(body: bytes, *, status: int = 200) -> bytes:
    inner = canonical_json_bytes(
        {
            "status": status,
            "headers": {"content-type": "text/html"},
            "body_b64": base64.b64encode(body).decode("ascii"),
        }
    )
    return canonical_json_bytes({"bytes": inner.decode("utf-8")})


def _evidence_for_artifacts(
    intent: ActionIntent,
    request_bytes: bytes,
    response_bytes: bytes,
    *,
    suffix: str,
) -> Evidence:
    evidence = _evidence(intent)
    return evidence.model_copy(
        update={
            "evidence_id": deterministic_id("evd", intent.action_id, suffix),
            "artifacts": EvidenceArtifacts(
                request_ref=f"object://raw/{suffix}/request.json",
                response_ref=f"object://raw/{suffix}/response.json",
            ),
            "integrity": build_integrity(request_bytes, response_bytes),
        }
    )


def test_observed_response_grows_inventory_and_runs_candidate_once() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    seed_intent = build_intents(ASSESSMENT_ID, rules)[0]
    seed_request = b'{"method":"GET"}'
    seed_response = _response_artifact(
        b'<html><a href="/api/users/42?tab=profile">users</a>'
        b'<form method="post" action="/api/users/42">'
        b'<input name="display_name" type="text"></form></html>'
    )
    seed_evidence = _evidence_for_artifacts(seed_intent, seed_request, seed_response, suffix="seed")
    observed = observed_targets(seed_evidence, seed_response, rules, now=UNIT_TEST_NOW)
    candidate_intent = next(
        intent
        for intent in build_intents(ASSESSMENT_ID, rules, observed=observed)
        if intent.target.path == "/api/users/42"
    )
    assert candidate_intent.auth_profile == "anonymous"
    assert candidate_intent.risk_level is RiskLevel.PASSIVE
    candidate_request = b'{"method":"GET"}'
    candidate_response = _response_artifact(b"<html></html>")
    candidate_evidence = _evidence_for_artifacts(
        candidate_intent, candidate_request, candidate_response, suffix="candidate"
    )
    artifacts = {
        "raw/seed/request.json": seed_request,
        "raw/seed/response.json": seed_response,
        "raw/candidate/request.json": candidate_request,
        "raw/candidate/response.json": candidate_response,
    }
    worker = FakeWorkerClient(
        responses={
            seed_intent.action_id: _worker_response(seed_intent, evidence_override=seed_evidence),
            candidate_intent.action_id: _worker_response(
                candidate_intent, evidence_override=candidate_evidence
            ),
        }
    )
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        worker,
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )

    assert runner.run_once() == 1
    assert ("asmt_001", "GET", "/api/users/{id}") in store.routes
    assert ("asmt_001", "POST", "/api/users/{id}") in store.routes
    assert ("asmt_001", "users", "42", "anonymous") in store.objects
    assert {
        (item["name"], item["location"], item["observed_type"])
        for item in store.parameters.values()
    } == {
        ("tab", "QUERY", "STRING"),
        ("display_name", "FORM", "STRING"),
        # The templated route records its placeholder as a PATH parameter.
        ("id", "PATH", "STRING"),
    }
    assert [(item["method"], item["field_names"]) for item in store.forms.values()] == [
        ("POST", ["display_name"])
    ]
    assert "INVENTORY_UPDATED" in store.event_types
    assert store.assessment.state is AssessmentState.EXECUTION

    assert runner.run_once() == 1
    assert [str(call["action_id"]) for call in worker.execute_calls] == [
        seed_intent.action_id,
        candidate_intent.action_id,
    ]
    assert store.assessment.state is AssessmentState.COMPLETED


def test_later_observations_cannot_strand_a_pending_task_past_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("orchestrator.runner.MAX_PASSIVE_TARGETS", 9)
    rules = sample_engagement_rules().model_copy(
        update={
            "target": sample_engagement_rules().target.model_copy(update={"allowed_paths": ["/"]})
        }
    )
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    seed_intent = build_intents(ASSESSMENT_ID, rules)[0]
    request = b'{"method":"GET"}'
    seed_response = _response_artifact(
        b'<html><a href="/b.js">b</a><a href="/z-search">z</a></html>'
    )
    seed_evidence = _evidence_for_artifacts(seed_intent, request, seed_response, suffix="seed")
    seed_observed = observed_targets(seed_evidence, seed_response, rules, now=UNIT_TEST_NOW)
    b_intent = next(
        intent
        for intent in build_intents(ASSESSMENT_ID, rules, observed=seed_observed)
        if intent.target.path == "/b.js"
    )
    b_response = _response_artifact(
        "".join(f'<a href="/a{index}">{index}</a>' for index in range(8)).encode()
    )
    b_evidence = _evidence_for_artifacts(b_intent, request, b_response, suffix="b")
    b_observed = observed_targets(b_evidence, b_response, rules, now=UNIT_TEST_NOW)
    intents = build_intents(ASSESSMENT_ID, rules, limit=16, observed=[*seed_observed, *b_observed])
    by_path = {intent.target.path: intent for intent in intents}
    assert "/z-search" in by_path
    artifacts = {
        "raw/seed/request.json": request,
        "raw/seed/response.json": seed_response,
        "raw/b/request.json": request,
        "raw/b/response.json": b_response,
    }
    responses = {
        seed_intent.action_id: _worker_response(seed_intent, evidence_override=seed_evidence),
        by_path["/b.js"].action_id: _worker_response(b_intent, evidence_override=b_evidence),
    }
    for path, intent in by_path.items():
        if path in {"/", "/b.js"}:
            continue
        suffix = path.strip("/")
        response = _response_artifact(b"<html></html>")
        evidence = _evidence_for_artifacts(intent, request, response, suffix=suffix)
        artifacts[f"raw/{suffix}/request.json"] = request
        artifacts[f"raw/{suffix}/response.json"] = response
        responses[intent.action_id] = _worker_response(intent, evidence_override=evidence)
    worker = FakeWorkerClient(responses=responses)
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        worker,
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )

    for _ in range(20):
        if store.assessment.state in TERMINAL_ASSESSMENT_STATES:
            break
        assert runner.run_once() == 1

    assert store.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS
    assert (store.assessment.terminal_reason or "").startswith("2 of 11 known addresses")
    assert store.tasks
    assert all(task.status is TaskStatus.SUCCEEDED for task in store.tasks.values())
    executed = {ActionIntent.model_validate(call).target.path for call in worker.execute_calls}
    assert "/z-search" in executed


def _established(profile_id: str = "user_a") -> dict[str, Any]:
    result = AuthenticationResult(
        assessment_id=ASSESSMENT_ID,
        profile_id=profile_id,
        status=AuthenticationStatus.ESTABLISHED,
        session_secret_ref=f"secret://assessments/{ASSESSMENT_ID}/{profile_id}/session",
        evidence_ids=[],
        probe_status=200,
        observed_at=UNIT_TEST_NOW,
    )
    return {"authentication": result.model_dump(mode="json"), "evidence": []}


def test_a_login_that_is_told_to_slow_down_is_tried_again_later() -> None:
    store = InMemoryWorkflowStore(state=AssessmentState.AUTHORIZED, rules=_single_target_rules())
    profile = sample_auth_profile()
    store.auth_profiles[(profile.assessment_id, profile.profile_id)] = profile
    refused = _established()
    refused["authentication"] |= {
        "status": "FAILED",
        "error_code": "TARGET_UNAVAILABLE",
        "session_secret_ref": None,
    }
    worker = FakeWorkerClient(authentications={"user_a": refused})
    clock = [UNIT_TEST_NOW]
    runner = Phase1Runner(FakeUnitOfWorkFactory(store), worker, clock=lambda: clock[0])

    assert [runner.run_once() for _ in range(3)] == [0, 0, 0]
    assert len(worker.authenticate_calls) == 1, "not again before the wait is over"
    assert not store.auth_sessions

    worker.authentications["user_a"] = _established()
    clock[0] += timedelta(seconds=5)
    assert runner.run_once() == 1
    assert [item.status for item in store.auth_sessions.values()] == [
        AuthenticationStatus.ESTABLISHED
    ]
    assert store.assessment.state is AssessmentState.EXECUTION


def test_authenticate_profiles_persists_session_and_evidence_before_execution() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.AUTHORIZED, rules=rules)
    profile = sample_auth_profile()
    store.auth_profiles[(profile.assessment_id, profile.profile_id)] = profile
    worker = FakeWorkerClient(
        report=_report(),
        authentications={"user_a": _established()},
    )
    runner = _runner(store, worker)

    assert runner.run_once() == 1  # AUTHORIZED -> EXECUTION

    assert [item["profile_id"] for item in worker.authenticate_calls] == ["user_a"]
    session = store.auth_sessions[deterministic_id("ses", ASSESSMENT_ID, "user_a")]
    assert session.status is AuthenticationStatus.ESTABLISHED
    assert session.session_secret_ref == profile.session_secret_ref
    assert "AUTHENTICATION_COMPLETED" in store.event_types
    # The session value itself never appears in any persisted state.
    assert all(
        "tok_" not in repr(value)
        for value in (*store.auth_sessions.values(), *store.audit, *store.outbox)
    )


def test_pages_that_were_not_opened_are_counted_for_every_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("orchestrator.runner.MAX_PASSIVE_TARGETS", 9)
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    seed = build_intents(ASSESSMENT_ID, rules)[0]
    links = [f"/api/p{index}" for index in range(12)]
    page = _response_artifact(
        "".join(f'<a href="{path}"></a>' for path in [*links, "/api/logout"]).encode()
    )
    evidence = _evidence_for_artifacts(seed, b"{}", page, suffix="seed")
    store.evidence[evidence.evidence_id] = evidence
    artifacts = {"raw/seed/request.json": b"{}", "raw/seed/response.json": page}
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )

    def visits(paths: list[str], user: str) -> list[ActionIntent]:
        return [
            seed.model_copy(
                update={
                    "target": seed.target.model_copy(update={"path": path}),
                    "auth_profile": user,
                }
            )
            for path in paths
        ]

    everything = visits([seed.target.path, *links], "anonymous")
    with runner._uow_factory() as unit:

        def left_out(opened: list[ActionIntent]) -> str:
            return runner._left_out(unit, ASSESSMENT_ID, rules, opened, UNIT_TEST_NOW) or ""

        planned = runner._build_intents(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)
        assert left_out(planned).startswith("4 of 13 known addresses were not opened,")
        assert planned == runner._build_intents(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)
        assert left_out(everything) == "", "a logout link is left alone on purpose"
        assert left_out(everything[:9]).startswith("4 of 13 known addresses were not opened,")

        store.auth_sessions["ses_asmt_001_user_a"] = AuthenticationResult.model_validate(
            _established()["authentication"]
        )
        both = [*everything, *visits([seed.target.path, *links[:-1]], "user_a")]
        assert left_out(both).startswith("1 of 13 known addresses were not opened as every user")


def test_every_user_opens_every_page_and_pictures_come_last(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("orchestrator.runner.MAX_PASSIVE_TARGETS", 21)
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    profile = sample_auth_profile()
    store.auth_profiles[(profile.assessment_id, profile.profile_id)] = profile
    store.auth_sessions["ses_asmt_001_user_a"] = AuthenticationResult.model_validate(
        _established()["authentication"]
    )
    seed = build_intents(ASSESSMENT_ID, rules)[0]
    pages = [f"/api/p{index}" for index in range(20)]
    links = [*(f"/api/a{index}.png?v=1" for index in range(20)), *pages]
    page = _response_artifact("".join(f'<a href="{path}"></a>' for path in links).encode())
    evidence = _evidence_for_artifacts(seed, b"{}", page, suffix="seed")
    store.evidence[evidence.evidence_id] = evidence
    artifacts = {"raw/seed/request.json": b"{}", "raw/seed/response.json": page}
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )
    with runner._uow_factory() as unit:
        intents = runner._build_intents(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)
    for user in ("anonymous", "user_a"):
        opened = {item.target.path for item in intents if item.auth_profile == user}
        assert opened >= {seed.target.path, *pages}, user
        assert not any(".png" in path for path in opened), user


def test_authenticated_replay_intents_carry_only_secret_references() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    profile = sample_auth_profile()
    store.auth_profiles[(profile.assessment_id, profile.profile_id)] = profile
    store.auth_sessions["ses_asmt_001_user_a"] = AuthenticationResult.model_validate(
        _established()["authentication"]
    )
    runner = _runner(store, FakeWorkerClient(report=_report()))

    with runner._uow_factory() as unit:
        intents = runner._build_intents(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)

    replay = [intent for intent in intents if intent.auth_profile == "user_a"]
    assert replay, "an established session must produce replay intents"
    assert all(intent.risk_level is RiskLevel.PASSIVE for intent in replay)
    assert all(
        intent.header_secret_refs == {"cookie": str(profile.session_secret_ref)}
        for intent in replay
    )
    assert all(intent.header_templates == {"cookie": "{value}"} for intent in replay)
    # No literal session or credential value is embedded in the intent.
    assert all(
        "secret://" in ref for intent in replay for ref in intent.header_secret_refs.values()
    )


def test_object_access_plans_anonymous_baseline_and_two_other_user_reads() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    owner = sample_auth_profile()
    viewer = owner.model_copy(
        update={
            "profile_id": "user_b",
            "session_secret_ref": "secret://assessments/asmt_001/user_b/session",
        }
    )
    store.auth_profiles[(ASSESSMENT_ID, owner.profile_id)] = owner
    store.auth_profiles[(ASSESSMENT_ID, viewer.profile_id)] = viewer
    store.auth_sessions["owner-session"] = AuthenticationResult.model_validate(
        _established(owner.profile_id)["authentication"]
    )
    store.auth_sessions["viewer-session"] = AuthenticationResult.model_validate(
        _established(viewer.profile_id)["authentication"]
    )
    seed_intent = build_intents(ASSESSMENT_ID, rules)[0]
    artifacts: dict[str, bytes] = {}

    def add_owner_observation(path: str, suffix: str) -> Evidence:
        request = b'{"method":"GET"}'
        response = _response_artifact(b'{"order":"ord_0001"}')
        evidence = _evidence_for_artifacts(seed_intent, request, response, suffix=suffix)
        evidence = evidence.model_copy(
            update={
                "context": EvidenceContext(auth_profile=owner.profile_id),
                "target": EvidenceTarget(
                    url=f"{seed_intent.target.origin}{path}",
                    method="GET",
                ),
            }
        )
        store.evidence[evidence.evidence_id] = evidence
        artifacts[f"raw/{suffix}/request.json"] = request
        artifacts[f"raw/{suffix}/response.json"] = response
        return evidence

    owner_evidence = add_owner_observation("/api/orders/ord_0001", "object-owner")
    latest_owner_evidence = add_owner_observation(
        "/api/archive/orders/ord_0001",
        "object-owner-archive",
    )
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )

    with runner._uow_factory() as unit:
        unit.objects.upsert(
            assessment_id=ASSESSMENT_ID,
            object_type="orders",
            object_value="ord_0001",
            owning_profile=owner.profile_id,
            evidence_ref=owner_evidence.evidence_id,
        )
        unit.objects.upsert(
            assessment_id=ASSESSMENT_ID,
            object_type="orders",
            object_value="ord_0001",
            owning_profile=owner.profile_id,
            evidence_ref=latest_owner_evidence.evidence_id,
        )
        intents = runner._build_intents(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)
        restricted_rules = rules.model_copy(update={"permitted_profiles": ["user_a", "user_b"]})
        restricted = runner._build_intents(unit, ASSESSMENT_ID, restricted_rules, UNIT_TEST_NOW)

    checks = [item for item in intents if item.purpose.startswith("Object access comparison")]
    assert [item.auth_profile for item in checks].count("anonymous") == 2
    viewer_checks = [item for item in checks if item.auth_profile == "user_b"]
    assert len(viewer_checks) == 4
    assert len({item.action_id for item in viewer_checks}) == 4
    assert {item.target.path for item in checks} == {
        "/api/orders/ord_0001",
        "/api/archive/orders/ord_0001",
    }
    assert all(item.max_attempts == 1 for item in checks)
    assert all(
        item.header_secret_refs == {"cookie": str(viewer.session_secret_ref)}
        for item in viewer_checks
    )
    assert not [item for item in restricted if item.purpose.startswith("Object access comparison")]


def test_failed_authentication_still_runs_anonymous_discovery() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.AUTHORIZED, rules=rules)
    store.auth_profiles[(ASSESSMENT_ID, "user_a")] = sample_auth_profile()
    worker = FakeWorkerClient(report=_report())  # defaults to a FAILED auth result
    runner = _runner(store, worker)

    assert runner.run_once() == 1
    session = store.auth_sessions[deterministic_id("ses", ASSESSMENT_ID, "user_a")]
    assert session.status is AuthenticationStatus.FAILED
    [login] = [task for task in store.tasks.values() if task.auth_profile_id != "anonymous"]
    assert login.status is TaskStatus.FAILED
    assert len(store.tasks) > 1, "anonymous passive tasks must still be created"


def test_integrity_mismatch_rejects_inventory_and_does_not_invent_targets() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    request_bytes = b'{"method":"GET"}'
    response_bytes = _response_artifact(b'<html><a href="/api/users/42">users</a></html>')
    clean_evidence = _evidence_for_artifacts(
        intent, request_bytes, response_bytes, suffix="corrupt"
    )
    evidence = clean_evidence.model_copy(
        update={
            "integrity": clean_evidence.integrity.model_copy(
                update={"request_hash": "0" * 64, "response_hash": "0" * 64}
            )
        }
    )
    artifacts = {
        "raw/corrupt/request.json": request_bytes,
        "raw/corrupt/response.json": response_bytes,
    }
    worker = FakeWorkerClient(response=_worker_response(intent, evidence_override=evidence))
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        worker,
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )

    assert runner.run_once() == 1
    assert store.routes == {}
    assert store.objects == {}
    assert "INVENTORY_UPDATED" not in store.event_types
    assert "INVENTORY_REJECTED" in store.event_types
    assert [str(call["action_id"]) for call in worker.execute_calls] == [intent.action_id]
    assert store.assessment.state is AssessmentState.COMPLETED


def _active_rules() -> EngagementRules:
    rules = sample_engagement_rules().model_copy(update={"scan_profile": ScanProfile.ACTIVE})
    constraints = rules.constraints.model_copy(
        update={
            "allowed_categories": [
                "reconnaissance",
                "authorization",
                "injection",
                "access_control",
            ]
        }
    )
    return rules.model_copy(
        update={
            "constraints": constraints,
            "target": rules.target.model_copy(update={"allowed_paths": ["/api/search"]}),
        }
    )


def test_probes_end_on_a_site_that_answers_every_address_with_links() -> None:
    """A single-page app: each made-up address gets a page whose links lead to more of them."""

    rules = _active_rules()
    rules = rules.model_copy(
        update={"target": rules.target.model_copy(update={"allowed_paths": ["/", "/api/"]})}
    )
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    artifacts: dict[str, bytes] = {}

    class SinglePageApp(FakeWorkerClient):
        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            action = ActionIntent.model_validate(intent)
            # The same field is a word on the first page and a number on the next.
            links = '<a href="app.js"></a><a href="/api/find?q=7"></a>'
            if action.target.path == "/":
                links = (
                    '<a href="app.js"></a><a href="/api/find?q=hello"></a>'
                    '<a href="/item/10/"></a><a href="/item/16/"></a>'
                )
            page = _response_artifact(links.encode())
            artifacts[f"raw/{action.action_id}/request.json"] = b"{}"
            artifacts[f"raw/{action.action_id}/response.json"] = page
            evidence = _evidence_for_artifacts(action, b"{}", page, suffix=action.action_id)
            return _worker_response(action, evidence_override=evidence)

    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        SinglePageApp(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )
    for _ in range(100):
        if runner.run_once() == 0:
            break

    assert store.assessment.state is AssessmentState.COMPLETED
    probes = [task for task in store.tasks.values() if task.risk_level is RiskLevel.CONTROLLED]
    # Every probe has one control request.
    assert 0 < len(probes) <= 2 * PROFILE_MAX_PROBES[ScanProfile.ACTIVE]
    opened = [task.objective for task in store.tasks.values() if task not in probes]
    made_up = re.compile("kx|ctl")
    assert not [
        path for path in [*(key[2] for key in store.routes), *opened] if made_up.search(path)
    ]


# With all four, one address of /z/{id}/ does not fit and is never opened.
@pytest.mark.parametrize("more", [[], ["/z/20/", "/z/30/", "/z/40/"]])
def test_copies_of_the_start_page_lead_nowhere_and_are_probed_last(
    more: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single-page app sends its start page for every address it does not know."""

    monkeypatch.setattr("orchestrator.runner.MAX_PASSIVE_TARGETS", 10)
    rules = _active_rules()
    rules = rules.model_copy(
        update={"target": rules.target.model_copy(update={"allowed_paths": ["/", "/app.js"]})}
    )
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    artifacts: dict[str, bytes] = {}
    first = [f"/{name}/10/" for name in "abcde"]
    then = ["/z/10/", *more]
    start_page = "".join(f'<a href="{path}"></a>' for path in ["app.js", *first])
    real_pages = {
        "/app.js": "".join(f'<a href="{path}"></a>' for path in [*then, "/zz?q=tea"]),
        "/zz": "<p>tea</p>",
    }
    opened: list[str] = []

    class SinglePageApp(FakeWorkerClient):
        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            action = ActionIntent.model_validate(intent)
            opened.append(action.target.path)
            body = real_pages.get(action.target.path.partition("?")[0], start_page)
            page = _response_artifact(body.encode())
            artifacts[f"raw/{action.action_id}/request.json"] = b"{}"
            artifacts[f"raw/{action.action_id}/response.json"] = page
            evidence = _evidence_for_artifacts(action, b"{}", page, suffix=action.action_id)
            return _worker_response(action, evidence_override=evidence)

    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        SinglePageApp(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )
    for _ in range(100):
        if runner.run_once() == 0:
            break

    ending = AssessmentState.COMPLETED_WITH_LIMITATIONS if more else AssessmentState.COMPLETED
    assert store.assessment.state is ending
    # Every address that fits is still opened once, and only then do the probes start.
    pages = ["/", "/app.js", *[*first, *then, "/zz"][:8]]
    assert sorted(opened[: len(pages)]) == sorted(pages)
    assert {path for _, _, path in store.routes} == {
        "/",
        "/app.js",
        "/zz",
        *(f"/{name}/{{id}}/" for name in "abcdez"),
    }
    # The made-up addresses alone would use up every probe.
    assert opened[len(pages)].startswith("/zz?q=")


def _differential_intents() -> tuple[ActionIntent, ActionIntent, str]:
    rules = _active_rules()
    candidate = ProbeCandidate(
        origin="https://shop.example.test:443",
        method="GET",
        observed_url="https://shop.example.test:443/api/search?q=hello",
        name="q",
        location=ParameterLocation.QUERY,
        observed_type=ParameterType.STRING,
        owning_profile="anonymous",
    )
    probes = plan_active_probes(ASSESSMENT_ID, rules, [candidate], now=UNIT_TEST_NOW)
    probe = next(item for item in probes if (probe_signal(item) or ("",))[0] == CHECK_REFLECTED_XSS)
    signal = probe_signal(probe)
    assert signal is not None
    check_id, canary, _ = signal
    controls = plan_control_probes(ASSESSMENT_ID, rules, probes, now=UNIT_TEST_NOW)
    control = next(
        item
        for item in controls
        if item.action_id == control_action_id(ASSESSMENT_ID, check_id, probe.target.path)
    )
    return probe, control, canary


def _differential_evidence(
    intent: ActionIntent,
    *,
    request_ref: str,
    response_ref: str,
    request: bytes,
    response: bytes,
) -> Evidence:
    base = _evidence(intent)
    return Evidence.model_validate(
        {
            **base.model_dump(mode="json"),
            "artifacts": {"request_ref": request_ref, "response_ref": response_ref},
            "integrity": build_integrity(request, response).model_dump(mode="json"),
        }
    )


def test_a_repeated_observation_keeps_one_finding_with_every_proof() -> None:
    probe, _control, _canary = _differential_intents()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=_active_rules())
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
    )
    page = _response_artifact(b"<html>no results</html>")
    first = _evidence(probe)

    with runner._uow_factory() as unit:
        for number in (1, 2, 2):
            url = f"https://shop.example.test:443/api/search?q=kx{number}"
            seen = first.model_copy(
                update={
                    "evidence_id": f"ev_{number}",
                    "target": first.target.model_copy(update={"url": url}),
                }
            )
            runner._record_findings(unit, seen, probe, page, _active_rules(), UNIT_TEST_NOW)

    assert [item.proof.evidence_refs for item in store.findings_by_id.values()] == [
        ["ev_1", "ev_2"]
    ]
    assert store.event_types.count("FINDING_RECORDED") == 1


def test_differential_control_confirms_a_probable_active_finding() -> None:
    probe, control, canary = _differential_intents()
    test_request = b"GET /api/search?q=test HTTP/1.1"
    control_request = b"GET /api/search?q=control HTTP/1.1"
    test_response = _response_artifact(f"<html>results {canary}</html>".encode())
    control_response = _response_artifact(b"<html>no results</html>")
    test_evidence = _differential_evidence(
        probe,
        request_ref="object://raw/diff/test-request.json",
        response_ref="object://raw/diff/test-response.json",
        request=test_request,
        response=test_response,
    )
    control_evidence = _differential_evidence(
        control,
        request_ref="object://raw/diff/control-request.json",
        response_ref="object://raw/diff/control-response.json",
        request=control_request,
        response=control_response,
    )
    finding = issues_to_findings(
        [
            SecurityIssue(
                check_id=CHECK_REFLECTED_XSS,
                title="User-controlled value is reflected without encoding",
                cwe="CWE-79",
                owasp_category="A03:2021 - Injection",
                confidence=ConfidenceStatus.PROBABLE,
                rationale="A controlled value was reflected verbatim.",
                remediation="Encode reflected values for the response context.",
                affected_url=test_evidence.target.url,
                affected_method="GET",
                evidence_ref=test_evidence.evidence_id,
                parameter="q",
                category="injection",
                marker=canary,
            )
        ],
        assessment_id=ASSESSMENT_ID,
    )[0]
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=_active_rules())
    store.evidence[test_evidence.evidence_id] = test_evidence
    store.evidence[control_evidence.evidence_id] = control_evidence
    store.findings_by_id[finding.finding_id] = finding
    artifacts = {
        "raw/diff/test-request.json": test_request,
        "raw/diff/test-response.json": test_response,
        "raw/diff/control-request.json": control_request,
        "raw/diff/control-response.json": control_response,
    }
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )
    test_execution = _execution(probe).model_copy(
        update={"evidence_refs": [test_evidence.evidence_id]}
    )
    control_execution = _execution(control).model_copy(
        update={"evidence_refs": [control_evidence.evidence_id]}
    )

    with runner._uow_factory() as unit:
        runner._confirm_findings(
            unit,
            ASSESSMENT_ID,
            [probe, control],
            [test_execution, control_execution],
            _active_rules(),
            UNIT_TEST_NOW,
        )

    confirmed = store.findings_by_id[finding.finding_id]
    assert confirmed.confidence.status is ConfidenceStatus.CONFIRMED
    assert confirmed.confidence.score == 100.0
    assert confirmed.proof.verified is True
    assert set(confirmed.proof.evidence_refs) == {
        test_evidence.evidence_id,
        control_evidence.evidence_id,
    }
    assert "FINDING_CONFIRMED" in store.event_types
    # The validator verdict is persisted as its own row, not only audited.
    assert len(store.validations) == 1
    persisted = next(iter(store.validations.values()))
    assert persisted.result.candidate_id == finding.finding_id
    assert persisted.result.verdict is ConfidenceStatus.CONFIRMED


def test_differential_control_does_not_confirm_when_the_marker_leaks() -> None:
    probe, control, canary = _differential_intents()
    test_request = b"GET /api/search?q=test HTTP/1.1"
    control_request = b"GET /api/search?q=control HTTP/1.1"
    test_response = _response_artifact(f"<html>results {canary}</html>".encode())
    control_response = _response_artifact(f"<html>cached {canary}</html>".encode())
    test_evidence = _differential_evidence(
        probe,
        request_ref="object://raw/leak/test-request.json",
        response_ref="object://raw/leak/test-response.json",
        request=test_request,
        response=test_response,
    )
    control_evidence = _differential_evidence(
        control,
        request_ref="object://raw/leak/control-request.json",
        response_ref="object://raw/leak/control-response.json",
        request=control_request,
        response=control_response,
    )
    finding = issues_to_findings(
        [
            SecurityIssue(
                check_id=CHECK_REFLECTED_XSS,
                title="User-controlled value is reflected without encoding",
                cwe="CWE-79",
                owasp_category="A03:2021 - Injection",
                confidence=ConfidenceStatus.PROBABLE,
                rationale="A controlled value was reflected verbatim.",
                remediation="Encode reflected values for the response context.",
                affected_url=test_evidence.target.url,
                affected_method="GET",
                evidence_ref=test_evidence.evidence_id,
                parameter="q",
                category="injection",
                marker=canary,
            )
        ],
        assessment_id=ASSESSMENT_ID,
    )[0]
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=_active_rules())
    store.evidence[test_evidence.evidence_id] = test_evidence
    store.evidence[control_evidence.evidence_id] = control_evidence
    store.findings_by_id[finding.finding_id] = finding
    artifacts = {
        "raw/leak/test-request.json": test_request,
        "raw/leak/test-response.json": test_response,
        "raw/leak/control-request.json": control_request,
        "raw/leak/control-response.json": control_response,
    }
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )
    test_execution = _execution(probe).model_copy(
        update={"evidence_refs": [test_evidence.evidence_id]}
    )
    control_execution = _execution(control).model_copy(
        update={"evidence_refs": [control_evidence.evidence_id]}
    )

    with runner._uow_factory() as unit:
        runner._confirm_findings(
            unit,
            ASSESSMENT_ID,
            [probe, control],
            [test_execution, control_execution],
            _active_rules(),
            UNIT_TEST_NOW,
        )

    unchanged = store.findings_by_id[finding.finding_id]
    assert unchanged.confidence.status is ConfidenceStatus.PROBABLE
    assert unchanged.proof.verified is False
    assert "FINDING_CONFIRMED" not in store.event_types
    assert store.validations == {}


def test_object_access_skill_records_a_probable_cross_identity_finding() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    request = b'{"method":"GET"}'

    def capture(profile: str, suffix: str, response: bytes, path: str) -> Evidence:
        evidence = _evidence_for_artifacts(intent, request, response, suffix=suffix)
        evidence = evidence.model_copy(
            update={
                "context": EvidenceContext(auth_profile=profile),
                "target": evidence.target.model_copy(
                    update={"url": f"{intent.target.origin}{path}"}
                ),
            }
        )
        store.evidence[evidence.evidence_id] = evidence
        artifacts[f"raw/{suffix}/request.json"] = request
        artifacts[f"raw/{suffix}/response.json"] = response
        return evidence

    artifacts: dict[str, bytes] = {}
    endpoint_evidence: dict[str, list[Evidence]] = {}
    for path, suffix in (
        ("/api/orders/ord_0001", "orders"),
        ("/api/archive/orders/ord_0001", "archive"),
    ):
        endpoint_evidence[path] = [
            capture(
                "user_a",
                f"owner-{suffix}",
                _response_artifact(b'{"order":"ord_0001","status":"shipped"}'),
                path,
            ),
            capture(
                "anonymous",
                f"anonymous-{suffix}",
                _response_artifact(b'{"error":"unauthorized"}', status=403),
                path,
            ),
            capture(
                "user_b",
                f"viewer-{suffix}",
                _response_artifact(b'{"order":"ord_0001","status":"shipped"}'),
                path,
            ),
            capture(
                "user_b",
                f"viewer-repeat-{suffix}",
                _response_artifact(b'{"order":"ord_0001","status":"delivered"}'),
                path,
            ),
        ]
    owner_profile = sample_auth_profile()
    viewer_profile = owner_profile.model_copy(
        update={
            "profile_id": "user_b",
            "session_secret_ref": "secret://assessments/asmt_001/user_b/session",
        }
    )
    store.auth_profiles[(ASSESSMENT_ID, owner_profile.profile_id)] = owner_profile
    store.auth_profiles[(ASSESSMENT_ID, viewer_profile.profile_id)] = viewer_profile
    store.auth_sessions["owner-session"] = AuthenticationResult.model_validate(
        _established(owner_profile.profile_id)["authentication"]
    )
    store.auth_sessions["viewer-session"] = AuthenticationResult.model_validate(
        _established(viewer_profile.profile_id)["authentication"]
    )
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: artifacts[key],
    )
    with FakeUnitOfWorkFactory(store)() as unit:
        unit.objects.upsert(
            assessment_id=ASSESSMENT_ID,
            object_type="orders",
            object_value="ord_0001",
            owning_profile="user_a",
            evidence_ref=endpoint_evidence["/api/orders/ord_0001"][0].evidence_id,
        )
        unit.objects.upsert(
            assessment_id=ASSESSMENT_ID,
            object_type="orders",
            object_value="ord_0001",
            owning_profile="user_a",
            evidence_ref=endpoint_evidence["/api/archive/orders/ord_0001"][0].evidence_id,
        )
        runner._record_access_findings(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)

    findings = list(store.findings_by_id.values())
    assert len(findings) == 2
    for finding in findings:
        assert finding.classification.cwe == "CWE-639"
        assert finding.confidence.status is ConfidenceStatus.PROBABLE
        assert len(finding.proof.evidence_refs) == 4
        assert finding.proof.verified is False
        endpoint = finding.affected.url.removeprefix(intent.target.origin)
        assert finding.proof.evidence_refs[0] == endpoint_evidence[endpoint][3].evidence_id
    assert "FINDING_RECORDED" in store.event_types


@pytest.mark.parametrize("source", ["object_reader", "object_store"])
def test_validator_records_verdict_and_upgrades_a_verified_hypothesis(source: str) -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    request = b'{"method":"GET"}'
    response = _response_artifact(b"<html></html>")
    evidence = _evidence_for_artifacts(intent, request, response, suffix="seed")
    store.evidence[evidence.evidence_id] = evidence
    artifacts = {"raw/seed/request.json": request, "raw/seed/response.json": response}
    with FakeUnitOfWorkFactory(store)() as unit:
        unit.tasks.create(
            Task(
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
        )
        route_id = unit.routes.upsert(
            assessment_id=ASSESSMENT_ID,
            method="GET",
            path_template="/api/search",
            evidence_ref=evidence.evidence_id,
            first_seen_at=UNIT_TEST_NOW,
            observed_url="https://shop.example.test:443/api/search?q=test",
        )
        unit.parameters.upsert(
            assessment_id=ASSESSMENT_ID,
            route_id=route_id,
            name="q",
            location="QUERY",
            observed_type="STRING",
            source="response_link",
            owning_profile="anonymous",
            evidence_ref=evidence.evidence_id,
            first_seen_at=UNIT_TEST_NOW,
        )
    # The deployed runner gets an object store and no reader; both must validate.
    objects = InMemoryObjectStore()
    objects.objects.update(artifacts)
    reads: dict[str, Any] = (
        {"object_reader": lambda key: artifacts[key]}
        if source == "object_reader"
        else {"object_store": objects}
    )
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        **reads,
    )

    assert runner.propose_hypotheses(ASSESSMENT_ID) == 1
    hypothesis = next(iter(store.hypotheses_by_id.values()))
    # Integrity-verified, scope-consistent evidence upgrades SUSPECTED to PROBABLE.
    assert hypothesis.status is ConfidenceStatus.PROBABLE
    assert len(store.validations) == 1
    record = next(iter(store.validations.values()))
    assert record.result.verdict is ConfidenceStatus.PROBABLE
    assert record.result.checks["agent_claim_ignored"] is True
    # Without an independent differential control nothing can be CONFIRMED here.
    assert record.result.checks["independent_control_present"] is False
    assert "HYPOTHESIS_VALIDATED" in store.event_types


def test_agent_loop_persists_only_evidence_backed_suspected_hypotheses() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    evidence = _evidence(intent)
    store.evidence[evidence.evidence_id] = evidence
    task = sample_task()
    with FakeUnitOfWorkFactory(store)() as unit:
        unit.tasks.create(task)
        route_id = unit.routes.upsert(
            assessment_id=ASSESSMENT_ID,
            method="GET",
            path_template="/api/search",
            evidence_ref=evidence.evidence_id,
            first_seen_at=UNIT_TEST_NOW,
            observed_url="https://shop.example.test:443/api/search?q=test",
        )
        unit.parameters.upsert(
            assessment_id=ASSESSMENT_ID,
            route_id=route_id,
            name="q",
            location="QUERY",
            observed_type="STRING",
            source="response_link",
            owning_profile="anonymous",
            evidence_ref=evidence.evidence_id,
            first_seen_at=UNIT_TEST_NOW,
        )
    runner = _runner(store, FakeWorkerClient())

    assert runner.propose_hypotheses(ASSESSMENT_ID) == 1
    hypothesis = next(iter(store.hypotheses_by_id.values()))
    assert hypothesis.status is ConfidenceStatus.SUSPECTED
    assert hypothesis.task_id == task.task_id
    assert hypothesis.evidence_refs == [evidence.evidence_id]
    assert "HYPOTHESIS_PROPOSED" in store.event_types
    # Deterministic ids make a second loop idempotent.
    assert runner.propose_hypotheses(ASSESSMENT_ID) == 0
    # The deterministic pass records agent-run provenance but no model call.
    assert len(store.agent_runs) == 1
    run = next(iter(store.agent_runs.values()))
    assert run.model_profile == "deterministic"
    assert run.status == "SUCCEEDED"
    assert store.model_calls == {}


def _hypothesis_store() -> tuple[InMemoryWorkflowStore, Phase1Runner]:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    evidence = _evidence(intent)
    store.evidence[evidence.evidence_id] = evidence
    task = sample_task()
    with FakeUnitOfWorkFactory(store)() as unit:
        unit.tasks.create(task)
        route_id = unit.routes.upsert(
            assessment_id=ASSESSMENT_ID,
            method="GET",
            path_template="/api/search",
            evidence_ref=evidence.evidence_id,
            first_seen_at=UNIT_TEST_NOW,
            observed_url="https://shop.example.test:443/api/search?q=test",
        )
        unit.parameters.upsert(
            assessment_id=ASSESSMENT_ID,
            route_id=route_id,
            name="q",
            location="QUERY",
            observed_type="STRING",
            source="response_link",
            owning_profile="anonymous",
            evidence_ref=evidence.evidence_id,
            first_seen_at=UNIT_TEST_NOW,
        )
    return store, _runner(store, FakeWorkerClient())


def test_model_backed_loop_persists_agent_run_and_model_call_provenance() -> None:
    import json

    from contracts.enums import ModelOutcome
    from contracts.fakes import FakeModelProvider
    from contracts.model import ModelResponse

    store, runner = _hypothesis_store()
    evidence_ref = next(iter(store.evidence.values())).evidence_id
    payload = {
        "hypotheses": [
            {
                "statement": "The observed surface may reflect unsanitized input.",
                "endpoint": "GET /api/",
                "evidence_refs": [evidence_ref],
            }
        ]
    }
    provider = FakeModelProvider(
        [
            ModelResponse(
                response_id="rsp_prov_001",
                request_id="req_prov_001",
                model_profile="glm",
                model_id="glm-4-plus",
                content=json.dumps(payload),
                structured_output=payload,
                input_tokens=120,
                output_tokens=40,
                latency_ms=25,
                finish_reason="stop",
                outcome=ModelOutcome.SUCCESS,
            )
        ]
    )

    assert runner.propose_hypotheses(ASSESSMENT_ID, provider) == 1

    assert len(store.agent_runs) == 1
    run = next(iter(store.agent_runs.values()))
    assert run.model_profile == "glm"
    assert run.agent_role == "PLANNER"
    assert run.status == "SUCCEEDED"
    assert run.metadata["model_used"] is True

    assert len(store.model_calls) == 1
    call = next(iter(store.model_calls.values()))
    assert call.model_profile == "glm"
    assert call.model_id == "glm-4-plus"
    assert call.input_tokens == 120
    assert call.output_tokens == 40
    assert call.latency_ms == 25
    assert call.outcome == "SUCCESS"
    assert call.request_id == "req_prov_001"
    assert call.response_id == "rsp_prov_001"


def test_failed_model_call_is_still_recorded_with_its_outcome() -> None:
    from contracts.enums import ModelOutcome
    from contracts.fakes import FakeModelProvider
    from contracts.model import ModelResponse

    provider = FakeModelProvider(
        [
            ModelResponse(
                response_id="rsp_prov_002",
                request_id="req_prov_002",
                model_profile="glm",
                model_id="glm-4-plus",
                content="",
                latency_ms=7,
                finish_reason="error",
                outcome=ModelOutcome.PROVIDER_FAILURE,
            )
        ]
    )
    store, runner = _hypothesis_store()

    # The deterministic fallback still proposes; the failed call is recorded.
    assert runner.propose_hypotheses(ASSESSMENT_ID, provider) >= 1

    assert len(store.model_calls) == 1
    call = next(iter(store.model_calls.values()))
    assert call.outcome == "PROVIDER_FAILURE"
    run = next(iter(store.agent_runs.values()))
    assert run.model_profile == "glm"
    assert run.metadata["model_used"] is False


def test_recovery_repairs_non_terminal_task_with_stored_execution_without_reexecuting() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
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
    store.executions[intent.action_id] = _execution(intent)
    worker = FakeWorkerClient()
    runner = _runner(store, worker)

    assert runner.process_assessment(ASSESSMENT_ID) == AssessmentState.COMPLETED.value
    assert worker.execute_calls == []
    assert store.tasks[intent.task_id].status is TaskStatus.SUCCEEDED
    assert store.event_types.count("ASSESSMENT_COMPLETED") == 1


def test_restart_resumes_from_committed_state_without_duplicating_work() -> None:
    rules = sample_engagement_rules()
    intents = build_intents(ASSESSMENT_ID, rules)
    store = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT, rules=rules)
    worker = FakeWorkerClient(report=_report())

    first_runner = _runner(store, worker)
    assert first_runner.run_once() == 1
    assert store.assessment.state is AssessmentState.AUTHORIZED
    assert first_runner.run_once() == 1
    assert store.assessment.state is AssessmentState.EXECUTION  # type: ignore[comparison-overlap]
    assert first_runner.run_once() == 1
    assert len(store.executions) == 1

    # Simulate process restart with a brand new runner instance over the same store.
    restarted_runner = _runner(store, worker)
    assert restarted_runner.run_once() == 1
    assert store.assessment.state is AssessmentState.COMPLETED
    assert len(store.executions) == len(intents)
    assert [str(call["action_id"]) for call in worker.execute_calls] == [
        intent.action_id for intent in intents
    ]
    assert restarted_runner.run_once() == 0
    assert len(worker.execute_calls) == len(intents)


def test_pause_during_execution_persists_result_and_defers_completion() -> None:
    from orchestrator.runner import PAUSED_SENTINEL

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]

    class PausingWorkerClient(FakeWorkerClient):
        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            result = super().execute(intent=intent)
            store.paused = True
            return result

    worker = PausingWorkerClient()
    runner = _runner(store, worker)

    assert runner.process_assessment(ASSESSMENT_ID) == PAUSED_SENTINEL
    assert store.assessment.state is AssessmentState.EXECUTION
    assert intent.action_id in {exe.action_id for exe in store.executions.values()}
    assert store.tasks[intent.task_id].status is TaskStatus.SUCCEEDED
    assert "ASSESSMENT_COMPLETED" not in store.event_types

    # Resuming finalizes without calling the worker a second time.
    store.paused = False
    assert runner.process_assessment(ASSESSMENT_ID) == AssessmentState.COMPLETED.value
    assert len(worker.execute_calls) == 1
    assert store.event_types.count("ASSESSMENT_COMPLETED") == 1


def test_concurrent_commit_for_same_action_is_idempotent() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    build_intents(ASSESSMENT_ID, rules)

    class RacingWorkerClient(FakeWorkerClient):
        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            result = super().execute(intent=intent)
            # Simulate a competing runner committing the execution while we were in flight.
            parsed = ActionIntent.model_validate(intent)
            store.executions[parsed.action_id] = _execution(parsed)
            return result

    worker = RacingWorkerClient()
    runner = _runner(store, worker)

    assert runner.run_once() == 1
    assert len(store.executions) == 1
    assert "EXECUTION_COMPLETED" not in store.event_types
    assert store.evidence == {}


def test_preflight_rejects_mismatched_assessment_id() -> None:
    from orchestrator.runner import RunnerError

    store = InMemoryWorkflowStore(
        state=AssessmentState.PREFLIGHT,
        rules=sample_engagement_rules(),
    )
    wrong_report = _report().model_copy(update={"assessment_id": "asmt_other"})
    runner = _runner(store, FakeWorkerClient(report=wrong_report))

    with pytest.raises(RunnerError, match="different assessment"):
        runner.process_assessment(ASSESSMENT_ID)
    assert store.assessment.state is AssessmentState.PREFLIGHT
    assert store.preflight is None


@pytest.mark.parametrize(
    "tamper",
    ["execution_assessment", "execution_task", "evidence_assessment", "decision_intent"],
)
def test_execute_rejects_mismatched_worker_payload_identities(tamper: str) -> None:
    from orchestrator.runner import RunnerError

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    payload = _worker_response(intent)
    if tamper == "execution_assessment":
        payload["execution"]["assessment_id"] = "asmt_other"
    elif tamper == "execution_task":
        payload["execution"]["task_id"] = "tsk_other"
    elif tamper == "evidence_assessment":
        payload["evidence"]["assessment_id"] = "asmt_other"
    elif tamper == "decision_intent":
        payload["decision"]["intent_id"] = "act_other"
    runner = _runner(store, FakeWorkerClient(response=payload))

    with pytest.raises(RunnerError, match="different"):
        runner.process_assessment(ASSESSMENT_ID)
    assert store.assessment.state is AssessmentState.EXECUTION
    assert store.executions == {}
    assert store.evidence == {}


def test_runner_locks_assessment_row_for_update_across_mutating_stages() -> None:
    locked: list[str] = []

    class TrackingUnitOfWorkFactory(FakeUnitOfWorkFactory):
        def __call__(self) -> Any:
            unit = super().__call__()
            original = unit.assessments.get_for_update

            def _tracked(assessment_id: str) -> Any:
                locked.append(assessment_id)
                return original(assessment_id)

            unit.assessments.get_for_update = _tracked  # type: ignore[method-assign]
            return unit

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT, rules=rules)
    worker = FakeWorkerClient(report=_report())
    runner = Phase1Runner(
        TrackingUnitOfWorkFactory(store),  # type: ignore[arg-type]
        worker,  # type: ignore[arg-type]
        clock=lambda: UNIT_TEST_NOW,
    )

    assert runner.run_once() == 1  # PREFLIGHT -> AUTHORIZED (1 lock)
    assert runner.run_once() == 1  # AUTHORIZED -> EXECUTION (1 lock)
    assert runner.run_once() == 1  # EXECUTION -> COMPLETED (plan + commit locks)
    assert locked == [ASSESSMENT_ID, ASSESSMENT_ID, ASSESSMENT_ID, ASSESSMENT_ID]
    assert store.assessment.state is AssessmentState.COMPLETED


def test_temporal_runtime_selection_remains_configurable_and_unchanged() -> None:
    from pathlib import Path

    from api.settings import Settings

    default_settings = Settings(
        database_url="postgresql+psycopg://u:p@localhost:5432/db",
        api_token=None,
        token_file=Path(".kairos/api-token"),
        vault_path=Path(".kairos/secrets.bin"),
        vault_key_path=Path(".kairos/secrets.key"),
        object_root=Path(".kairos/objects"),
        worker_url="http://127.0.0.1:8120",
        worker_token=None,
    )
    assert default_settings.workflow_engine == "local-durable-runner"

    temporal_settings = Settings(
        database_url="postgresql+psycopg://u:p@localhost:5432/db",
        api_token=None,
        token_file=Path(".kairos/api-token"),
        vault_path=Path(".kairos/secrets.bin"),
        vault_key_path=Path(".kairos/secrets.key"),
        object_root=Path(".kairos/objects"),
        worker_url="http://127.0.0.1:8120",
        worker_token=None,
        workflow_engine="temporal",
        temporal_address="127.0.0.1:7233",
    )
    assert temporal_settings.workflow_engine == "temporal"


def test_active_running_claim_blocks_duplicate_in_flight_worker_dispatch() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    store.tasks[intent.task_id] = Task(
        task_id=intent.task_id,
        assessment_id=ASSESSMENT_ID,
        status=TaskStatus.RUNNING,
        objective=intent.purpose,
        auth_profile_id=intent.auth_profile,
        risk_level=intent.risk_level,
        expected_evidence=[EvidenceType.HTTP_EXCHANGE],
        created_at=UNIT_TEST_NOW,
        updated_at=UNIT_TEST_NOW,
    )
    worker = FakeWorkerClient()
    runner = _runner(store, worker)

    assert runner.run_once() == 0
    assert worker.execute_calls == []
    assert store.tasks[intent.task_id].status is TaskStatus.RUNNING
    assert store.executions == {}


def test_expired_running_claim_is_reclaimed_and_completed() -> None:
    from datetime import timedelta

    from orchestrator.runner import DEFAULT_CLAIM_LEASE_GRACE_SECONDS

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    expired = UNIT_TEST_NOW - timedelta(
        seconds=intent.timeout_seconds + DEFAULT_CLAIM_LEASE_GRACE_SECONDS + 5
    )
    store.tasks[intent.task_id] = Task(
        task_id=intent.task_id,
        assessment_id=ASSESSMENT_ID,
        status=TaskStatus.RUNNING,
        objective=intent.purpose,
        auth_profile_id=intent.auth_profile,
        risk_level=intent.risk_level,
        expected_evidence=[EvidenceType.HTTP_EXCHANGE],
        created_at=expired,
        updated_at=expired,
    )
    worker = FakeWorkerClient()
    runner = _runner(store, worker)

    assert runner.run_once() == 1
    assert len(worker.execute_calls) == 1
    assert store.tasks[intent.task_id].status is TaskStatus.SUCCEEDED
    assert store.assessment.state is AssessmentState.COMPLETED


def test_worker_unavailable_releases_running_claim_for_immediate_retry() -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]

    class FlakyWorkerClient(FakeWorkerClient):
        def __init__(self) -> None:
            super().__init__()
            self.attempts = 0

        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            self.attempts += 1
            if self.attempts == 1:
                raise WorkerUnavailable("temporary outage")
            return super().execute(intent=intent)

    worker = FlakyWorkerClient()
    runner = _runner(store, worker)

    assert runner.run_once() == 0
    assert worker.attempts == 1
    assert store.tasks[intent.task_id].status is TaskStatus.PENDING
    assert store.assessment.state is AssessmentState.EXECUTION

    # Immediate retry succeeds without waiting for lease expiry.
    assert runner.run_once() == 1
    assert worker.attempts == 2
    assert store.tasks[intent.task_id].status is TaskStatus.SUCCEEDED
    assert store.assessment.state is AssessmentState.COMPLETED


def test_concurrent_runners_dispatch_pending_action_only_once() -> None:
    import threading
    from contextlib import contextmanager

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    row_lock = threading.Lock()
    entered_worker = threading.Event()
    allow_worker_finish = threading.Event()

    class LockedUnitOfWorkFactory(FakeUnitOfWorkFactory):
        @contextmanager  # type: ignore[override]
        def __call__(self) -> Any:
            with row_lock:
                yield super().__call__()

    class BlockingWorkerClient(FakeWorkerClient):
        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            entered_worker.set()
            assert allow_worker_finish.wait(timeout=5.0)
            return super().execute(intent=intent)

    worker = BlockingWorkerClient()
    factory = LockedUnitOfWorkFactory(store)
    runner_a = Phase1Runner(factory, worker, clock=lambda: UNIT_TEST_NOW)  # type: ignore[arg-type]
    runner_b = Phase1Runner(factory, worker, clock=lambda: UNIT_TEST_NOW)  # type: ignore[arg-type]

    results: dict[str, bool] = {}

    def _run_a() -> None:
        results["a"] = runner_a.process(store.row)

    thread_a = threading.Thread(target=_run_a)
    thread_a.start()
    assert entered_worker.wait(timeout=5.0)

    # While runner_a is in flight (no DB lock held), runner_b sees the active RUNNING claim.
    results["b"] = runner_b.process(store.row)
    allow_worker_finish.set()
    thread_a.join(timeout=5.0)

    assert results == {"a": True, "b": False}
    assert len(worker.execute_calls) == 1
    assert len(store.executions) == 1
    assert store.assessment.state is AssessmentState.COMPLETED


def test_stale_runner_failure_does_not_release_newer_reclaimed_claim() -> None:
    from datetime import timedelta

    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    intent = build_intents(ASSESSMENT_ID, rules)[0]
    newer_claim_time = UNIT_TEST_NOW + timedelta(seconds=60)

    class ReclaimedWhileFailingWorker(FakeWorkerClient):
        def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
            # Simulate a competing runner reclaiming the task with a newer updated_at.
            parsed = ActionIntent.model_validate(intent)
            existing = store.tasks[parsed.task_id]
            store.tasks[parsed.task_id] = existing.model_copy(
                update={"status": TaskStatus.RUNNING, "updated_at": newer_claim_time}
            )
            raise WorkerUnavailable("stale attempt failed")

    runner = _runner(store, ReclaimedWhileFailingWorker())
    assert runner.run_once() == 0
    # The newer runner's RUNNING claim must remain intact.
    assert store.tasks[intent.task_id].status is TaskStatus.RUNNING
    assert store.tasks[intent.task_id].updated_at == newer_claim_time


@pytest.mark.parametrize("mapped", [True, False])
def test_a_gap_in_the_mapping_shows_in_the_final_state(mapped: bool) -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    for intent in build_intents(ASSESSMENT_ID, rules):
        store.executions[intent.action_id] = _execution(intent)
    task = Task(
        task_id=mapping_task_id(ASSESSMENT_ID, "dnsx"),
        assessment_id=ASSESSMENT_ID,
        status=TaskStatus.SUCCEEDED if mapped else TaskStatus.FAILED,
        objective="look up names",
        auth_profile_id="anonymous",
        risk_level=RiskLevel.LOW,
        expected_evidence=[EvidenceType.TOOL_OUTPUT],
        error_code=None if mapped else ErrorCode.WORKER_FAILURE,
        limitation=None if mapped else "x" * 900,
        created_at=UNIT_TEST_NOW,
        updated_at=UNIT_TEST_NOW,
    )
    store.tasks[task.task_id] = task

    assert _runner(store, FakeWorkerClient(report=_report())).run_once() == 1
    if mapped:
        assert store.assessment.state is AssessmentState.COMPLETED
        return
    assert store.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS
    reason = store.assessment.terminal_reason
    assert reason is not None
    assert reason.startswith("asset mapping is incomplete: dnsx: x")
    assert len(reason) <= 500
    assert AssessmentState.COMPLETED_WITH_LIMITATIONS.value in TERMINAL_STATE_NAMES


def test_the_workflow_knows_every_final_state() -> None:
    """An unknown one would keep its workflow running forever."""

    assert {state.value for state in TERMINAL_ASSESSMENT_STATES} == TERMINAL_STATE_NAMES


def test_seed_intent_preserves_normal_and_exact_limit_purpose() -> None:
    from orchestrator.runner import _seed_intent

    from contracts.action import Target

    short_target = Target(origin="http://juice-shop:3000", path="/api/Challenges", method="GET")
    short_intent = _seed_intent(ASSESSMENT_ID, short_target)
    assert short_intent.purpose == (
        "Authorized passive GET /api/Challenges under anonymous through egress proxy"
    )

    # Construct path yielding purpose of exact length 300.
    prefix = "Authorized passive GET "
    suffix = " under anonymous through egress proxy"
    exact_path = "/" + "a" * (300 - len(prefix) - len(suffix) - 1)
    exact_target = Target(origin="http://juice-shop:3000", path=exact_path, method="GET")
    exact_intent = _seed_intent(ASSESSMENT_ID, exact_target)
    assert len(exact_intent.purpose) == 300
    assert not exact_intent.purpose.endswith("...")


def test_seed_intent_truncates_overlong_discovered_path_to_300_chars() -> None:
    from orchestrator.runner import _seed_intent

    from contracts.action import Target

    long_path = "/assets/" + ("segment-" * 60) + "end"
    target = Target(origin="http://juice-shop:3000", path=long_path, method="GET")
    intent = _seed_intent(ASSESSMENT_ID, target)

    assert len(intent.purpose) == 300
    assert intent.purpose.startswith("Authorized passive GET /assets/segment-")
    assert intent.purpose.endswith("...")
    # Re-validate through Pydantic model explicitly.
    validated = ActionIntent.model_validate(intent.model_dump())
    assert validated.purpose == intent.purpose


def test_seed_intent_handles_root_path_without_invalid_purpose() -> None:
    from orchestrator.runner import _seed_intent

    from contracts.action import Target

    target = Target(origin="http://juice-shop:3000", path="/", method="GET")
    intent = _seed_intent(ASSESSMENT_ID, target)
    assert intent.purpose == "Authorized passive GET / under anonymous through egress proxy"
    assert 1 <= len(intent.purpose) <= 300


def test_one_broken_scan_does_not_stop_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    store = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT, rules=_single_target_rules())
    runner = _runner(store, FakeWorkerClient())
    monkeypatch.setattr(
        FakeAssessmentRepository, "list_active", lambda self, limit: [store.row] * 2
    )
    calls: list[int] = []

    def process(row: object) -> bool:
        calls.append(1)
        if len(calls) == 1:
            raise KeyError("report")
        return True

    monkeypatch.setattr(runner, "process", process)

    assert runner.run_once() == 1
    assert len(calls) == 2


@pytest.mark.parametrize(("rotated", "count"), [(False, 1), (True, 0), (None, 0)])
def test_a_session_id_that_survives_login_is_reported_once(
    rotated: bool | None, count: int
) -> None:
    rules = _single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, rules=rules)
    profile = sample_auth_profile()
    store.auth_profiles[(ASSESSMENT_ID, profile.profile_id)] = profile
    store.auth_sessions["session"] = AuthenticationResult.model_validate(
        _established(profile.profile_id)["authentication"]
    ).model_copy(update={"session_rotated": rotated, "evidence_ids": ["ev_init", "ev_login"]})
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(),
        clock=lambda: UNIT_TEST_NOW,  # type: ignore[arg-type]
        object_reader=lambda key: b"",
    )
    with FakeUnitOfWorkFactory(store)() as unit:
        for _ in range(2):
            runner._record_access_findings(unit, ASSESSMENT_ID, rules, UNIT_TEST_NOW)

    findings = list(store.findings_by_id.values())
    assert len(findings) == count
    for finding in findings:
        assert finding.classification.cwe == "CWE-384"
        assert finding.confidence.status is ConfidenceStatus.PROBABLE
        assert finding.proof.evidence_refs == ["ev_init", "ev_login"]
