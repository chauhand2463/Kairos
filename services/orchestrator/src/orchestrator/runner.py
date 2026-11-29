"""Durable local Phase 1 runner backed by PostgreSQL and the worker control API."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from evidence.hashing import canonical_json_bytes, sha256_hex

from aihacker_database import AssessmentRow, UnitOfWorkFactory, record_intent
from contracts.action import ActionIntent, Target
from contracts.api_models import PreflightReport
from contracts.assessment import EngagementRules
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    TERMINAL_TASK_STATUSES,
    ActionType,
    AssessmentState,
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
from orchestrator.discovery import MAX_DISCOVERY_TARGETS, discover_passive_targets
from orchestrator.state_machine import (
    InvalidAssessmentTransition,
    next_phase1_state,
    require_transition,
)
from orchestrator.worker_client import WorkerClient, WorkerUnavailable

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


class RunnerError(RuntimeError):
    """Raised when the runner cannot make safe progress."""


def deterministic_id(prefix: str, *parts: object) -> str:
    digest = sha256_hex(canonical_json_bytes(list(parts)))[:20]
    return f"{prefix}_{digest}"


def build_intent(assessment_id: str, rules: EngagementRules) -> ActionIntent:
    """Build the one deterministic, passive probe used by the walking skeleton."""

    concrete = [origin for origin in rules.target.origins if "*" not in origin]
    if not concrete:
        raise RunnerError("no explicit origin is available for the Phase 1 probe")
    origin = sorted(concrete)[0]
    path = next(
        (
            value
            for value in rules.target.allowed_paths
            if value != "/" and not value.startswith("/admin")
        ),
        "/",
    )
    return ActionIntent(
        action_id=deterministic_id("act", assessment_id, "phase1-probe"),
        assessment_id=assessment_id,
        task_id=deterministic_id("tsk", assessment_id, "phase1-probe"),
        action_type=ActionType.HTTP_REQUEST,
        target=Target(origin=origin, path=path, method="GET"),
        auth_profile="anonymous",
        risk_level=RiskLevel.PASSIVE,
        purpose="Phase 1 authorized black-box HTTP probe through egress proxy",
        expected_evidence=["http_exchange"],
        timeout_seconds=15,
    )


def build_intents(
    assessment_id: str,
    rules: EngagementRules,
    *,
    limit: int = MAX_DISCOVERY_TARGETS,
) -> list[ActionIntent]:
    """Build the deterministic, bounded passive GET set for an assessment."""

    targets = discover_passive_targets(rules, limit=limit)
    if not targets:
        raise RunnerError("no concrete in-scope path is available for passive discovery")
    return [
        ActionIntent(
            action_id=deterministic_id(
                "act", assessment_id, "passive", target.origin, target.path, target.method
            ),
            assessment_id=assessment_id,
            task_id=deterministic_id(
                "tsk", assessment_id, "passive", target.origin, target.path, target.method
            ),
            action_type=ActionType.HTTP_REQUEST,
            target=target,
            auth_profile="anonymous",
            risk_level=RiskLevel.PASSIVE,
            purpose=f"Authorized passive GET {target.path} through egress proxy",
            expected_evidence=["http_exchange"],
            timeout_seconds=15,
        )
        for target in targets
    ]


class Phase1Runner:
    """Advance one non-terminal assessment per requested unit of work."""

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        worker: WorkerClient,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._worker = worker
        self._clock = clock or (lambda: datetime.now(UTC))

    def run_once(self, *, limit: int = 50) -> int:
        """Process up to ``limit`` assessments once; return the number advanced."""

        with self._uow_factory() as unit:
            rows = unit.assessments.list_active(limit=limit)
        advanced = 0
        for row in rows:
            try:
                if self.process(row):
                    advanced += 1
            except (RunnerError, WorkerUnavailable, InvalidAssessmentTransition) as exc:
                logger.warning("runner skipped %s: %s", row.assessment.assessment_id, exc)
        return advanced

    def run_forever(self, *, poll_seconds: float = 1.0) -> None:
        """Poll the durable store; a restart resumes without duplicating work."""

        while True:
            advanced = self.run_once()
            if advanced == 0:
                time.sleep(poll_seconds)

    def process(self, row: AssessmentRow) -> bool:
        state = row.assessment.state
        if row.paused:
            return False
        if next_phase1_state(state) is None:
            return False
        if state is AssessmentState.PREFLIGHT:
            return self._preflight(row)
        if state is AssessmentState.AUTHORIZED:
            return self._prepare_execution(row)
        if state is AssessmentState.EXECUTION:
            return self._execute(row)
        return False

    # ------------------------------------------------------------------ stages
    def _preflight(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
        try:
            intent = build_intent(assessment_id, rules)
        except RunnerError:
            return self._block(
                assessment_id,
                AssessmentState.PREFLIGHT,
                "no explicit scheme://host:port origin is available",
                "PREFLIGHT_FAILED",
                ErrorCode.SCOPE_VIOLATION,
            )
        response = self._worker.preflight(
            assessment_id=assessment_id,
            origin=intent.target.origin,
        )
        report = PreflightReport.model_validate(response["report"])
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.PREFLIGHT:
                return False
            unit.assessments.set_preflight(assessment_id, report.model_dump(mode="json"))
            if not report.passed:
                reason = "; ".join(check.detail for check in report.checks if not check.passed)
                self._transition(
                    unit,
                    assessment_id,
                    expected=[AssessmentState.PREFLIGHT],
                    new=AssessmentState.BLOCKED,
                    reason=reason,
                    now=now,
                    finished=True,
                )
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "PREFLIGHT_FAILED",
                    {"passed": False, "reason": reason},
                )
                return True
            self._transition(
                unit,
                assessment_id,
                expected=[AssessmentState.PREFLIGHT],
                new=AssessmentState.AUTHORIZED,
                now=now,
            )
            self._event(unit, assessment_id, now, "PREFLIGHT_PASSED", {"passed": True})
        return True

    def _prepare_execution(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
        intents = build_intents(assessment_id, rules)
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.AUTHORIZED:
                return False
            for intent in intents:
                if unit.tasks.get_by_task_id(intent.task_id) is not None:
                    continue
                task = Task(
                    task_id=intent.task_id,
                    assessment_id=assessment_id,
                    status=TaskStatus.PENDING,
                    objective=intent.purpose,
                    auth_profile_id=intent.auth_profile,
                    risk_level=intent.risk_level,
                    expected_evidence=[EvidenceType.HTTP_EXCHANGE],
                    created_at=now,
                    updated_at=now,
                )
                unit.tasks.create(task)
                record_intent(unit, intent, now=now)
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "TASK_STATUS_CHANGED",
                    {"task_id": intent.task_id, "from": "NONE", "to": TaskStatus.PENDING.value},
                )
            self._event(
                unit,
                assessment_id,
                now,
                "PASSIVE_TARGETS_DISCOVERED",
                {
                    "count": len(intents),
                    "paths": [intent.target.path for intent in intents],
                },
            )
            self._transition(
                unit,
                assessment_id,
                expected=[AssessmentState.AUTHORIZED],
                new=AssessmentState.EXECUTION,
                now=now,
            )
        return True

    def _execute(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
        intents = build_intents(assessment_id, rules)
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.EXECUTION:
                return False
            stored = [unit.executions.get_by_action_id(intent.action_id) for intent in intents]
            for intent, execution in zip(intents, stored, strict=True):
                task = unit.tasks.get_by_task_id(intent.task_id)
                if task is None:
                    raise RunnerError("execution state reached without a committed task")
                if execution is not None and task.status not in TERMINAL_TASK_STATUSES:
                    self._record_intent_outcome(
                        unit,
                        assessment_id,
                        intent,
                        False,
                        execution,
                        None,
                        None,
                        now,
                    )
            if all(execution is not None for execution in stored):
                self._complete(unit, assessment_id, intents, stored, now)
                return True
            pending = next(
                intent
                for intent, execution in zip(intents, stored, strict=True)
                if execution is None
            )
            if unit.tasks.get_by_task_id(pending.task_id) is None:
                raise RunnerError("execution state reached without a committed task")

        response = self._worker.execute(intent=pending.model_dump(mode="json"))
        execution = ExecutionResult.model_validate(response["execution"])
        evidence = (
            None
            if response.get("evidence") is None
            else Evidence.model_validate(response["evidence"])
        )
        decision = PolicyDecision.model_validate(response["decision"])
        if execution.action_id != pending.action_id:
            raise RunnerError("worker returned an execution for a different action")

        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.EXECUTION:
                return False
            if unit.tasks.get_by_task_id(pending.task_id) is None:
                raise RunnerError("committed task disappeared during execution")
            if unit.executions.get_by_action_id(pending.action_id) is not None:
                return True
            unit.executions.create(execution)
            if evidence is not None:
                unit.evidence.create(evidence)
            self._record_intent_outcome(
                unit,
                assessment_id,
                pending,
                False,
                execution,
                evidence,
                decision,
                now,
            )
            all_executions = [
                unit.executions.get_by_action_id(intent.action_id) for intent in intents
            ]
            self._complete(unit, assessment_id, intents, all_executions, now)
        return True

    def _record_intent_outcome(
        self,
        unit: Any,
        assessment_id: str,
        intent: ActionIntent,
        task_already_terminal: bool,
        execution: ExecutionResult,
        evidence: Evidence | None,
        decision: PolicyDecision | None,
        now: datetime,
    ) -> None:
        succeeded = execution.status is ExecutionStatus.SUCCEEDED
        new_task_status = (
            TaskStatus.SUCCEEDED
            if succeeded
            else TaskStatus.BLOCKED
            if execution.status is ExecutionStatus.BLOCKED
            else TaskStatus.FAILED
        )
        if not task_already_terminal:
            unit.tasks.update_status(
                intent.task_id,
                new_task_status,
                error_code=execution.error_code,
            )
            self._event(
                unit,
                assessment_id,
                now,
                "TASK_STATUS_CHANGED",
                {
                    "task_id": intent.task_id,
                    "from": TaskStatus.PENDING.value,
                    "to": new_task_status.value,
                },
            )
        if decision is not None:
            self._event(
                unit,
                assessment_id,
                now,
                "POLICY_DECISION",
                {
                    "decision": decision.decision.value,
                    "reasons": list(decision.reasons),
                    "intent_id": decision.intent_id,
                },
            )
        self._event(
            unit,
            assessment_id,
            now,
            "EXECUTION_COMPLETED",
            {
                "execution_id": execution.execution_id,
                "status": execution.status.value,
                "http_status": execution.http_status,
            },
        )
        if evidence is not None:
            self._event(
                unit,
                assessment_id,
                now,
                "EVIDENCE_CAPTURED",
                {"evidence_id": evidence.evidence_id, "sha256": evidence.integrity.request_hash},
            )

    def _complete(
        self,
        unit: Any,
        assessment_id: str,
        intents: list[ActionIntent],
        executions: list[ExecutionResult | None],
        now: datetime,
    ) -> None:
        if any(execution is None for execution in executions) or len(executions) != len(intents):
            return
        results = [execution for execution in executions if execution is not None]
        failed = next(
            (
                execution
                for execution in results
                if execution.status is not ExecutionStatus.SUCCEEDED
            ),
            None,
        )
        new_state = AssessmentState.FAILED if failed is not None else AssessmentState.COMPLETED
        reason: str | None = None
        if failed is not None:
            reason = (
                failed.error_code.value
                if failed.error_code is not None
                else "passive discovery execution did not succeed"
            )
        self._transition(
            unit,
            assessment_id,
            expected=[AssessmentState.EXECUTION],
            new=new_state,
            reason=reason,
            now=now,
            finished=True,
        )
        self._event(
            unit,
            assessment_id,
            now,
            "ASSESSMENT_FAILED" if failed is not None else "ASSESSMENT_COMPLETED",
            {"state": new_state.value, "reason": reason, "executions": len(results)},
        )

    # ------------------------------------------------------------------ helpers
    def _block(
        self,
        assessment_id: str,
        state: AssessmentState,
        reason: str,
        event_type: str,
        error_code: ErrorCode,
    ) -> bool:
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not state:
                return False
            self._transition(
                unit,
                assessment_id,
                expected=[state],
                new=AssessmentState.BLOCKED,
                reason=f"{error_code.value}: {reason}",
                now=now,
                finished=True,
            )
            self._event(unit, assessment_id, now, event_type, {"reason": reason})
        return True

    def _transition(
        self,
        unit: Any,
        assessment_id: str,
        *,
        expected: list[AssessmentState],
        new: AssessmentState,
        reason: str | None = None,
        now: datetime,
        finished: bool = False,
    ) -> None:
        current = unit.assessments.get(assessment_id)
        if current is None:
            raise RunnerError(f"assessment {assessment_id!r} does not exist")
        require_transition(current.assessment.state, new)
        unit.assessments.transition(
            assessment_id,
            expected=expected,
            new_state=new,
            terminal_reason=reason,
            finished_at=now if finished or new in TERMINAL_ASSESSMENT_STATES else None,
        )
        self._event(
            unit,
            assessment_id,
            now,
            "ASSESSMENT_STATE_CHANGED",
            {"from": current.assessment.state.value, "to": new.value, "reason": reason},
        )

    @staticmethod
    def _event(
        unit: Any,
        assessment_id: str,
        now: datetime,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        unit.audit.append(
            event_type=event_type,
            actor="runner",
            action=event_type.lower(),
            timestamp=now,
            assessment_id=assessment_id,
            payload=payload,
        )
        unit.outbox.append(
            assessment_id=assessment_id,
            event_type=event_type,
            payload=payload,
            created_at=now,
        )
