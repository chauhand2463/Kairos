"""Activities for the deterministic Temporal assessment workflow."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from temporalio import activity

from aihacker_database import UnitOfWorkFactory
from contracts.enums import TERMINAL_ASSESSMENT_STATES, AssessmentState
from orchestrator.mapping import stop_mapping
from orchestrator.runner import Phase1Runner


class AssessmentActivities:
    """External effects for one workflow, executed outside workflow history."""

    def __init__(self, runner: Phase1Runner, uow_factory: UnitOfWorkFactory) -> None:
        self._runner = runner
        self._uow_factory = uow_factory

    @activity.defn(name="advance_assessment")
    def advance_assessment(self, assessment_id: str) -> str:
        """Advance the assessment by one idempotent unit of work."""

        return self._runner.process_assessment(assessment_id)

    @activity.defn(name="record_cancellation")
    def record_cancellation(self, assessment_id: str, reason: str) -> str:
        """Ensure a cancelled workflow leaves an explicit terminal record."""

        now = datetime.now(UTC)
        reason_text = reason or "Cancelled by workflow signal"
        with self._uow_factory() as unit:
            row = unit.assessments.get(assessment_id)
            if row is None:
                return AssessmentState.CANCELLED.value
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                return row.assessment.state.value
            previous = row.assessment.state
            payload: dict[str, Any] = {
                "reason": reason_text,
                "from": previous.value,
                "to": AssessmentState.CANCELLED.value,
            }
            unit.assessments.transition(
                assessment_id,
                expected=[previous],
                new_state=AssessmentState.CANCELLED,
                terminal_reason=reason_text,
                paused=False,
                finished_at=now,
            )
            stop_mapping(unit, assessment_id, now)
            unit.audit.append(
                event_type="ASSESSMENT_CANCELLED",
                actor="workflow",
                action="cancel_assessment",
                timestamp=now,
                assessment_id=assessment_id,
                payload=payload,
            )
            unit.outbox.append(
                assessment_id=assessment_id,
                event_type="ASSESSMENT_CANCELLED",
                payload=payload,
                created_at=now,
            )
        return AssessmentState.CANCELLED.value
