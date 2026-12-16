"""Activity boundary tests for the Temporal worker."""

from __future__ import annotations

from typing import Any, cast

from orchestrator.runner import PAUSED_SENTINEL, Phase1Runner
from orchestrator.temporal_activities import AssessmentActivities

from aihacker_database import UnitOfWorkFactory
from contracts.enums import AssessmentState
from tests.unit.phase1_fakes import FakeUnitOfWorkFactory, InMemoryWorkflowStore
from tests.unit.test_orchestrator_runner import FakeWorkerClient


def _runner(store: InMemoryWorkflowStore) -> Phase1Runner:
    return Phase1Runner(
        cast("UnitOfWorkFactory", FakeUnitOfWorkFactory(store)),
        cast("Any", FakeWorkerClient()),
    )


class _StubRunner:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def process_assessment(self, assessment_id: str) -> str:
        self.calls.append(assessment_id)
        return AssessmentState.COMPLETED.value


def test_advance_activity_delegates_to_runner_and_reports_state() -> None:
    store = InMemoryWorkflowStore()
    stub_runner = _StubRunner()
    activities = AssessmentActivities(
        cast("Phase1Runner", stub_runner),
        cast("UnitOfWorkFactory", FakeUnitOfWorkFactory(store)),
    )

    state = activities.advance_assessment(store.assessment_id)

    assert state == AssessmentState.COMPLETED.value
    assert stub_runner.calls == [store.assessment_id]


def test_paused_assessment_returns_paused_sentinel_without_progress() -> None:
    store = InMemoryWorkflowStore(state=AssessmentState.EXECUTION, paused=True)
    runner = _runner(store)

    assert runner.process_assessment(store.assessment_id) == PAUSED_SENTINEL
    assert store.assessment.state is AssessmentState.EXECUTION


def test_record_cancellation_is_idempotent_and_records_audit_and_outbox() -> None:
    store = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT)
    activities = AssessmentActivities(
        _runner(store), cast("UnitOfWorkFactory", FakeUnitOfWorkFactory(store))
    )

    first = activities.record_cancellation(store.assessment_id, "operator stopped")
    second = activities.record_cancellation(store.assessment_id, "operator stopped")

    assert first == AssessmentState.CANCELLED.value
    assert second == AssessmentState.CANCELLED.value
    assert store.assessment.state is AssessmentState.CANCELLED
    assert store.paused is False
    assert store.assessment.terminal_reason == "operator stopped"
    assert [event["event_type"] for event in store.audit] == ["ASSESSMENT_CANCELLED"]
    assert store.event_types == ["ASSESSMENT_CANCELLED"]
    assert store.outbox[0]["payload"]["reason"] == "operator stopped"
