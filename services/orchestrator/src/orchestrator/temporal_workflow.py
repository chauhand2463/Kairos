"""Deterministic Temporal assessment workflow (ADR 002).

This module contains workflow code only. It must not read the clock, use
randomness, touch the database/network or import I/O-bearing packages. Every
external effect runs in an activity defined in ``temporal_activities``.
"""

from __future__ import annotations

import contextlib
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy

TERMINAL_STATE_NAMES = frozenset(
    {
        "COMPLETED",
        "COMPLETED_WITH_LIMITATIONS",
        "PARTIAL_FAILURE",
        "BLOCKED",
        "FAILED",
        "CANCELLED",
    }
)
PAUSED_STATE_NAME = "PAUSED"
ADVANCE_ACTIVITY = "advance_assessment"
CANCEL_ACTIVITY = "record_cancellation"
DEFAULT_POLL_SECONDS = 1.0


@workflow.defn
class AssessmentWorkflow:
    """Owns one assessment lifecycle until it reaches an explicit terminal state.

    Signals only set flags; all I/O, including the state transition, is done by
    activities that reuse the Phase 1 state machine and idempotency keys.
    """

    def __init__(self) -> None:
        self._paused = False
        self._cancelled = False
        self._cancel_reason = ""

    @workflow.signal
    def pause(self) -> None:
        self._paused = True

    @workflow.signal
    def resume(self) -> None:
        self._paused = False

    @workflow.signal
    def cancel(self, reason: str = "Cancelled by workflow signal") -> None:
        self._cancelled = True
        self._cancel_reason = reason

    @workflow.query
    def paused(self) -> bool:
        return self._paused

    @workflow.query
    def cancelled(self) -> bool:
        return self._cancelled

    @workflow.run
    async def run(self, assessment_id: str, poll_seconds: float = DEFAULT_POLL_SECONDS) -> str:
        retry_policy = RetryPolicy(
            initial_interval=timedelta(seconds=1),
            backoff_coefficient=2.0,
            maximum_interval=timedelta(seconds=30),
            maximum_attempts=3,
            non_retryable_error_types=["RunnerError"],
        )
        poll = timedelta(seconds=max(0.05, poll_seconds))
        while True:
            if self._cancelled:
                await workflow.execute_activity(
                    CANCEL_ACTIVITY,
                    args=[assessment_id, self._cancel_reason],
                    start_to_close_timeout=timedelta(seconds=30),
                    retry_policy=retry_policy,
                    result_type=str,
                )
                return "CANCELLED"
            if self._paused:
                # The workflow stays idle while paused; the reconciler queries
                # this flag and replays resume if an operator signal was lost.
                await workflow.wait_condition(lambda: not self._paused or self._cancelled)
                continue
            state: str = await workflow.execute_activity(
                ADVANCE_ACTIVITY,
                assessment_id,
                start_to_close_timeout=timedelta(seconds=120),
                retry_policy=retry_policy,
                result_type=str,
            )
            if state == PAUSED_STATE_NAME:
                self._paused = True
                continue
            if state in TERMINAL_STATE_NAMES:
                return state
            with contextlib.suppress(TimeoutError):
                await workflow.wait_condition(
                    lambda: self._paused or self._cancelled,
                    timeout=poll,
                )
