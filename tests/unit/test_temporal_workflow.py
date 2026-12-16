"""Temporal workflow tests using the time-skipping test environment.

These tests exercise the deterministic workflow and its signals through a
real Temporal test server. Activities are stubs here; the real activity
wiring is covered separately with the Phase 1 runner and database fakes.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from orchestrator.temporal_workflow import AssessmentWorkflow
from temporalio import activity
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

TASK_QUEUE = "test-assessments"


class StubActivities:
    def __init__(self, states: list[str], *, block_first: bool = False) -> None:
        self.states = states
        self.block_first = block_first
        self.calls = 0
        self.cancellations: list[tuple[str, str]] = []
        self.entered = threading.Event()
        self.release = threading.Event()

    @activity.defn(name="advance_assessment")
    def advance_assessment(self, assessment_id: str) -> str:
        self.calls += 1
        if self.block_first and self.calls == 1:
            self.entered.set()
            if not self.release.wait(timeout=15):
                raise RuntimeError("test gate was never released")
        index = min(self.calls - 1, len(self.states) - 1)
        return self.states[index]

    @activity.defn(name="record_cancellation")
    def record_cancellation(self, assessment_id: str, reason: str) -> str:
        self.cancellations.append((assessment_id, reason))
        return "CANCELLED"


async def _wait_for(
    predicate: Callable[[], Awaitable[bool]], *, attempts: int = 200, delay: float = 0.02
) -> None:
    for _ in range(attempts):
        if await predicate():
            return
        await asyncio.sleep(delay)
    raise AssertionError("condition was not reached before timeout")


@pytest.fixture
def activity_executor() -> Iterator[ThreadPoolExecutor]:
    executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="temporal-test")
    try:
        yield executor
    finally:
        executor.shutdown(wait=True)


def _worker(env: WorkflowEnvironment, stub: StubActivities, executor: ThreadPoolExecutor) -> Worker:
    return Worker(
        env.client,
        task_queue=TASK_QUEUE,
        workflows=[AssessmentWorkflow],
        activities=[stub.advance_assessment, stub.record_cancellation],
        activity_executor=executor,
    )


async def test_workflow_advances_to_terminal_state(activity_executor: ThreadPoolExecutor) -> None:
    env = await WorkflowEnvironment.start_time_skipping()
    try:
        stub = StubActivities(["PREFLIGHT", "AUTHORIZED", "EXECUTION", "COMPLETED"])
        async with _worker(env, stub, activity_executor):
            handle = await env.client.start_workflow(
                AssessmentWorkflow.run,
                args=["asmt_workflow_done", 30.0],
                id="wf-test-complete",
                task_queue=TASK_QUEUE,
            )
            assert await handle.result() == "COMPLETED"
        assert stub.calls == 4
        assert stub.cancellations == []
    finally:
        await env.shutdown()


async def test_pause_signal_stops_progress_until_resume(
    activity_executor: ThreadPoolExecutor,
) -> None:
    env = await WorkflowEnvironment.start_time_skipping()
    try:
        stub = StubActivities(["PREFLIGHT", "COMPLETED"], block_first=True)
        async with _worker(env, stub, activity_executor):
            handle = await env.client.start_workflow(
                AssessmentWorkflow.run,
                args=["asmt_workflow_pause", 30.0],
                id="wf-test-pause",
                task_queue=TASK_QUEUE,
            )
            await asyncio.to_thread(stub.entered.wait, 15)
            await handle.signal("pause")
            await _wait_for(lambda: handle.query("paused"))
            stub.release.set()
            # Give the workflow task loop a chance to (incorrectly) advance.
            await asyncio.sleep(0.15)
            assert stub.calls == 1
            assert await handle.query("paused") is True
            await handle.signal("resume")
            assert await handle.result() == "COMPLETED"
        assert stub.calls == 2
        assert stub.cancellations == []
    finally:
        await env.shutdown()


async def test_cancel_signal_records_terminal_cancellation(
    activity_executor: ThreadPoolExecutor,
) -> None:
    env = await WorkflowEnvironment.start_time_skipping()
    try:
        stub = StubActivities(["PREFLIGHT", "COMPLETED"], block_first=True)
        async with _worker(env, stub, activity_executor):
            handle = await env.client.start_workflow(
                AssessmentWorkflow.run,
                args=["asmt_workflow_cancel", 30.0],
                id="wf-test-cancel",
                task_queue=TASK_QUEUE,
            )
            await asyncio.to_thread(stub.entered.wait, 15)
            await handle.signal("cancel", "operator stopped")
            await _wait_for(lambda: handle.query("cancelled"))
            stub.release.set()
            assert await handle.result() == "CANCELLED"
        assert stub.cancellations == [("asmt_workflow_cancel", "operator stopped")]
    finally:
        await env.shutdown()


async def test_paused_activity_sentinel_waits_for_resume_signal(
    activity_executor: ThreadPoolExecutor,
) -> None:
    env = await WorkflowEnvironment.start_time_skipping()
    try:
        # Simulate a lost pause signal: the activity observes the durable
        # database pause flag and returns PAUSED; the workflow must idle, not
        # advance or hot-loop, until the resume signal arrives.
        stub = StubActivities(["PAUSED", "COMPLETED"])
        async with _worker(env, stub, activity_executor):
            handle = await env.client.start_workflow(
                AssessmentWorkflow.run,
                args=["asmt_workflow_db_pause", 0.5],
                id="wf-test-db-pause",
                task_queue=TASK_QUEUE,
            )
            await _wait_for(lambda: handle.query("paused"))
            await asyncio.sleep(0.2)
            assert stub.calls == 1
            await handle.signal("resume")
            assert await handle.result() == "COMPLETED"
        assert stub.calls == 2
    finally:
        await env.shutdown()
