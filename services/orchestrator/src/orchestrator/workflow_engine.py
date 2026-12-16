"""Temporal client adapter behind the WorkflowEngine protocol.

The Application API endpoints are synchronous. This adapter owns one small
background asyncio loop and one lazily connected Temporal client so lifecycle
signals are delivered without blocking request threads. The PostgreSQL record
remains the source of truth: signal failures are logged and left for the
Temporal worker reconciler rather than rolling back committed state.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

from temporalio.client import Client
from temporalio.common import WorkflowIDReusePolicy
from temporalio.exceptions import WorkflowAlreadyStartedError
from temporalio.service import RPCError, RPCStatusCode

from orchestrator.temporal_workflow import (
    DEFAULT_POLL_SECONDS,
    AssessmentWorkflow,
)

logger = logging.getLogger(__name__)

TASK_QUEUE = "kairos-assessments"
DEFAULT_NAMESPACE = "default"


def workflow_id_for(assessment_id: str) -> str:
    return f"kairos-assessment-{assessment_id}"


async def start_assessment_workflow(
    client: Client,
    assessment_id: str,
    *,
    task_queue: str = TASK_QUEUE,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
) -> None:
    """Start the deterministic workflow once; duplicate starts are harmless."""

    try:
        await client.start_workflow(
            AssessmentWorkflow.run,
            args=[assessment_id, poll_seconds],
            id=workflow_id_for(assessment_id),
            task_queue=task_queue,
            id_reuse_policy=WorkflowIDReusePolicy.ALLOW_DUPLICATE,
            execution_timeout=timedelta(hours=24),
        )
    except WorkflowAlreadyStartedError:
        logger.debug("workflow already started for %s", assessment_id)


async def ensure_assessment_workflow(
    client: Client,
    assessment_id: str,
    *,
    task_queue: str = TASK_QUEUE,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    db_paused: bool = False,
) -> bool:
    """Start a workflow if missing, and recover a lost resume signal.

    Returns True when this call attempted a start (whether new or existing).
    The query does not append to workflow history; a resume signal is sent only
    when the durable database says the assessment is unpaused while the
    workflow still reports its local pause flag set.
    """

    try:
        await client.start_workflow(
            AssessmentWorkflow.run,
            args=[assessment_id, poll_seconds],
            id=workflow_id_for(assessment_id),
            task_queue=task_queue,
            id_reuse_policy=WorkflowIDReusePolicy.ALLOW_DUPLICATE,
            execution_timeout=timedelta(hours=24),
        )
        return True
    except WorkflowAlreadyStartedError:
        logger.debug("workflow already started for %s", assessment_id)
    if db_paused:
        return True
    handle = client.get_workflow_handle(workflow_id_for(assessment_id))
    try:
        paused = await handle.query("paused")
        if paused:
            await handle.signal("resume")
            logger.info("re-sent resume signal for %s after reconciler check", assessment_id)
    except RPCError as exc:
        logger.debug("workflow state query failed for %s: %s", assessment_id, exc)
    return True


class TemporalWorkflowEngine:
    """Synchronous WorkflowEngine backed by a Temporal client loop thread."""

    def __init__(
        self,
        address: str,
        *,
        namespace: str = DEFAULT_NAMESPACE,
        task_queue: str = TASK_QUEUE,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._address = address
        self._namespace = namespace
        self._task_queue = task_queue
        self._poll_seconds = poll_seconds
        self._timeout_seconds = timeout_seconds
        self._client: Client | None = None
        self._client_lock = asyncio.Lock()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._run_loop, name="kairos-temporal-client", daemon=True
        )
        self._thread.start()

    @property
    def engine_name(self) -> str:
        return "temporal"

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    async def _client_async(self) -> Client:
        if self._client is None:
            async with self._client_lock:
                if self._client is None:
                    self._client = await Client.connect(
                        self._address,
                        namespace=self._namespace,
                        connect_timeout=timedelta(seconds=self._timeout_seconds),
                    )
        return self._client

    def _submit(self, operation: Callable[[Client], Awaitable[Any]]) -> None:
        async def _runner() -> Any:
            client = await self._client_async()
            return await operation(client)

        future = asyncio.run_coroutine_threadsafe(_runner(), self._loop)
        future.result(timeout=self._timeout_seconds)

    def _signal(self, assessment_id: str, signal_name: str, *args: object) -> None:
        async def _operation(client: Client) -> None:
            handle = client.get_workflow_handle(workflow_id_for(assessment_id))
            try:
                await handle.signal(signal_name, *args)
            except RPCError as exc:
                if exc.status is RPCStatusCode.NOT_FOUND:
                    logger.debug(
                        "workflow for %s not found while signalling %s", assessment_id, signal_name
                    )
                    return
                raise

        self._submit(_operation)

    def start_assessment(self, assessment_id: str) -> None:
        self._submit(
            lambda client: start_assessment_workflow(
                client,
                assessment_id,
                task_queue=self._task_queue,
                poll_seconds=self._poll_seconds,
            )
        )

    def signal_pause(self, assessment_id: str) -> None:
        self._signal(assessment_id, "pause")

    def signal_resume(self, assessment_id: str) -> None:
        self._signal(assessment_id, "resume")

    def signal_cancel(self, assessment_id: str, reason: str) -> None:
        self._signal(assessment_id, "cancel", reason)

    def close(self) -> None:
        if not self._thread.is_alive():
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=self._timeout_seconds)
        if not self._loop.is_closed():
            self._loop.close()
