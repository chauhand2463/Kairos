"""Ordered outbox relay and in-process subscribers for live assessment events."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from aihacker_database import UnitOfWorkFactory
from contracts.api_models import OutboxMessage

logger = logging.getLogger(__name__)


class EventHub:
    """Poll the durable outbox and fan messages out to assessment subscribers.

    The database remains the source of truth. WebSocket clients subscribe first,
    replay from ``since_seq``, then consume this stream with sequence dedupe. An
    event appended between those two steps is delivered once, in order.
    """

    def __init__(self, uow_factory: UnitOfWorkFactory, interval: float = 0.25) -> None:
        self._uow_factory = uow_factory
        self._interval = interval
        self._subscribers: dict[str, set[asyncio.Queue[OutboxMessage]]] = {}
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="kairos-outbox-relay")

    async def stop(self) -> None:
        if self._task is None:
            return
        self._task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._task
        self._task = None

    @asynccontextmanager
    async def subscribe(self, assessment_id: str) -> AsyncIterator[asyncio.Queue[OutboxMessage]]:
        queue: asyncio.Queue[OutboxMessage] = asyncio.Queue()
        async with self._lock:
            self._subscribers.setdefault(assessment_id, set()).add(queue)
        try:
            yield queue
        finally:
            async with self._lock:
                queues = self._subscribers.get(assessment_id)
                if queues is not None:
                    queues.discard(queue)
                    if not queues:
                        del self._subscribers[assessment_id]

    async def _run(self) -> None:
        while True:
            try:
                await self._poll_once()
            except asyncio.CancelledError:
                raise
            except Exception:  # pragma: no cover - continuity of the relay matters
                logger.exception("outbox relay poll failed; retrying")
            await asyncio.sleep(self._interval)

    async def _poll_once(self) -> None:
        messages = await asyncio.to_thread(self._read_pending)
        if messages:
            async with self._lock:
                for message in messages:
                    for queue in self._subscribers.get(message.assessment_id, ()):
                        queue.put_nowait(message)
            await asyncio.to_thread(self._mark_published, [m.event_id for m in messages])

    def _read_pending(self) -> list[OutboxMessage]:
        with self._uow_factory() as unit:
            return [
                OutboxMessage.model_validate(message) for message in unit.outbox.pending(limit=500)
            ]

    def _mark_published(self, event_ids: list[str]) -> None:
        with self._uow_factory() as unit:
            unit.outbox.mark_published(event_ids, published_at=datetime.now(UTC))
