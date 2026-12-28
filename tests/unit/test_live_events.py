"""The live stream must not lose an event when the client talks at the same moment."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

from api.routers.events import stream_events

from contracts.api_models import OutboxMessage
from tests.unit.phase1_fakes import UNIT_TEST_NOW


async def test_an_event_is_sent_when_the_client_sends_a_frame_at_once() -> None:
    queue: asyncio.Queue[OutboxMessage] = asyncio.Queue()
    queue.put_nowait(
        OutboxMessage(
            event_id="evt_1",
            assessment_id="asmt_001",
            seq=1,
            event_type="EXECUTION_COMPLETED",
            payload={},
            created_at=UNIT_TEST_NOW,
        )
    )
    frames = [{"type": "websocket.receive", "text": "hi"}, {"type": "websocket.disconnect"}]
    sent: list[Any] = []

    async def receive() -> dict[str, str]:
        return frames.pop(0)

    async def send_json(message: Any) -> None:
        sent.append(message["event_type"])

    async def accept() -> None:
        return None

    @asynccontextmanager
    async def subscribe(_: str) -> AsyncIterator[asyncio.Queue[OutboxMessage]]:
        yield queue

    socket: Any = SimpleNamespace(
        headers={"Authorization": "Bearer unit"},
        accept=accept,
        receive=receive,
        send_json=send_json,
    )
    service: Any = SimpleNamespace(list_events=lambda *_, **__: [])
    settings: Any = SimpleNamespace(api_token="unit")
    hub: Any = SimpleNamespace(subscribe=subscribe)

    await asyncio.wait_for(stream_events(socket, "asmt_001", settings, service, hub), 5)

    assert sent == ["EXECUTION_COMPLETED"]
