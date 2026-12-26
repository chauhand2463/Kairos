"""Ordered outbox replay and WebSocket event streaming."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Annotated

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect

from api.auth import require_api_token, token_from_header, token_matches
from api.deps import get_assessment_service, get_event_hub, get_settings
from api.event_hub import EventHub
from api.services.assessment_service import AssessmentService
from api.settings import Settings
from contracts.api_models import EventPage

router = APIRouter(prefix="/assessments", tags=["events"])


@router.get(
    "/{assessment_id}/events",
    response_model=EventPage,
    dependencies=[Depends(require_api_token)],
)
def list_events(
    assessment_id: str,
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    since_seq: int = Query(default=0, ge=0),
) -> EventPage:
    items = service.list_events(assessment_id, since_seq=since_seq)
    return EventPage(items=items, next_seq=max((item.seq for item in items), default=since_seq))


@router.websocket("/{assessment_id}/events")
async def stream_events(
    websocket: WebSocket,
    assessment_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    hub: Annotated[EventHub, Depends(get_event_hub)],
    since_seq: int = 0,
) -> None:
    if not token_matches(settings, token_from_header(websocket)):
        await websocket.close(code=1008, reason="unauthorized")
        return
    await websocket.accept()
    async with hub.subscribe(assessment_id) as queue:
        try:
            replay = await asyncio.to_thread(
                service.list_events, assessment_id, since_seq=since_seq
            )
            last_seq = since_seq
            for message in replay:
                await websocket.send_json(message.model_dump(mode="json"))
                last_seq = max(last_seq, message.seq)
            while True:
                inbound = asyncio.create_task(websocket.receive())
                outbound = asyncio.create_task(queue.get())
                try:
                    done, pending = await asyncio.wait(
                        {inbound, outbound},
                        timeout=30,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                    for task in pending:
                        with contextlib.suppress(asyncio.CancelledError):
                            await task
                    if not done:
                        continue
                    if inbound in done:
                        payload = inbound.result()
                        if payload.get("type") == "websocket.disconnect":
                            return
                        continue
                    message = outbound.result()
                    if message.seq <= last_seq:
                        continue
                    await websocket.send_json(message.model_dump(mode="json"))
                    last_seq = message.seq
                finally:
                    if not inbound.done():
                        inbound.cancel()
                    if not outbound.done():
                        outbound.cancel()
        except WebSocketDisconnect:
            return
