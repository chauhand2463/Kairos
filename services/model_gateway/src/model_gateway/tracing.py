"""Optional Langfuse tracing over the public ingestion API.

Tracing is observability, never control flow: a tracing failure is reported to
the caller but never changes a model call's outcome or leaks credentials.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from model_gateway.settings import LangfuseConfig

logger = logging.getLogger(__name__)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class GenerationTrace:
    trace_id: str
    name: str
    model: str
    provider_id: str
    started_at: datetime
    ended_at: datetime
    input_messages: list[dict[str, str]]
    output: str
    input_tokens: int | None
    output_tokens: int | None
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


class Tracer(Protocol):
    async def record_generation(self, trace: GenerationTrace) -> bool: ...


class NullTracer:
    async def record_generation(self, trace: GenerationTrace) -> bool:
        return False


class LangfuseTracer:
    def __init__(
        self,
        config: LangfuseConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    def __repr__(self) -> str:  # pragma: no cover - defensive
        return f"LangfuseTracer(host={self._config.host!r}, credentials_configured=True)"

    async def record_generation(self, trace: GenerationTrace) -> bool:
        now = datetime.now(UTC)
        trace_event = {
            "id": uuid.uuid4().hex,
            "timestamp": _iso(trace.ended_at),
            "type": "trace-create",
            "body": {
                "id": trace.trace_id,
                "timestamp": _iso(trace.started_at),
                "name": trace.name,
                "input": trace.input_messages,
                "output": trace.output,
                "metadata": {
                    **trace.metadata,
                    "provider_id": trace.provider_id,
                },
            },
        }
        usage: dict[str, Any] = {}
        if trace.input_tokens is not None:
            usage["input"] = trace.input_tokens
        if trace.output_tokens is not None:
            usage["output"] = trace.output_tokens
        if usage:
            usage["total"] = (trace.input_tokens or 0) + (trace.output_tokens or 0)
            usage["unit"] = "TOKENS"
        generation_event = {
            "id": uuid.uuid4().hex,
            "timestamp": _iso(now),
            "type": "generation-create",
            "body": {
                "id": uuid.uuid4().hex,
                "traceId": trace.trace_id,
                "name": trace.name,
                "startTime": _iso(trace.started_at),
                "endTime": _iso(trace.ended_at),
                "model": trace.model,
                "modelParameters": {"provider_id": trace.provider_id},
                "input": trace.input_messages,
                "output": trace.output,
                "usage": usage,
                "metadata": trace.metadata,
                "level": "ERROR" if trace.error else "DEFAULT",
                "statusMessage": trace.error or "ok",
            },
        }
        try:
            async with httpx.AsyncClient(
                timeout=self._config.timeout_seconds, transport=self._transport
            ) as client:
                response = await client.post(
                    f"{self._config.host}/api/public/ingestion",
                    json={"batch": [trace_event, generation_event]},
                    auth=httpx.BasicAuth(self._config.public_key, self._config.secret_key),
                    headers={"Content-Type": "application/json"},
                )
        except httpx.HTTPError as exc:
            logger.warning("langfuse trace delivery failed: %s", type(exc).__name__)
            return False
        if response.status_code >= 400:
            logger.warning("langfuse rejected trace with HTTP %d", response.status_code)
            return False
        return True
