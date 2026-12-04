"""Provider routing, fallback, structured-output and usage accounting.

Deterministic code owns routing, retry, timeouts and cost. The model only
produces content for an already-selected prompt. A request can never name a
provider, URL, credential or raw prompt text.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from contracts.enums import ModelOutcome
from contracts.interfaces import SecretStore
from contracts.model import ModelRequest, ModelResponse
from model_gateway.prompts import (
    ContextResolver,
    DenyAllContextResolver,
    InMemoryPromptLibrary,
    UnknownPromptError,
)
from model_gateway.providers import (
    ChatMessage,
    ChatProvider,
    OpenAICompatibleProvider,
    ProviderError,
)
from model_gateway.settings import GatewaySettings
from model_gateway.tracing import (
    GenerationTrace,
    LangfuseTracer,
    NullTracer,
    Tracer,
)

_TEXT_SCHEMAS = frozenset({"text", "none", "plain_text", "string"})

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class UsageRecord:
    request_id: str
    assessment_id: str
    provider_id: str
    model_id: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    outcome: ModelOutcome
    latency_ms: int
    recorded_at: datetime


@dataclass(slots=True)
class UsageLedger:
    """In-memory accounting; a durable caller appends records to the database."""

    records: list[UsageRecord] = field(default_factory=list)

    def record(self, record: UsageRecord) -> None:
        self.records.append(record)

    def totals(self) -> dict[str, Any]:
        return {
            "requests": len(self.records),
            "input_tokens": sum(item.input_tokens for item in self.records),
            "output_tokens": sum(item.output_tokens for item in self.records),
            "cost_usd": round(sum(item.cost_usd for item in self.records), 8),
            "by_provider": self._by_provider(),
        }

    def _by_provider(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for item in self.records:
            bucket = result.setdefault(
                item.provider_id,
                {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0},
            )
            bucket["requests"] += 1
            bucket["input_tokens"] += item.input_tokens
            bucket["output_tokens"] += item.output_tokens
            bucket["cost_usd"] = round(bucket["cost_usd"] + item.cost_usd, 8)
        return result


class ModelGateway:
    def __init__(
        self,
        providers: Sequence[ChatProvider],
        prompts: InMemoryPromptLibrary,
        *,
        tracer: Tracer | None = None,
        context_resolver: ContextResolver | None = None,
        ledger: UsageLedger | None = None,
    ) -> None:
        if not providers:
            raise ValueError("at least one provider is required")
        self._providers = tuple(providers)
        self._prompts = prompts
        self._tracer = tracer or NullTracer()
        self._context = context_resolver or DenyAllContextResolver()
        self._ledger = ledger or UsageLedger()

    @property
    def ledger(self) -> UsageLedger:
        return self._ledger

    @property
    def provider_id(self) -> str:
        """The primary provider id; the gateway satisfies ``ModelProvider``."""

        return self._providers[0].provider_id

    @classmethod
    def from_settings(
        cls,
        settings: GatewaySettings,
        prompts: InMemoryPromptLibrary,
        *,
        secret_store: SecretStore | None = None,
        tracer: Tracer | None = None,
        context_resolver: ContextResolver | None = None,
        env: dict[str, str] | None = None,
    ) -> ModelGateway:
        import os

        source = os.environ if env is None else env
        providers: list[ChatProvider] = []
        for config in settings.ordered_providers:
            api_key = source.get(config.api_key_env or "")
            providers.append(
                OpenAICompatibleProvider(
                    config,
                    api_key=api_key or None,
                    secret_store=secret_store,
                )
            )
        effective_tracer = tracer
        if effective_tracer is None and settings.langfuse is not None:
            effective_tracer = LangfuseTracer(settings.langfuse)
        return cls(
            providers,
            prompts,
            tracer=effective_tracer,
            context_resolver=context_resolver,
        )

    async def complete(self, request: ModelRequest) -> ModelResponse:
        started = datetime.now(UTC)
        started_monotonic = time.monotonic()
        try:
            spec = self._prompts.get(request.prompt_id, request.prompt_version)
        except UnknownPromptError:
            return self._blocked(
                request,
                started,
                started_monotonic,
                reason="unknown prompt id/version",
            )

        context_text = ""
        if request.untrusted_context_refs:
            try:
                blocks = [
                    await self._context.resolve(ref) for ref in request.untrusted_context_refs
                ]
            except Exception as exc:
                return self._blocked(
                    request,
                    started,
                    started_monotonic,
                    reason=f"untrusted context unavailable: {type(exc).__name__}",
                )
            context_text = "\n\n---\n\n".join(blocks)

        messages: list[ChatMessage] = [
            {"role": "system", "content": spec.system},
            {"role": "user", "content": spec.render(context_text)},
        ]
        json_mode = request.response_schema_name.strip().lower() not in _TEXT_SCHEMAS
        capabilities = set(request.capability_requirements)
        eligible = [
            provider
            for provider in self._providers
            if not getattr(provider, "capabilities", frozenset())
            or capabilities <= set(getattr(provider, "capabilities", frozenset()))
        ]
        if not eligible:
            return self._blocked(
                request,
                started,
                started_monotonic,
                reason="no provider satisfies the capability requirements",
            )

        errors: list[str] = []
        for attempt, provider in enumerate(eligible, start=1):
            attempt_started = datetime.now(UTC)
            try:
                result = await provider.complete(request, messages, json_mode=json_mode)
            except ProviderError as exc:
                errors.append(f"{provider.provider_id}: {exc}")
                await self._trace(
                    request=request,
                    spec_name=spec.prompt_id,
                    provider_id=provider.provider_id,
                    model_id=provider.model_id,
                    started=attempt_started,
                    ended=datetime.now(UTC),
                    messages=messages,
                    output="",
                    input_tokens=None,
                    output_tokens=None,
                    cost_usd=0.0,
                    attempts=attempt,
                    error=str(exc),
                )
                continue

            ended = datetime.now(UTC)
            latency_ms = max(0, int((time.monotonic() - started_monotonic) * 1000))
            input_tokens = result.input_tokens or 0
            output_tokens = result.output_tokens or 0
            input_cost, output_cost, cost = self._cost(
                provider, result.input_tokens, result.output_tokens
            )
            structured: dict[str, Any] | None = None
            outcome = ModelOutcome.SUCCESS
            if json_mode:
                try:
                    parsed = json.loads(result.content)
                except (TypeError, ValueError):
                    outcome = ModelOutcome.INVALID_OUTPUT
                else:
                    if isinstance(parsed, dict):
                        structured = parsed
                    else:
                        outcome = ModelOutcome.INVALID_OUTPUT
            if (
                outcome is ModelOutcome.SUCCESS
                and not result.content.strip()
                and structured is None
            ):
                outcome = ModelOutcome.INVALID_OUTPUT

            metadata: dict[str, Any] = {
                "provider_id": provider.provider_id,
                "attempts": attempt,
                "prompt_id": spec.prompt_id,
                "prompt_version": spec.version,
                "prompt_metadata": spec.metadata,
                "json_mode": json_mode,
                "cost_usd": cost,
                "input_cost_usd": input_cost,
                "output_cost_usd": output_cost,
                "trace_id": request.request_id,
            }
            if result.provider_request_id is not None:
                metadata["provider_request_id"] = result.provider_request_id
            if errors:
                metadata["earlier_errors"] = errors
            response = ModelResponse(
                response_id=f"rsp_{uuid.uuid4().hex[:20]}",
                request_id=request.request_id,
                model_profile=provider.provider_id,
                model_id=provider.model_id,
                content=result.content,
                structured_output=structured,
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
                latency_ms=latency_ms,
                finish_reason=result.finish_reason,
                outcome=outcome,
                metadata=metadata,
            )
            self._ledger.record(
                UsageRecord(
                    request_id=request.request_id,
                    assessment_id=request.assessment_id,
                    provider_id=provider.provider_id,
                    model_id=provider.model_id,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost_usd=cost,
                    outcome=outcome,
                    latency_ms=latency_ms,
                    recorded_at=ended,
                )
            )
            await self._trace(
                request=request,
                spec_name=spec.prompt_id,
                provider_id=provider.provider_id,
                model_id=provider.model_id,
                started=attempt_started,
                ended=ended,
                messages=messages,
                output=result.content,
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
                cost_usd=cost,
                attempts=attempt,
            )
            return response

        outcome = (
            ModelOutcome.TIMEOUT
            if errors and all("timed out" in error for error in errors)
            else ModelOutcome.PROVIDER_FAILURE
        )
        latency_ms = max(0, int((time.monotonic() - started_monotonic) * 1000))
        response = ModelResponse(
            response_id=f"rsp_{uuid.uuid4().hex[:20]}",
            request_id=request.request_id,
            model_profile=eligible[-1].provider_id,
            model_id=eligible[-1].model_id,
            content="",
            structured_output=None,
            latency_ms=latency_ms,
            finish_reason="provider_error",
            outcome=outcome,
            metadata={
                "trace_id": request.request_id,
                "provider_id": eligible[-1].provider_id,
                "attempts": len(eligible),
                "errors": errors,
                "cost_usd": 0.0,
            },
        )
        return response

    @staticmethod
    def _cost(
        provider: ChatProvider, input_tokens: int | None, output_tokens: int | None
    ) -> tuple[float, float, float]:
        config = getattr(provider, "config", None)
        if config is None:
            return 0.0, 0.0, 0.0
        input_cost = round((input_tokens or 0) * config.input_cost_per_million / 1_000_000, 8)
        output_cost = round((output_tokens or 0) * config.output_cost_per_million / 1_000_000, 8)
        return input_cost, output_cost, round(input_cost + output_cost, 8)

    async def _trace(
        self,
        *,
        request: ModelRequest,
        spec_name: str,
        provider_id: str,
        model_id: str,
        started: datetime,
        ended: datetime,
        messages: list[ChatMessage],
        output: str,
        input_tokens: int | None,
        output_tokens: int | None,
        cost_usd: float,
        attempts: int,
        error: str | None = None,
    ) -> None:
        metadata = {
            "assessment_id": request.assessment_id,
            "task_id": request.task_id,
            "agent_role": request.agent_role.value,
            "prompt_id": request.prompt_id,
            "prompt_version": request.prompt_version,
            "response_schema": request.response_schema_name,
            "provider_id": provider_id,
            "attempts": attempts,
            "cost_usd": cost_usd,
        }
        try:
            await self._tracer.record_generation(
                GenerationTrace(
                    trace_id=request.request_id,
                    name=spec_name,
                    model=model_id,
                    provider_id=provider_id,
                    started_at=started,
                    ended_at=ended,
                    input_messages=messages,
                    output=output,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    metadata=metadata,
                    error=error,
                )
            )
        except Exception:  # observability must never break the assessment path
            logger.debug("trace delivery raised", exc_info=True)

    def _blocked(
        self,
        request: ModelRequest,
        started: datetime,
        started_monotonic: float,
        *,
        reason: str,
    ) -> ModelResponse:
        del started  # kept for a uniform call signature
        return ModelResponse(
            response_id=f"rsp_{uuid.uuid4().hex[:20]}",
            request_id=request.request_id,
            model_profile="gateway",
            model_id="none",
            content="",
            latency_ms=max(0, int((time.monotonic() - started_monotonic) * 1000)),
            finish_reason="blocked",
            outcome=ModelOutcome.BLOCKED,
            metadata={
                "reason": reason,
                "trace_id": request.request_id,
                "cost_usd": 0.0,
            },
        )
