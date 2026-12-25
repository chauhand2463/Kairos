"""OpenAI-compatible provider adapters (GLM/Zhipu, OpenAI, compatible gateways).

Only the configured base URL is ever contacted. Model output can never choose a
URL, header or credential. API keys live in memory only and are never placed in
an exception, response metadata or log line.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from contracts.enums import ModelOutcome
from contracts.interfaces import SecretStore
from contracts.model import ModelRequest
from model_gateway.dns_pin import (
    MAX_PROVIDER_RESPONSE_BYTES,
    AsyncResolver,
    UnsafeEndpointError,
    build_pinned_request,
    resolve_and_pin_url,
)
from model_gateway.settings import ProviderConfig

ChatMessage = dict[str, str]


class ProviderError(RuntimeError):
    """A provider call failed in a classified, secret-free way."""

    def __init__(
        self,
        message: str,
        *,
        outcome: ModelOutcome = ModelOutcome.PROVIDER_FAILURE,
        retryable: bool = True,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.outcome = outcome
        self.retryable = retryable
        self.status_code = status_code


class ProviderConfigError(ProviderError):
    """The provider cannot be used as configured (for example, no key)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, outcome=ModelOutcome.BLOCKED, retryable=False)


@dataclass(frozen=True, slots=True)
class ProviderResult:
    content: str
    finish_reason: str
    input_tokens: int | None
    output_tokens: int | None
    provider_request_id: str | None = None


class ChatProvider(Protocol):
    """Internal provider surface: the gateway owns prompt construction."""

    provider_id: str
    model_id: str

    async def complete(
        self,
        request: ModelRequest,
        messages: list[ChatMessage],
        *,
        json_mode: bool,
    ) -> ProviderResult: ...


class OpenAICompatibleProvider:
    def __init__(
        self,
        config: ProviderConfig,
        *,
        api_key: str | None,
        secret_store: SecretStore | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: AsyncResolver | None = None,
    ) -> None:
        self.config = config
        self.provider_id = config.provider_id
        self.model_id = config.model_id
        self._api_key = api_key
        self._api_key_ref = config.api_key_ref
        self._secret_store = secret_store
        self._transport = transport
        self._resolver = resolver
        self.capabilities = config.capabilities

    def __repr__(self) -> str:  # pragma: no cover - defensive
        return (
            f"OpenAICompatibleProvider(provider_id={self.provider_id!r}, "
            f"model_id={self.model_id!r}, api_key_configured={bool(self._api_key)})"
        )

    async def _resolve_key(self) -> str | None:
        if self._api_key is None and self._api_key_ref and self._secret_store is not None:
            try:
                self._api_key = await self._secret_store.resolve(self._api_key_ref)
            except Exception as exc:  # every store failure maps to one safe boundary error
                raise ProviderConfigError(
                    f"provider {self.provider_id!r} secret reference could not be resolved"
                ) from exc
        return self._api_key

    async def complete(
        self,
        request: ModelRequest,
        messages: list[ChatMessage],
        *,
        json_mode: bool,
    ) -> ProviderResult:
        api_key = await self._resolve_key()
        if not api_key:
            raise ProviderConfigError(f"provider {self.provider_id!r} has no API key")
        if not self.config.base_url:
            raise ProviderConfigError(f"provider {self.provider_id!r} has no base URL")

        payload: dict[str, Any] = {
            "model": self.model_id,
            "messages": messages,
            "max_tokens": request.max_output_tokens,
            "temperature": 0.1,
            "stream": False,
        }
        if json_mode and self.config.supports_json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        url = f"{self.config.base_url}/chat/completions"
        last: ProviderError | None = None
        for attempt in range(self.config.max_retries + 1):
            started = time.monotonic()
            pinned = None
            if self._resolver is not None or self._transport is None:
                try:
                    pinned = await resolve_and_pin_url(url, resolver=self._resolver)
                except UnsafeEndpointError as exc:
                    raise ProviderError(
                        f"provider {self.provider_id!r} blocked: {exc}",
                        outcome=ModelOutcome.BLOCKED,
                        retryable=False,
                    ) from exc
            try:
                async with httpx.AsyncClient(
                    timeout=self.config.timeout_seconds,
                    transport=self._transport,
                    follow_redirects=False,
                ) as client:
                    if pinned is not None:
                        req = build_pinned_request(
                            client,
                            "POST",
                            pinned,
                            headers=headers,
                            json_payload=payload,
                        )
                        response = await client.send(req)
                    else:
                        response = await client.post(url, json=payload, headers=headers)
            except httpx.TimeoutException as exc:
                last = ProviderError(
                    f"provider {self.provider_id!r} timed out",
                    outcome=ModelOutcome.TIMEOUT,
                    retryable=True,
                )
                last.__cause__ = exc
            except httpx.TransportError as exc:
                last = ProviderError(
                    f"provider {self.provider_id!r} transport failure: {type(exc).__name__}",
                    retryable=True,
                )
                last.__cause__ = exc
            else:
                if len(response.content) > MAX_PROVIDER_RESPONSE_BYTES:
                    raise ProviderError(
                        f"provider {self.provider_id!r} response exceeded size limit",
                        outcome=ModelOutcome.PROVIDER_FAILURE,
                        retryable=False,
                    )
                if 300 <= response.status_code < 400:
                    raise ProviderError(
                        f"provider {self.provider_id!r} returned redirect HTTP "
                        f"{response.status_code} (redirects are disabled to protect credentials)",
                        outcome=ModelOutcome.BLOCKED,
                        retryable=False,
                        status_code=response.status_code,
                    )
                if response.status_code == 429 or response.status_code >= 500:
                    last = ProviderError(
                        f"provider {self.provider_id!r} returned retryable HTTP "
                        f"{response.status_code}",
                        retryable=True,
                        status_code=response.status_code,
                    )
                elif response.status_code >= 400:
                    raise ProviderError(
                        f"provider {self.provider_id!r} rejected the request with HTTP "
                        f"{response.status_code}",
                        retryable=False,
                        status_code=response.status_code,
                    )
                else:
                    return self._parse(response, started)

            if attempt < self.config.max_retries:
                await asyncio.sleep(min(0.25 * (2**attempt), 2.0))
        assert last is not None
        raise last

    def _parse(self, response: httpx.Response, started: float) -> ProviderResult:
        try:
            body = response.json()
        except ValueError as exc:
            raise ProviderError(
                f"provider {self.provider_id!r} returned non-JSON content",
                outcome=ModelOutcome.INVALID_OUTPUT,
                retryable=True,
            ) from exc
        if not isinstance(body, dict):
            raise ProviderError(
                f"provider {self.provider_id!r} returned an unexpected payload",
                outcome=ModelOutcome.INVALID_OUTPUT,
                retryable=True,
            )
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderError(
                f"provider {self.provider_id!r} returned no choices",
                outcome=ModelOutcome.INVALID_OUTPUT,
                retryable=True,
            )
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message") if isinstance(choice, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            content = ""
        finish_reason = choice.get("finish_reason")
        if not isinstance(finish_reason, str) or not finish_reason:
            finish_reason = "unknown"
        raw_usage = body.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        input_tokens = _token(usage, "prompt_tokens", "input_tokens")
        output_tokens = _token(usage, "completion_tokens", "output_tokens")
        provider_request_id = body.get("id")
        return ProviderResult(
            content=content,
            finish_reason=finish_reason,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            provider_request_id=provider_request_id
            if isinstance(provider_request_id, str)
            else None,
        )


def _token(usage: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = usage.get(key)
        if isinstance(value, int) and value >= 0:
            return value
    return None
