"""Universal AI provider registry, native adapters, store, and model router.

API keys are NEVER stored in plaintext configuration files, ``repr()``, logs,
API responses, or exception messages. Credentials live exclusively in the
configured ``SecretStore`` (Fernet-encrypted ``EncryptedLocalSecretStore`` in
production/dev) under ``secret://providers/<provider_id>/api_key``.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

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
from model_gateway.providers import (
    ChatMessage,
    ChatProvider,
    OpenAICompatibleProvider,
    ProviderConfigError,
    ProviderError,
    ProviderResult,
)
from model_gateway.settings import ProviderConfig

ProviderKind = Literal["openai_compatible", "anthropic_native", "gemini_native"]

_PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_MAX_PROVIDER_RESPONSE_BYTES = MAX_PROVIDER_RESPONSE_BYTES


def validate_provider_base_url(base_url: str, *, allow_http_local: bool = True) -> str:
    """Validate a provider API base URL against SSRF, credential, and scheme risks.

    - Remote endpoints MUST use ``https://``.
    - Plaintext ``http://`` is allowed ONLY for explicit loopback local servers
      (e.g. Ollama / vLLM on ``127.0.0.1``, ``localhost``, ``::1``).
    - Embedded credentials, query strings, fragments, link-local / cloud metadata
      (``169.254.0.0/16``, ``fe80::/10``), multicast, and unspecified addresses
      are always rejected.
    """

    cleaned = base_url.strip().rstrip("/")
    if not cleaned:
        raise ValueError("base_url is required")
    if any(ch in cleaned for ch in ("\r", "\n", "\t", " ")):
        raise ValueError("base_url must not contain whitespace")
    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError("base_url is not a valid URL") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("base_url must use https:// (or http:// for localhost only)")
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise ValueError("base_url must not contain a query string or fragment")
    host = parts.hostname
    if not host:
        raise ValueError("base_url must include a hostname or IP")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("base_url port is invalid") from exc

    is_local_host = host == "localhost" or host.endswith(".localhost")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        candidates = [ip]
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        for cand in candidates:
            if cand.is_link_local or cand.is_multicast or cand.is_unspecified:
                raise ValueError(
                    "base_url must not target link-local, metadata, multicast, or unspecified IPs"
                )
            if cand.is_loopback:
                is_local_host = True

    if scheme == "http" and not (allow_http_local and is_local_host):
        raise ValueError("remote provider base_url must use https:// (http:// is localhost-only)")
    return cleaned


@dataclass(frozen=True, slots=True)
class ProviderPreset:
    preset_id: str
    display_name: str
    kind: ProviderKind
    default_base_url: str
    requires_api_key: bool = True
    supports_discovery: bool = True
    supports_json_mode: bool = True


PROVIDER_PRESETS: tuple[ProviderPreset, ...] = (
    ProviderPreset("openai", "OpenAI", "openai_compatible", "https://api.openai.com/v1"),
    ProviderPreset("anthropic", "Anthropic", "anthropic_native", "https://api.anthropic.com/v1"),
    ProviderPreset(
        "gemini",
        "Google Gemini",
        "gemini_native",
        "https://generativelanguage.googleapis.com/v1beta",
    ),
    ProviderPreset("deepseek", "DeepSeek", "openai_compatible", "https://api.deepseek.com/v1"),
    ProviderPreset(
        "nvidia", "NVIDIA NIM", "openai_compatible", "https://integrate.api.nvidia.com/v1"
    ),
    ProviderPreset("groq", "Groq", "openai_compatible", "https://api.groq.com/openai/v1"),
    ProviderPreset("openrouter", "OpenRouter", "openai_compatible", "https://openrouter.ai/api/v1"),
    ProviderPreset("custom", "Custom OpenAI-Compatible", "openai_compatible", ""),
)

_PRESETS_BY_ID: dict[str, ProviderPreset] = {p.preset_id: p for p in PROVIDER_PRESETS}


def get_preset(preset_id: str) -> ProviderPreset | None:
    return _PRESETS_BY_ID.get(preset_id.strip().lower())


def validate_provider_id(provider_id: str) -> str:
    clean = provider_id.strip().lower()
    if not _PROVIDER_ID_RE.fullmatch(clean):
        raise ValueError("provider_id must match ^[a-z0-9][a-z0-9_-]{0,47}$")
    return clean


def provider_secret_ref(provider_id: str) -> str:
    return f"secret://providers/{validate_provider_id(provider_id)}/api_key"


def mask_api_key(api_key: str | None) -> str | None:
    """Return a non-reversible masked representation of an API key."""

    if not api_key:
        return None
    stripped = api_key.strip()
    if len(stripped) <= 6:
        return "••••"
    prefix = stripped[:3] if "-" not in stripped[:6] else stripped.split("-", 1)[0] + "-"
    suffix = stripped[-4:]
    return f"{prefix}••••{suffix}"


def classify_http_status(provider_id: str, status_code: int) -> tuple[str, ProviderError]:
    """Classify provider HTTP errors without exposing response bodies or secrets."""

    if status_code in {401, 403}:
        return (
            "authentication",
            ProviderError(
                f"provider {provider_id!r} authentication failed (HTTP {status_code})",
                outcome=ModelOutcome.BLOCKED,
                retryable=False,
                status_code=status_code,
            ),
        )
    if status_code == 402:
        return (
            "quota",
            ProviderError(
                f"provider {provider_id!r} quota exceeded or billing required (HTTP 402)",
                outcome=ModelOutcome.PROVIDER_FAILURE,
                retryable=False,
                status_code=status_code,
            ),
        )
    if status_code == 429:
        return (
            "rate_limit",
            ProviderError(
                f"provider {provider_id!r} rate limited or quota exhausted (HTTP 429)",
                outcome=ModelOutcome.PROVIDER_FAILURE,
                retryable=True,
                status_code=status_code,
            ),
        )
    if status_code == 404:
        return (
            "model_unavailable",
            ProviderError(
                f"provider {provider_id!r} endpoint or model not found (HTTP 404)",
                outcome=ModelOutcome.PROVIDER_FAILURE,
                retryable=False,
                status_code=status_code,
            ),
        )
    if status_code >= 500:
        return (
            "server_error",
            ProviderError(
                f"provider {provider_id!r} returned HTTP {status_code}",
                outcome=ModelOutcome.PROVIDER_FAILURE,
                retryable=True,
                status_code=status_code,
            ),
        )
    return (
        "request_error",
        ProviderError(
            f"provider {provider_id!r} rejected the request (HTTP {status_code})",
            outcome=ModelOutcome.PROVIDER_FAILURE,
            retryable=False,
            status_code=status_code,
        ),
    )


class AnthropicProvider:
    """Native Anthropic Messages API adapter (``POST /v1/messages``)."""

    def __init__(
        self,
        config: ProviderConfig,
        *,
        api_key: str | None,
        secret_store: SecretStore | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.provider_id = config.provider_id
        self.model_id = config.model_id
        self._api_key = api_key
        self._api_key_ref = config.api_key_ref
        self._secret_store = secret_store
        self._transport = transport

    def __repr__(self) -> str:
        return (
            f"AnthropicProvider(provider_id={self.provider_id!r}, "
            f"model_id={self.model_id!r}, api_key_configured={bool(self._api_key)})"
        )

    async def _resolve_key(self) -> str | None:
        if self._api_key is None and self._api_key_ref and self._secret_store is not None:
            try:
                self._api_key = await self._secret_store.resolve(self._api_key_ref)
            except Exception as exc:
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
        del json_mode
        api_key = await self._resolve_key()
        if not api_key:
            raise ProviderConfigError(f"provider {self.provider_id!r} has no API key")
        if not self.config.base_url:
            raise ProviderConfigError(f"provider {self.provider_id!r} has no base URL")

        system_parts = [m["content"] for m in messages if m.get("role") == "system"]
        chat_msgs = [m for m in messages if m.get("role") != "system"]
        payload: dict[str, Any] = {
            "model": self.model_id,
            "max_tokens": request.max_output_tokens,
            "messages": chat_msgs or [{"role": "user", "content": ""}],
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)

        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        url = f"{self.config.base_url.rstrip('/')}/messages"
        return await _send_with_retries(
            provider_id=self.provider_id,
            url=url,
            payload=payload,
            headers=headers,
            timeout=self.config.timeout_seconds,
            max_retries=self.config.max_retries,
            transport=self._transport,
            parser=_parse_anthropic_response,
        )


class GeminiProvider:
    """Native Google Gemini API adapter (``POST /models/{model}:generateContent``)."""

    def __init__(
        self,
        config: ProviderConfig,
        *,
        api_key: str | None,
        secret_store: SecretStore | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.provider_id = config.provider_id
        self.model_id = config.model_id
        self._api_key = api_key
        self._api_key_ref = config.api_key_ref
        self._secret_store = secret_store
        self._transport = transport

    def __repr__(self) -> str:
        return (
            f"GeminiProvider(provider_id={self.provider_id!r}, "
            f"model_id={self.model_id!r}, api_key_configured={bool(self._api_key)})"
        )

    async def _resolve_key(self) -> str | None:
        if self._api_key is None and self._api_key_ref and self._secret_store is not None:
            try:
                self._api_key = await self._secret_store.resolve(self._api_key_ref)
            except Exception as exc:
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

        system_parts = [m["content"] for m in messages if m.get("role") == "system"]
        contents = [
            {
                "role": "model" if m.get("role") == "assistant" else "user",
                "parts": [{"text": m.get("content", "")}],
            }
            for m in messages
            if m.get("role") != "system"
        ]
        gen_cfg: dict[str, Any] = {"maxOutputTokens": request.max_output_tokens}
        if json_mode and self.config.supports_json_mode:
            gen_cfg["responseMimeType"] = "application/json"
        payload: dict[str, Any] = {
            "contents": contents or [{"role": "user", "parts": [{"text": ""}]}],
            "generationConfig": gen_cfg,
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}

        headers = {
            "x-goog-api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        model_name = self.model_id.removeprefix("models/")
        url = f"{self.config.base_url.rstrip('/')}/models/{model_name}:generateContent"
        return await _send_with_retries(
            provider_id=self.provider_id,
            url=url,
            payload=payload,
            headers=headers,
            timeout=self.config.timeout_seconds,
            max_retries=self.config.max_retries,
            transport=self._transport,
            parser=_parse_gemini_response,
        )


def _parse_anthropic_response(provider_id: str, response: httpx.Response) -> ProviderResult:
    try:
        body = response.json()
    except ValueError as exc:
        raise ProviderError(
            f"provider {provider_id!r} returned non-JSON content",
            outcome=ModelOutcome.INVALID_OUTPUT,
            retryable=True,
        ) from exc
    if not isinstance(body, dict):
        raise ProviderError(
            f"provider {provider_id!r} returned an unexpected payload",
            outcome=ModelOutcome.INVALID_OUTPUT,
            retryable=True,
        )
    blocks = body.get("content")
    text_parts = [
        b.get("text", "")
        for b in (blocks if isinstance(blocks, list) else [])
        if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
    ]
    raw_usage = body.get("usage")
    usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
    in_tok = usage.get("input_tokens")
    out_tok = usage.get("output_tokens")
    return ProviderResult(
        content="".join(text_parts),
        finish_reason=str(body.get("stop_reason") or "unknown"),
        input_tokens=in_tok if isinstance(in_tok, int) and in_tok >= 0 else None,
        output_tokens=out_tok if isinstance(out_tok, int) and out_tok >= 0 else None,
        provider_request_id=body.get("id") if isinstance(body.get("id"), str) else None,
    )


def _parse_gemini_response(provider_id: str, response: httpx.Response) -> ProviderResult:
    try:
        body = response.json()
    except ValueError as exc:
        raise ProviderError(
            f"provider {provider_id!r} returned non-JSON content",
            outcome=ModelOutcome.INVALID_OUTPUT,
            retryable=True,
        ) from exc
    if not isinstance(body, dict):
        raise ProviderError(
            f"provider {provider_id!r} returned an unexpected payload",
            outcome=ModelOutcome.INVALID_OUTPUT,
            retryable=True,
        )
    candidates = body.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        raise ProviderError(
            f"provider {provider_id!r} returned no candidates",
            outcome=ModelOutcome.INVALID_OUTPUT,
            retryable=True,
        )
    cand = candidates[0]
    raw_content = cand.get("content")
    content_obj: dict[str, Any] = raw_content if isinstance(raw_content, dict) else {}
    raw_parts = content_obj.get("parts")
    parts: list[Any] = raw_parts if isinstance(raw_parts, list) else []
    text = "".join(
        p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)
    )
    raw_usage = body.get("usageMetadata")
    usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
    in_tok = usage.get("promptTokenCount")
    out_tok = usage.get("candidatesTokenCount")
    return ProviderResult(
        content=text,
        finish_reason=str(cand.get("finishReason") or "unknown"),
        input_tokens=in_tok if isinstance(in_tok, int) and in_tok >= 0 else None,
        output_tokens=out_tok if isinstance(out_tok, int) and out_tok >= 0 else None,
        provider_request_id=None,
    )


async def _send_with_retries(
    *,
    provider_id: str,
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
    max_retries: int,
    transport: httpx.AsyncBaseTransport | None,
    parser: Any,
    resolver: AsyncResolver | None = None,
) -> ProviderResult:
    last: ProviderError | None = None
    for attempt in range(max_retries + 1):
        pinned = None
        if resolver is not None or transport is None:
            try:
                pinned = await resolve_and_pin_url(url, resolver=resolver)
            except UnsafeEndpointError as exc:
                raise ProviderError(
                    f"provider {provider_id!r} blocked: {exc}",
                    outcome=ModelOutcome.BLOCKED,
                    retryable=False,
                ) from exc
        try:
            async with httpx.AsyncClient(
                timeout=timeout, transport=transport, follow_redirects=False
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
                f"provider {provider_id!r} timed out",
                outcome=ModelOutcome.TIMEOUT,
                retryable=True,
            )
            last.__cause__ = exc
        except httpx.TransportError as exc:
            last = ProviderError(
                f"provider {provider_id!r} transport failure: {type(exc).__name__}",
                retryable=True,
            )
            last.__cause__ = exc
        else:
            if len(response.content) > _MAX_PROVIDER_RESPONSE_BYTES:
                raise ProviderError(
                    f"provider {provider_id!r} response exceeded size limit",
                    outcome=ModelOutcome.PROVIDER_FAILURE,
                    retryable=False,
                )
            if 300 <= response.status_code < 400:
                raise ProviderError(
                    f"provider {provider_id!r} returned redirect HTTP {response.status_code} "
                    "(redirects are disabled to protect credentials)",
                    outcome=ModelOutcome.BLOCKED,
                    retryable=False,
                    status_code=response.status_code,
                )
            if response.status_code >= 400:
                _, err = classify_http_status(provider_id, response.status_code)
                if not err.retryable:
                    raise err
                last = err
            else:
                parsed: ProviderResult = parser(provider_id, response)
                return parsed
        if attempt < max_retries:
            await asyncio.sleep(min(0.25 * (2**attempt), 2.0))
    assert last is not None
    raise last


def build_provider(
    config: ProviderConfig,
    *,
    api_key: str | None = None,
    secret_store: SecretStore | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ChatProvider:
    """Instantiate the appropriate adapter for ``config.kind``."""

    if config.kind == "anthropic_native":
        return AnthropicProvider(
            config, api_key=api_key, secret_store=secret_store, transport=transport
        )
    if config.kind == "gemini_native":
        return GeminiProvider(
            config, api_key=api_key, secret_store=secret_store, transport=transport
        )
    return OpenAICompatibleProvider(
        config, api_key=api_key, secret_store=secret_store, transport=transport
    )


async def discover_models(
    config: ProviderConfig,
    *,
    api_key: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: AsyncResolver | None = None,
) -> list[str]:
    """Query the provider's model listing endpoint and return sorted model IDs."""

    if not api_key:
        raise ProviderConfigError(f"provider {config.provider_id!r} has no API key")
    if not config.base_url:
        raise ProviderConfigError(f"provider {config.provider_id!r} has no base URL")
    try:
        base = validate_provider_base_url(config.base_url)
    except ValueError as exc:
        raise ProviderConfigError(f"provider {config.provider_id!r}: {exc}") from exc

    url = f"{base}/models"
    if config.kind == "anthropic_native":
        headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
    elif config.kind == "gemini_native":
        headers = {"x-goog-api-key": api_key}
    else:
        headers = {"Authorization": f"Bearer {api_key}"}

    pinned = None
    if resolver is not None or transport is None:
        try:
            pinned = await resolve_and_pin_url(url, resolver=resolver)
        except UnsafeEndpointError as exc:
            raise ProviderError(
                f"provider {config.provider_id!r} blocked: {exc}",
                outcome=ModelOutcome.BLOCKED,
                retryable=False,
            ) from exc

    try:
        async with httpx.AsyncClient(
            timeout=min(config.timeout_seconds, 15.0),
            transport=transport,
            follow_redirects=False,
        ) as client:
            if pinned is not None:
                req = build_pinned_request(client, "GET", pinned, headers=headers)
                response = await client.send(req)
            else:
                response = await client.get(url, headers=headers)
    except httpx.TimeoutException as exc:
        raise ProviderError(
            f"provider {config.provider_id!r} model discovery timed out",
            outcome=ModelOutcome.TIMEOUT,
            retryable=True,
        ) from exc
    except httpx.TransportError as exc:
        raise ProviderError(
            f"provider {config.provider_id!r} model discovery failed: {type(exc).__name__}",
            retryable=True,
        ) from exc

    if len(response.content) > _MAX_PROVIDER_RESPONSE_BYTES:
        raise ProviderError(
            f"provider {config.provider_id!r} model discovery response exceeded size limit",
            outcome=ModelOutcome.PROVIDER_FAILURE,
            retryable=False,
        )
    if 300 <= response.status_code < 400:
        raise ProviderError(
            f"provider {config.provider_id!r} returned redirect HTTP {response.status_code} "
            "(redirects are disabled to protect credentials)",
            outcome=ModelOutcome.BLOCKED,
            retryable=False,
            status_code=response.status_code,
        )
    if response.status_code >= 400:
        _, err = classify_http_status(config.provider_id, response.status_code)
        raise err

    try:
        body = response.json()
    except ValueError as exc:
        raise ProviderError(
            f"provider {config.provider_id!r} returned invalid JSON during discovery",
            outcome=ModelOutcome.INVALID_OUTPUT,
            retryable=False,
        ) from exc

    if isinstance(body, dict) and body.get("error"):
        raise ProviderError(
            f"provider {config.provider_id!r} returned an API-level error during discovery",
            outcome=ModelOutcome.PROVIDER_FAILURE,
            retryable=False,
            status_code=response.status_code,
        )

    models: set[str] = set()
    if config.kind == "gemini_native" and isinstance(body, dict):
        for item in body.get("models") or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                models.add(item["name"].removeprefix("models/"))
    elif isinstance(body, dict):
        for item in body.get("data") or []:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                models.add(item["id"])
    return sorted(models)


@dataclass(frozen=True, slots=True)
class ConnectionTestResult:
    ok: bool
    category: str
    message: str
    latency_ms: int
    models: tuple[str, ...] = ()
    provider_id: str = ""
    model_id: str = ""


async def probe_provider_connection(
    config: ProviderConfig,
    *,
    api_key: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ConnectionTestResult:
    """Validate credentials, reachability, and model availability without exposing secrets."""

    started = time.monotonic()
    try:
        models = await discover_models(config, api_key=api_key, transport=transport)
    except ProviderError as exc:
        category = "config" if isinstance(exc, ProviderConfigError) else "error"
        if exc.status_code in {401, 403}:
            category = "authentication"
        elif exc.status_code in {402, 429}:
            category = "quota"
        elif exc.status_code == 404:
            category = "model_unavailable"
        elif exc.outcome is ModelOutcome.TIMEOUT:
            category = "timeout"
        return ConnectionTestResult(
            ok=False,
            category=category,
            message=str(exc),
            latency_ms=int((time.monotonic() - started) * 1000),
            provider_id=config.provider_id,
            model_id=config.model_id,
        )
    latency = int((time.monotonic() - started) * 1000)
    if config.model_id and models and config.model_id not in models:
        return ConnectionTestResult(
            ok=False,
            category="model_unavailable",
            message=f"model {config.model_id!r} not listed by provider {config.provider_id!r}",
            latency_ms=latency,
            models=tuple(models),
            provider_id=config.provider_id,
            model_id=config.model_id,
        )
    return ConnectionTestResult(
        ok=True,
        category="ok",
        message=f"connected ({len(models)} model(s) discovered)",
        latency_ms=latency,
        models=tuple(models),
        provider_id=config.provider_id,
        model_id=config.model_id,
    )


@dataclass(slots=True)
class ProviderProfile:
    """Non-secret persisted provider metadata."""

    provider_id: str
    display_name: str
    kind: ProviderKind
    base_url: str
    default_model: str = ""
    api_key_ref: str | None = None
    api_key_masked: str | None = None
    enabled: bool = True
    timeout_seconds: float = 60.0
    max_retries: int = 2
    supports_json_mode: bool = True
    available_models: list[str] = field(default_factory=list)
    last_check_ok: bool | None = None
    last_check_error: str | None = None
    last_checked_at: str | None = None

    def to_config(self, *, model_override: str | None = None) -> ProviderConfig:
        return ProviderConfig(
            provider_id=self.provider_id,
            base_url=self.base_url.rstrip("/"),
            model_id=model_override or self.default_model,
            kind=self.kind,
            api_key_ref=self.api_key_ref,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
            supports_json_mode=self.supports_json_mode,
        )


@dataclass(slots=True)
class RoutingConfig:
    default_provider_id: str | None = None
    default_model_id: str | None = None
    task_models: dict[str, dict[str, str]] = field(default_factory=dict)
    explicit_fallbacks: list[dict[str, str]] = field(default_factory=list)


class ProviderStore:
    """Atomic JSON store for non-secret provider metadata and routing settings."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> tuple[dict[str, ProviderProfile], RoutingConfig]:
        if not self._path.exists():
            return {}, RoutingConfig()
        raw = json.loads(self._path.read_text(encoding="utf-8"))
        profiles: dict[str, ProviderProfile] = {}
        for item in raw.get("providers") or []:
            if isinstance(item, dict) and isinstance(item.get("provider_id"), str):
                p = ProviderProfile(
                    provider_id=item["provider_id"],
                    display_name=str(item.get("display_name") or item["provider_id"]),
                    kind=item.get("kind") or "openai_compatible",
                    base_url=str(item.get("base_url") or ""),
                    default_model=str(item.get("default_model") or ""),
                    api_key_ref=item.get("api_key_ref"),
                    api_key_masked=item.get("api_key_masked"),
                    enabled=bool(item.get("enabled", True)),
                    timeout_seconds=float(item.get("timeout_seconds", 60.0)),
                    max_retries=int(item.get("max_retries", 2)),
                    supports_json_mode=bool(item.get("supports_json_mode", True)),
                    available_models=list(item.get("available_models") or []),
                    last_check_ok=item.get("last_check_ok"),
                    last_check_error=item.get("last_check_error"),
                    last_checked_at=item.get("last_checked_at"),
                )
                profiles[p.provider_id] = p
        rc_raw = raw.get("routing") or {}
        routing = RoutingConfig(
            default_provider_id=rc_raw.get("default_provider_id"),
            default_model_id=rc_raw.get("default_model_id"),
            task_models=dict(rc_raw.get("task_models") or {}),
            explicit_fallbacks=list(rc_raw.get("explicit_fallbacks") or []),
        )
        return profiles, routing

    def save(self, profiles: Mapping[str, ProviderProfile], routing: RoutingConfig) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "providers": [asdict(p) for p in profiles.values()],
            "routing": asdict(routing),
        }
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o600)
        tmp.replace(self._path)


@dataclass(frozen=True, slots=True)
class RouteDecision:
    provider_id: str
    model_id: str
    used_fallback: bool
    fallback_reason: str | None = None
    result: ProviderResult | None = None


class ModelRouter:
    """Centralized runtime model router with explicit-only fallback."""

    def __init__(
        self,
        store: ProviderStore,
        *,
        secret_store: SecretStore | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._store = store
        self._secret_store = secret_store
        self._transport = transport

    def _candidates(self, task_kind: str | None) -> list[tuple[ProviderProfile, str]]:
        profiles, routing = self._store.load()
        ordered: list[tuple[ProviderProfile, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(pid: str | None, mid: str | None) -> None:
            if not pid:
                return
            prof = profiles.get(pid)
            if prof is None or not prof.enabled:
                return
            model = mid or prof.default_model
            if not model:
                return
            key = (pid, model)
            if key not in seen:
                seen.add(key)
                ordered.append((prof, model))

        if task_kind and task_kind in routing.task_models:
            ov = routing.task_models[task_kind]
            _add(ov.get("provider_id"), ov.get("model_id"))
        else:
            _add(routing.default_provider_id, routing.default_model_id)
        # No silent fallback: ONLY explicitly configured fallbacks are appended.
        for fb in routing.explicit_fallbacks:
            _add(fb.get("provider_id"), fb.get("model_id"))
        return ordered

    async def route_complete(
        self,
        request: ModelRequest,
        messages: list[ChatMessage],
        *,
        task_kind: str | None = None,
        json_mode: bool = False,
    ) -> RouteDecision:
        candidates = self._candidates(task_kind)
        if not candidates:
            raise ProviderConfigError("no enabled default or task model provider is configured")

        first_error: ProviderError | None = None
        for idx, (profile, model_id) in enumerate(candidates):
            cfg = profile.to_config(model_override=model_id)
            provider = build_provider(
                cfg, secret_store=self._secret_store, transport=self._transport
            )
            try:
                res = await provider.complete(request, messages, json_mode=json_mode)
                return RouteDecision(
                    provider_id=profile.provider_id,
                    model_id=model_id,
                    used_fallback=idx > 0,
                    fallback_reason=str(first_error) if idx > 0 and first_error else None,
                    result=res,
                )
            except ProviderError as exc:
                if first_error is None:
                    first_error = exc
                if idx + 1 >= len(candidates):
                    raise
        assert first_error is not None
        raise first_error


def build_gateway_from_store(
    store: ProviderStore,
    prompts: Any,
    *,
    secret_store: SecretStore | None = None,
    task_kind: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    tracer: Any = None,
    context_resolver: Any = None,
) -> Any:
    """Build a ``ModelGateway`` from persisted ``ProviderStore`` routing rules.

    - Uses ``task_kind`` override if present, otherwise the saved default.
    - Appends ONLY explicitly configured ``explicit_fallbacks`` (never silently
      switches from a task override to the global default or another provider).
    - Validates that every selected provider is enabled, has a valid base URL,
      and that the selected model is compatible with discovered ``available_models``
      when discovery data is present.
    - Resolves API keys exclusively through ``secret_store`` at call time.
    - Returns ``None`` when no default or task provider is configured.
    """

    from model_gateway.gateway import ModelGateway

    profiles, routing = store.load()
    primary_entry: dict[str, str | None] | None = None
    if task_kind and task_kind in routing.task_models:
        ov = routing.task_models[task_kind]
        primary_entry = {
            "provider_id": ov.get("provider_id"),
            "model_id": ov.get("model_id"),
        }
    elif routing.default_provider_id:
        primary_entry = {
            "provider_id": routing.default_provider_id,
            "model_id": routing.default_model_id,
        }
    if primary_entry is None:
        return None

    ordered_specs: list[Mapping[str, str | None]] = [primary_entry, *routing.explicit_fallbacks]
    providers: list[ChatProvider] = []
    seen: set[tuple[str, str]] = set()
    for idx, spec in enumerate(ordered_specs):
        pid = (spec.get("provider_id") or "").strip()
        if not pid:
            continue
        profile = profiles.get(pid)
        if profile is None:
            if idx == 0:
                raise ProviderConfigError(f"configured provider {pid!r} does not exist")
            continue
        if not profile.enabled:
            if idx == 0:
                raise ProviderConfigError(f"configured provider {pid!r} is disabled")
            continue
        model_id = (spec.get("model_id") or profile.default_model or "").strip()
        if not model_id:
            if idx == 0:
                raise ProviderConfigError(f"provider {pid!r} has no model configured")
            continue
        if profile.available_models and model_id not in profile.available_models:
            raise ProviderConfigError(
                f"model {model_id!r} is not listed as available for provider {pid!r}"
            )
        try:
            validated_url = validate_provider_base_url(profile.base_url)
        except ValueError as exc:
            raise ProviderConfigError(f"provider {pid!r}: {exc}") from exc
        key = (pid, model_id)
        if key in seen:
            continue
        seen.add(key)
        cfg = ProviderConfig(
            provider_id=profile.provider_id,
            base_url=validated_url,
            model_id=model_id,
            kind=profile.kind,
            api_key_ref=profile.api_key_ref,
            timeout_seconds=profile.timeout_seconds,
            max_retries=profile.max_retries,
            supports_json_mode=profile.supports_json_mode,
        )
        providers.append(
            build_provider(cfg, api_key=None, secret_store=secret_store, transport=transport)
        )

    if not providers:
        return None
    return ModelGateway(
        providers,
        prompts,
        tracer=tracer,
        context_resolver=context_resolver,
    )


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()
