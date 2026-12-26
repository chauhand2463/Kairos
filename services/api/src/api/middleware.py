"""Transport-level hardening for the public Application API.

These middlewares are deliberately small and dependency-free. They enforce
limits before a request reaches a router: request size, per-client rate, and
response security headers. None of them can bypass authentication or the
policy engine; they only make abuse cheaper to reject.
"""

from __future__ import annotations

import contextlib
import hmac
import math
import threading
import time
from collections.abc import Awaitable, Callable

from h11 import RemoteProtocolError  # raised by the server when the client is gone
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.settings import Settings
from contracts.api_models import ApiError

# Static answers only. ``/health`` and ``/readyz`` query the database and the proxy,
# so they are limited like every other route.
EXEMPT_PATHS = frozenset({"/healthz", "/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"})

GATEWAY_TOKEN_HEADER = "x-kairos-gateway-token"  # noqa: S105 - a header name

RUNNER_RESULTS_PATH = "/gateway/runner/results"
# A full tool output in base64, the records read from it, and about 400 bytes of
# field names for each. The tool gateway has the same limit.
MAX_RUNNER_RESULT_BYTES = 27_000_000


def is_gateway_token(value: str | None, settings: Settings) -> bool:
    """Constant-time check; False when no gateway credential is configured."""

    expected = settings.gateway_token
    if not expected or value is None:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), value.encode("utf-8"))


SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("permissions-policy", "geolocation=(), microphone=(), camera=()"),
    ("cache-control", "no-store"),
)

SendCallable = Callable[[Message], Awaitable[None]]

# Errors raised when trying to send to a client that has disconnected. There is
# nothing we can do about them, so they are swallowed rather than allowed to
# crash the ASGI connection handler.
_CONNECTION_ERRORS = (RemoteProtocolError, OSError)


def _wrap_send(send: SendCallable) -> SendCallable:
    """Wrap an ASGI send to swallow remote-disconnect errors."""

    async def wrapper(message: Message) -> None:
        with contextlib.suppress(*_CONNECTION_ERRORS):
            await send(message)

    return wrapper


def _error_bytes(code: str, message: str) -> bytes:
    return ApiError(code=code, message=message).model_dump_json().encode("utf-8")


async def _reject(
    send: SendCallable,
    status: int,
    code: str,
    message: str,
    *,
    headers: dict[str, str] | None = None,
) -> None:
    safe_send = _wrap_send(send)
    body = _error_bytes(code, message)
    merged = {
        "content-type": "application/json",
        "content-length": str(len(body)),
        **(headers or {}),
    }
    await safe_send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (key.encode("ascii"), value.encode("ascii")) for key, value in merged.items()
            ],
        }
    )
    await safe_send({"type": "http.response.body", "body": body})


class RequestSizeLimitMiddleware:
    """Reject oversized declared bodies and require length on write methods.

    A chunked body without ``Content-Length`` is refused for write methods so a
    client cannot hide an unbounded upload. The reverse proxy in front of the
    service should enforce the same hard cap at the edge.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int, settings: Settings | None = None) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.max_bytes <= 0:
            await self.app(scope, receive, _wrap_send(send))
            return

        headers = Headers(scope=scope)
        max_bytes = self.max_bytes
        # Tool output is larger than anything an operator sends.
        if (
            self.settings is not None
            and scope["path"] == RUNNER_RESULTS_PATH
            and is_gateway_token(headers.get(GATEWAY_TOKEN_HEADER), self.settings)
        ):
            max_bytes = max(max_bytes, MAX_RUNNER_RESULT_BYTES)
        raw_length = headers.get("content-length")
        if raw_length is not None:
            try:
                length = int(raw_length)
            except ValueError:
                length = -1
            if length < 0:
                await _reject(send, 400, "INVALID_CONTENT_LENGTH", "invalid Content-Length")
                return
            if length > max_bytes:
                await _reject(
                    send,
                    413,
                    "PAYLOAD_TOO_LARGE",
                    f"request body exceeds {max_bytes} bytes",
                )
                return
        elif scope["method"] in {"POST", "PUT", "PATCH"}:
            await _reject(
                send,
                411,
                "LENGTH_REQUIRED",
                "a Content-Length header is required for this method",
            )
            return

        await self.app(scope, receive, _wrap_send(send))


class SecurityHeadersMiddleware:
    """Attach conservative security headers to every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, _wrap_send(send))
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS:
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, _wrap_send(send_with_headers))


class TokenBucketLimiter:
    """A thread-safe token bucket keyed by client identity.

    Identities that stop sending requests are evicted after a TTL so the bucket
    tables cannot grow without bound under many distinct client addresses.
    """

    _TTL_SECONDS = 3_600  # drop identities unseen for an hour
    _SWEEP_INTERVAL = 60  # seconds between full sweeps of stale identities

    def __init__(self, *, per_minute: int, burst: int) -> None:
        if per_minute <= 0:
            raise ValueError("per_minute must be positive")
        self._capacity = float(max(1, burst))
        self._refill_per_second = per_minute / 60.0
        self._tokens: dict[str, float] = {}
        self._updated: dict[str, float] = {}
        self._lock = threading.Lock()
        self._last_sweep: float = 0.0

    def check(self, key: str, now: float) -> float | None:
        """Consume one token. Return a Retry-After delay, or None when allowed."""

        with self._lock:
            self._maybe_sweep(now)
            tokens = self._tokens.get(key, self._capacity)
            updated = self._updated.get(key, now)
            elapsed = max(0.0, now - updated)
            tokens = min(self._capacity, tokens + elapsed * self._refill_per_second)
            if tokens < 1.0:
                self._tokens[key] = tokens
                self._updated[key] = now
                missing = 1.0 - tokens
                return max(1.0, math.ceil(missing / self._refill_per_second))
            self._tokens[key] = tokens - 1.0
            self._updated[key] = now
            return None

    def _maybe_sweep(self, now: float) -> None:
        if now - self._last_sweep < self._SWEEP_INTERVAL:
            return
        self._last_sweep = now
        cutoff = now - self._TTL_SECONDS
        stale = [k for k, v in self._updated.items() if v < cutoff]
        for key in stale:
            self._tokens.pop(key, None)
            self._updated.pop(key, None)


def client_identity(scope: Scope, settings: Settings) -> str:
    """Prefer a verified proxy header only when trusted, else the socket peer."""

    headers = Headers(scope=scope)
    if settings.trust_forwarded_for:
        forwarded = headers.get("cf-connecting-ip")
        if forwarded:
            return forwarded.strip()
        chain = headers.get("x-forwarded-for")
        if chain:
            return chain.split(",", 1)[0].strip()
    client = scope.get("client")
    if client:
        return str(client[0])
    return "unknown"


class RateLimitMiddleware:
    """Apply a per-identity token bucket to non-exempt HTTP paths."""

    def __init__(self, app: ASGIApp, *, settings: Settings) -> None:
        self.app = app
        self.settings = settings
        self.limiter = (
            TokenBucketLimiter(
                per_minute=settings.rate_limit_per_minute,
                burst=settings.rate_limit_burst,
            )
            if settings.rate_limit_per_minute > 0
            else None
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.limiter is None:
            await self.app(scope, receive, _wrap_send(send))
            return
        if scope["method"] == "OPTIONS" or scope["path"] in EXEMPT_PATHS:
            await self.app(scope, receive, _wrap_send(send))
            return
        # The gateway asks once per tool request, and the engagement's own rate
        # limit governs those. Only the authenticated gateway skips this one.
        if scope["path"].startswith("/gateway/") and is_gateway_token(
            Headers(scope=scope).get(GATEWAY_TOKEN_HEADER), self.settings
        ):
            await self.app(scope, receive, _wrap_send(send))
            return

        identity = client_identity(scope, self.settings)
        retry_after = self.limiter.check(identity, time.monotonic())
        if retry_after is not None:
            await _reject(
                send,
                429,
                "RATE_LIMITED",
                "too many requests",
                headers={"retry-after": str(int(retry_after))},
            )
            return
        await self.app(scope, receive, _wrap_send(send))


def install_hardening(app: ASGIApp, settings: Settings) -> None:
    """Register the middlewares in the order they should wrap the app.

    Starlette executes the most recently added middleware outermost, so CORS is
    added last and remains the outermost layer for browser clients.
    """

    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware

    if not isinstance(app, FastAPI):  # pragma: no cover - defensive
        raise TypeError("install_hardening expects a FastAPI application")

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware, settings=settings)
    app.add_middleware(
        RequestSizeLimitMiddleware, max_bytes=settings.max_request_bytes, settings=settings
    )
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )
