"""Langfuse observability integration for browser and scan execution.

Follows the Langfuse Python SDK v5 best practices:

* One SDK client per public key (``Langfuse(...)`` reuses the SDK resource
  manager singleton), created lazily after env vars are loaded.
* ``auth_check()`` on startup to validate credentials.
* ``start_as_current_observation()`` context managers with typed observations
  (``span`` for operations, ``create_event`` for point-in-time actions) so the
  span hierarchy is correct and shows up in the Langfuse Agent Graph.
* ``propagate_attributes()`` so ``session_id``/``trace_name``/``metadata`` flow
  to every child observation without being passed manually.
* ``update()`` on the root observation for trace input/output.
* ``flush()`` at shutdown; never blocks execution.
* Sensitive data (passwords, tokens, cookies, authorization headers) is
  redacted before it ever reaches Langfuse.

If the SDK or credentials are unavailable, every operation is a no-op and
browser execution continues unaffected.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from typing import Any

from policy_engine.redaction import redact_text

logger = logging.getLogger(__name__)

_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "session",
        "cookie",
        "authorization",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-goog-api-key",
        "private_key",
        "access_token",
        "refresh_token",
        "csrf",
        "csrf_token",
    }
)


# Names of query fields are useful; their values belong to the target, whatever they are called.
_QUERY_VALUE_RE = re.compile(r"([?&;][^=&;#\s]+=)[^&;#\s]+")
_URL_LOGIN_RE = re.compile(r"(://)[^/?#\s@]+@")


def _clean_text(value: str) -> str:
    """Hide every value inside a web address, then the usual secrets, then shorten."""

    without_login = _URL_LOGIN_RE.sub(r"\1[REDACTED]@", value)
    return redact_text(_QUERY_VALUE_RE.sub(r"\1[REDACTED]", without_login))[:500]


def _is_enabled() -> bool:
    return os.environ.get("LANGFUSE_ENABLED", "false").lower() in {"1", "true", "yes", "on"}


def _env(name: str) -> str | None:
    return os.environ.get(name) or None


@dataclass(frozen=True, slots=True)
class LangfuseConfig:
    enabled: bool
    public_key: str | None
    secret_key: str | None = field(repr=False)
    base_url: str | None
    environment: str
    release: str | None
    sample_rate: float


def langfuse_config_from_env() -> LangfuseConfig:
    """Read Langfuse configuration from the environment."""

    enabled = _is_enabled()
    sample_rate = 1.0
    raw_rate = _env("LANGFUSE_SAMPLE_RATE")
    if raw_rate is not None:
        try:
            sample_rate = max(0.0, min(1.0, float(raw_rate)))
        except ValueError:
            logger.warning("invalid LANGFUSE_SAMPLE_RATE %r; using 1.0", raw_rate)
            sample_rate = 1.0
    return LangfuseConfig(
        enabled=enabled,
        public_key=_env("LANGFUSE_PUBLIC_KEY"),
        secret_key=_env("LANGFUSE_SECRET_KEY"),
        base_url=_env("LANGFUSE_BASE_URL"),
        environment=_env("LANGFUSE_ENVIRONMENT") or "development",
        release=_env("LANGFUSE_RELEASE"),
        sample_rate=sample_rate,
    )


def _sanitize_value(key: str, value: Any) -> Any:
    lowered = str(key).lower()
    if any(marker in lowered for marker in _SENSITIVE_KEYS):
        return "[REDACTED]"
    if isinstance(value, str):
        return _clean_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, Mapping):
        return {str(k): _sanitize_value(k, v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value("item", item) for item in value][:50]
    return _clean_text(str(value))


def sanitize_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Return a metadata copy with sensitive keys redacted and values bounded."""

    return {str(k): _sanitize_value(k, v) for k, v in metadata.items()}


class _NoopObservation:
    """Stand-in yielded when telemetry is disabled or the SDK fails."""

    def update(self, **kwargs: Any) -> None:
        return None


class _CleanObservation:
    """Give callers an observation that cannot send anything uncleaned."""

    def __init__(self, observation: Any) -> None:
        self._observation = observation

    def update(self, **kwargs: Any) -> None:
        try:
            self._observation.update(**sanitize_metadata(kwargs))
        except Exception as exc:
            logger.warning("Langfuse update failed: %s", exc)


@contextlib.contextmanager
def _safe_observation(
    cm_factory: Callable[[], AbstractContextManager[Any]],
    label: str,
) -> Iterator[Any]:
    """Enter a telemetry context manager; never let telemetry failures escape."""

    try:
        cm = cm_factory()
        observation = cm.__enter__()
    except Exception as exc:
        logger.warning("Langfuse %s failed: %s", label, exc)
        yield _NoopObservation()
        return

    try:
        yield _CleanObservation(observation)
    except BaseException:
        exc_info = sys.exc_info()
        try:
            cm.__exit__(*exc_info)
        except Exception as exc:
            logger.warning("Langfuse %s exit failed: %s", label, exc)
        raise
    else:
        try:
            cm.__exit__(None, None, None)
        except Exception as exc:
            logger.warning("Langfuse %s exit failed: %s", label, exc)


class LangfuseTracer:
    """Trace-hierarchy facade for engagement execution.

    Hierarchy::

        Engagement Execution
        +-- Target Validation
        +-- Browser Worker
        |   +-- Role N Session
        |       +-- Authentication
        |       +-- Navigation
        |       +-- Route Discovery
        |       +-- Form Discovery
        |       +-- Evidence Recording
        +-- ZAP Integration
        |   +-- Proxy Verification
        |   +-- Passive Scan
        |   +-- Alert Collection
        +-- Route Recall Evaluation
        +-- Evidence Finalization

    Telemetry is non-blocking: SDK errors are caught and logged, never raised.
    """

    def __init__(self, config: LangfuseConfig | None = None) -> None:
        self._config = config or langfuse_config_from_env()
        self._client: Any = None
        self._initialized = False
        self._enabled = self._config.enabled

    # ------------------------------------------------------------------ setup

    def _ensure_client(self) -> None:
        """Initialize the Langfuse SDK client lazily and validate credentials.

        Safe to call repeatedly; subsequent calls are no-ops.
        """

        if self._initialized:
            return
        self._initialized = True
        if not self._enabled:
            return
        if not self._config.public_key or not self._config.secret_key:
            logger.warning("Langfuse enabled but credentials are missing; tracing disabled")
            self._enabled = False
            return
        try:
            # Import after environment variables are loaded (SDK best practice).
            from langfuse import Langfuse

            self._client = Langfuse(
                public_key=self._config.public_key,
                secret_key=self._config.secret_key,
                base_url=self._config.base_url,
                environment=self._config.environment,
                release=self._config.release,
                sample_rate=self._config.sample_rate,
            )
            # Verify credentials before sending anything. Blocking one-time call.
            if not self._client.auth_check():
                logger.warning("Langfuse auth check failed; tracing disabled")
                self._client = None
                self._enabled = False
                return
            logger.info("Langfuse client initialized and authenticated")
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse client initialization failed: %s", exc)
            self._client = None
            self._enabled = False

    def initialize(self) -> None:
        """Initialize the client eagerly (blocking; call from a worker thread)."""

        self._ensure_client()

    @property
    def enabled(self) -> bool:
        return self._enabled and self._client is not None

    # ------------------------------------------------------------------ root trace

    @contextlib.contextmanager
    def engagement_trace(
        self,
        engagement_id: str,
        target_url: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> Iterator[Any]:
        """Root trace for one engagement execution.

        Yields the root observation so callers can call ``.update()`` with the
        overall input/output, or a no-op observation when telemetry is disabled.
        """

        self._ensure_client()
        if not self.enabled or self._client is None:
            yield _NoopObservation()
            return
        client = self._client

        @contextlib.contextmanager
        def _root() -> Iterator[Any]:
            from langfuse import propagate_attributes

            with (
                client.start_as_current_observation(
                    as_type="span",
                    name=f"engagement-{engagement_id}",
                    input=sanitize_metadata({"target_url": target_url}),
                    metadata=sanitize_metadata(metadata or {}),
                ) as observation,
                propagate_attributes(
                    session_id=engagement_id,
                    trace_name=f"engagement-{engagement_id}",
                    environment=self._config.environment,
                    metadata=sanitize_metadata(
                        {"engagement_id": engagement_id, **(metadata or {})}
                    ),
                ),
            ):
                yield observation

        with _safe_observation(_root, "engagement trace") as observation:
            yield observation

    # ------------------------------------------------------------------ spans

    @contextlib.contextmanager
    def browser_worker_span(self, backend: str) -> Iterator[Any]:
        """Span for the browser worker execution."""

        self._ensure_client()
        if not self.enabled or self._client is None:
            yield _NoopObservation()
            return
        client = self._client
        with _safe_observation(
            lambda: client.start_as_current_observation(
                as_type="span",
                name="browser-worker",
                metadata={"browser_backend": backend},
            ),
            "browser-worker span",
        ) as span:
            yield span

    @contextlib.contextmanager
    def role_session_span(self, role: str) -> Iterator[Any]:
        """Span for one authenticated role's browser session."""

        self._ensure_client()
        if not self.enabled or self._client is None:
            yield _NoopObservation()
            return
        client = self._client
        with _safe_observation(
            lambda: client.start_as_current_observation(
                as_type="span",
                name=f"role-session-{role}",
                metadata={"role": role},
            ),
            "role-session span",
        ) as span:
            yield span

    # ------------------------------------------------------------------ events

    def _event(self, name: str, metadata: Mapping[str, Any]) -> None:
        self._ensure_client()
        if not self.enabled or self._client is None:
            return
        try:
            self._client.create_event(name=name, metadata=sanitize_metadata(metadata))
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse %s event failed: %s", name, exc)

    def record_authentication(
        self,
        role: str,
        *,
        success: bool,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Event for an authentication attempt."""

        self._event(
            f"authentication-{role}",
            {"authentication_success": success, **(metadata or {})},
        )

    def record_navigation(
        self,
        url: str,
        *,
        status_code: int | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Event for a browser navigation."""

        self._event(
            "navigation",
            {"url": url, "status_code": status_code, **(metadata or {})},
        )

    def record_route_discovery(
        self,
        route: str,
        *,
        provenance: str,
        role: str,
    ) -> None:
        """Event for a discovered route."""

        self._event(
            "route-discovery",
            {"route": route, "provenance": provenance, "role": role},
        )

    def record_form_discovery(
        self,
        action: str,
        *,
        method: str,
        cross_origin: bool,
        role: str,
    ) -> None:
        """Event for a discovered form action."""

        self._event(
            "form-discovery",
            {
                "action": action,
                "method": method,
                "cross_origin": cross_origin,
                "role": role,
            },
        )

    def record_zap_passive_scan(self, *, alert_count: int) -> None:
        """Event for a ZAP passive scan result."""

        self._event("zap-passive-scan", {"zap_alert_count": alert_count})

    def record_route_recall(
        self,
        role: str,
        *,
        recall: float,
        expected_count: int,
        discovered_count: int,
    ) -> None:
        """Event for a per-role route-recall measurement."""

        self._event(
            "route-recall",
            {
                "role": role,
                "route_recall": recall,
                "expected_route_count": expected_count,
                "discovered_route_count": discovered_count,
            },
        )

    def record_evidence_finalization(
        self,
        *,
        evidence_count: int,
        integrity_verified: bool,
    ) -> None:
        """Event for evidence persistence finalization."""

        self._event(
            "evidence-finalization",
            {
                "evidence_count": evidence_count,
                "integrity_verified": integrity_verified,
            },
        )

    # ------------------------------------------------------------------ scores

    def score_recall(self, role: str, *, recall: float) -> None:
        """Record a route-recall evaluation score on the current trace."""

        self._ensure_client()
        if not self.enabled or self._client is None:
            return
        try:
            self._client.score_current_trace(
                name=f"route_recall_{role}",
                value=recall,
                data_type="NUMERIC",
            )
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse recall score failed: %s", exc)

    # ------------------------------------------------------------------ shutdown

    def flush(self) -> None:
        """Best-effort flush at shutdown; never blocks execution."""

        if self._client is None:
            return
        try:
            self._client.flush()
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse flush failed: %s", exc)

    def close(self) -> None:
        self.flush()


__all__ = [
    "LangfuseConfig",
    "LangfuseTracer",
    "langfuse_config_from_env",
    "sanitize_metadata",
]
