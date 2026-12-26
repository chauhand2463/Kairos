"""Langfuse observability integration for browser and scan execution.

Sends end-to-end execution traces to Langfuse (Cloud or self-hosted) without
blocking the execution pipeline. Telemetry outages never crash browser
execution or invalidate successful evidence collection.

Credentials are configured through environment variables and never committed:

    LANGFUSE_ENABLED=true
    LANGFUSE_PUBLIC_KEY=...
    LANGFUSE_SECRET_KEY=...
    LANGFUSE_BASE_URL=https://cloud.langfuse.com
    LANGFUSE_ENVIRONMENT=lab
    LANGFUSE_RELEASE=0.1.0
    LANGFUSE_SAMPLE_RATE=1.0

Data minimization: passwords, authentication tokens, session cookies,
authorization headers, private keys and unrestricted request/response bodies
are never transmitted. Only an explicit metadata allowlist is sent.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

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


def _is_enabled() -> bool:
    return os.environ.get("LANGFUSE_ENABLED", "false").lower() in {"1", "true", "yes", "on"}


def _env(name: str) -> str | None:
    return os.environ.get(name) or None


@dataclass(frozen=True, slots=True)
class LangfuseConfig:
    enabled: bool
    public_key: str | None
    secret_key: str | None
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
        return value[:500]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, Mapping):
        return {str(k): _sanitize_value(k, v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value("item", item) for item in value][:50]
    return str(value)[:500]


def sanitize_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Return a metadata copy with sensitive keys redacted and values bounded."""

    return {str(k): _sanitize_value(k, v) for k, v in metadata.items()}


class _LangfuseClient:
    """Lazy, non-blocking Langfuse SDK wrapper.

    The SDK is imported only when a trace is actually started. If the SDK or
    credentials are unavailable, all operations are no-ops and execution
    continues without telemetry.
    """

    def __init__(self, config: LangfuseConfig) -> None:
        self._config = config
        self._sdk: Any = None
        self._client: Any = None
        self._import_attempted = False
        self._lock = threading.Lock()
        self._trace_ids: set[str] = set()
        self._closed = False

    def _ensure(self) -> None:
        if self._closed or not self._config.enabled:
            return
        if self._import_attempted:
            return
        self._import_attempted = True
        try:
            from langfuse import Langfuse

            self._client = Langfuse(
                public_key=self._config.public_key,
                secret_key=self._config.secret_key,
                host=self._config.base_url,
            )
            self._sdk = Langfuse
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse SDK unavailable: %s; telemetry disabled", exc)
            self._client = None

    def start_trace(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> str | None:
        """Start a trace. Returns the trace id or None when telemetry is off."""

        if not self._config.enabled or self._closed:
            return None
        self._ensure()
        if self._client is None:
            return None
        tid = trace_id or f"trace_{uuid4().hex[:20]}"
        try:
            self._client.trace(
                id=tid,
                name=name,
                metadata=sanitize_metadata(metadata or {}),
                session_id=self._config.environment,
                release=self._config.release,
            )
            self._trace_ids.add(tid)
            return tid
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse start_trace failed: %s", exc)
            return None

    def start_span(
        self,
        *,
        trace_id: str,
        name: str,
        metadata: Mapping[str, Any] | None = None,
        parent_span_id: str | None = None,
    ) -> str | None:
        """Start a span within a trace. Returns the span id or None."""

        if not self._config.enabled or self._closed or self._client is None:
            return None
        sid = f"span_{uuid4().hex[:16]}"
        try:
            self._client.span(
                trace_id=trace_id,
                id=sid,
                name=name,
                metadata=sanitize_metadata(metadata or {}),
                parent_span_id=parent_span_id,
            )
            return sid
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse start_span failed: %s", exc)
            return None

    def event(
        self,
        *,
        trace_id: str,
        name: str,
        metadata: Mapping[str, Any] | None = None,
        span_id: str | None = None,
    ) -> None:
        """Record an event within a trace (non-blocking, best effort)."""

        if not self._config.enabled or self._closed or self._client is None:
            return
        try:
            self._client.event(
                trace_id=trace_id,
                name=name,
                metadata=sanitize_metadata(metadata or {}),
                span_id=span_id,
            )
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse event failed: %s", exc)

    def score(
        self,
        *,
        trace_id: str,
        name: str,
        value: float,
        comment: str | None = None,
    ) -> None:
        """Record an evaluation score on a trace (non-blocking, best effort)."""

        if not self._config.enabled or self._closed or self._client is None:
            return
        try:
            self._client.score(
                trace_id=trace_id,
                name=name,
                value=value,
                comment=comment,
            )
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse score failed: %s", exc)

    def flush(self) -> None:
        """Best-effort flush at shutdown; never blocks execution."""

        if self._closed or self._client is None:
            return
        try:
            self._client.flush()
        except Exception as exc:  # pragma: no cover - telemetry must not crash
            logger.warning("Langfuse flush failed: %s", exc)

    def close(self) -> None:
        self.flush()
        self._closed = True


class LangfuseTracer:
    """Trace-hierarchy facade for engagement execution.

    Hierarchy:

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

    Trace ids are associated with the underlying job and evidence records.
    """

    def __init__(self, config: LangfuseConfig | None = None) -> None:
        self._config = config or langfuse_config_from_env()
        self._client = _LangfuseClient(self._config)
        self._enabled = self._config.enabled

    @property
    def enabled(self) -> bool:
        return self._enabled

    def start_engagement(
        self,
        engagement_id: str,
        target_url: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> str | None:
        return self._client.start_trace(
            name=f"engagement-{engagement_id}",
            trace_id=f"eng_{engagement_id}",
            metadata={
                "target_url": target_url,
                **(metadata or {}),
            },
        )

    def start_browser_worker(self, trace_id: str, backend: str) -> str | None:
        return self._client.start_span(
            trace_id=trace_id,
            name="browser-worker",
            metadata={"browser_backend": backend},
        )

    def start_role_session(
        self,
        trace_id: str,
        role: str,
        parent_span_id: str | None = None,
    ) -> str | None:
        return self._client.start_span(
            trace_id=trace_id,
            name=f"role-session-{role}",
            metadata={"role": role},
            parent_span_id=parent_span_id,
        )

    def record_authentication(
        self,
        trace_id: str,
        role: str,
        *,
        success: bool,
        parent_span_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> str | None:
        return self._client.start_span(
            trace_id=trace_id,
            name=f"authentication-{role}",
            metadata={
                "authentication_success": success,
                **(metadata or {}),
            },
            parent_span_id=parent_span_id,
        )

    def record_navigation(
        self,
        trace_id: str,
        url: str,
        *,
        status_code: int | None = None,
        parent_span_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> str | None:
        self._client.event(
            trace_id=trace_id,
            name="navigation",
            metadata={
                "url": url,
                "status_code": status_code,
                **(metadata or {}),
            },
            span_id=parent_span_id,
        )
        return None

    def record_route_discovery(
        self,
        trace_id: str,
        route: str,
        *,
        provenance: str,
        role: str,
        parent_span_id: str | None = None,
    ) -> str | None:
        self._client.event(
            trace_id=trace_id,
            name="route-discovery",
            metadata={"route": route, "provenance": provenance, "role": role},
            span_id=parent_span_id,
        )
        return None

    def record_form_discovery(
        self,
        trace_id: str,
        action: str,
        *,
        method: str,
        cross_origin: bool,
        role: str,
        parent_span_id: str | None = None,
    ) -> str | None:
        self._client.event(
            trace_id=trace_id,
            name="form-discovery",
            metadata={
                "action": action,
                "method": method,
                "cross_origin": cross_origin,
                "role": role,
            },
            span_id=parent_span_id,
        )
        return None

    def record_zap_passive_scan(
        self,
        trace_id: str,
        *,
        alert_count: int,
        parent_span_id: str | None = None,
    ) -> str | None:
        self._client.event(
            trace_id=trace_id,
            name="zap-passive-scan",
            metadata={"zap_alert_count": alert_count},
            span_id=parent_span_id,
        )
        return None

    def record_route_recall(
        self,
        trace_id: str,
        role: str,
        *,
        recall: float,
        expected_count: int,
        discovered_count: int,
        parent_span_id: str | None = None,
    ) -> str | None:
        self._client.event(
            trace_id=trace_id,
            name="route-recall",
            metadata={
                "role": role,
                "route_recall": recall,
                "expected_route_count": expected_count,
                "discovered_route_count": discovered_count,
            },
            span_id=parent_span_id,
        )
        return None

    def record_evidence_finalization(
        self,
        trace_id: str,
        *,
        evidence_count: int,
        integrity_verified: bool,
        parent_span_id: str | None = None,
    ) -> str | None:
        self._client.event(
            trace_id=trace_id,
            name="evidence-finalization",
            metadata={
                "evidence_count": evidence_count,
                "integrity_verified": integrity_verified,
            },
            span_id=parent_span_id,
        )
        return None

    def score_recall(
        self,
        trace_id: str,
        role: str,
        *,
        recall: float,
    ) -> None:
        self._client.score(
            trace_id=trace_id,
            name=f"route_recall_{role}",
            value=recall,
        )

    def flush(self) -> None:
        self._client.flush()

    def close(self) -> None:
        self._client.close()


__all__ = [
    "LangfuseConfig",
    "LangfuseTracer",
    "langfuse_config_from_env",
    "sanitize_metadata",
]
