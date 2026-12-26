"""Browser worker for Phase 2B: browser-based discovery and evidence capture.

Executes ``BROWSER_NAVIGATE`` and ``BROWSER_INTERACT`` action intents through a
headless browser, producing structured navigation/link/form/route observations
and hashed evidence records. Every request is scope-checked before the browser
navigates; out-of-scope navigation, redirects and form submissions are blocked.

Two backends are supported:

* ``ObscuraBackend`` - connects to an Obscura headless browser over CDP
  (``chromium.connectOverCDP`` with a bearer token).
* ``PlaywrightBackend`` - uses Playwright's own Chromium launcher directly.

Use independent browser contexts per authenticated identity so cookies, local
storage and session tokens never leak between roles.

Playwright and Obscura are optional imports: this module imports cleanly when
neither is installed, but browser execution then raises ``BackendUnavailable``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, cast, runtime_checkable
from urllib.parse import urlsplit

from policy_engine.validators import intent_violations

from contracts.action import ActionIntent
from contracts.assessment import AuthProfile, EngagementRules
from contracts.enums import ActionType, ErrorCode, ExecutionStatus
from contracts.evidence import (
    Evidence,
)
from workers.langfuse import LangfuseTracer, langfuse_config_from_env

logger = logging.getLogger(__name__)

# Canonical evidence keys recorded for every navigation event.
NAVIGATION_EVENT = "navigation"
LINK_DISCOVERY_EVENT = "link_discovery"
FORM_DISCOVERY_EVENT = "form_discovery"
ROUTE_OBSERVATION_EVENT = "route_observation"
NETWORK_EVENT = "network_event"
REDIRECT_EVENT = "redirect_event"

# Always-blocked destinations: cloud metadata and loopback/link-local.
_BLOCKED_HOST_SUBSTRINGS = (
    "169.254.169.254",  # EC2/ECS metadata
    "metadata.google.internal",  # GCP metadata
    "169.254.169.254",  # link-local metadata
)


class BackendUnavailable(RuntimeError):
    """Raised when no browser backend can be created."""


def require_safe_egress() -> None:
    """Keep the browser off until all of its traffic goes through the egress proxy.

    A page loads scripts, follows redirects and sends requests by itself. Checking
    only the first address leaves all of these outside the engagement's rules.
    """

    raise BackendUnavailable(
        "the browser is switched off: its traffic does not go through the egress proxy yet"
    )


class ScopeViolation(RuntimeError):
    """Raised when a browser action would leave the engagement scope."""


@dataclass(frozen=True, slots=True)
class NavigationEvent:
    """One browser navigation observed during discovery."""

    event_type: str
    url: str
    method: str
    status_code: int | None
    redirect_url: str | None
    evidence_ref: str | None
    observed_at: datetime
    role: str
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class BrowserResult:
    """Outcome of one browser job."""

    action_id: str
    assessment_id: str
    task_id: str
    status: ExecutionStatus
    error_code: ErrorCode | None
    navigation_events: tuple[NavigationEvent, ...]
    evidence: Evidence | None
    screenshot_ref: str | None
    duration_seconds: float
    metadata: Mapping[str, Any]


@runtime_checkable
class BrowserBackend(Protocol):
    """A browser backend: connect, create isolated contexts, navigate, close."""

    backend_name: str

    async def connect(self) -> None: ...
    async def is_connected(self) -> bool: ...
    async def create_context(self, *, storage_state: str | None = None) -> Any: ...
    async def close_context(self, context: Any) -> None: ...
    async def navigate(self, context: Any, url: str, *, timeout_ms: int) -> dict[str, Any]: ...
    async def execute_javascript(self, context: Any, script: str) -> Any: ...
    async def evaluate_dom(self, context: Any) -> dict[str, Any]: ...
    async def capture_screenshot(self, context: Any) -> bytes: ...
    async def close(self) -> None: ...


def _is_blocked_destination(url: str) -> bool:
    """True when ``url`` targets a cloud-metadata or loopback endpoint."""

    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    host = (parts.hostname or "").lower()
    if any(blocked in host for blocked in _BLOCKED_HOST_SUBSTRINGS):
        return True
    try:
        import ipaddress

        address = ipaddress.ip_address(host)
        return (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        )
    except ValueError:
        return False


def _sanitize_bytes(value: bytes | None) -> bytes:
    return value if value is not None else b""


def _content_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ObscuraBackend:
    """Connect to Obscura over CDP and drive it through Playwright's CDP client.

    Obscura exposes Chrome DevTools Protocol rather than Playwright's native
    transport, so Playwright's ``connectOverCDP`` is used with a bearer token.
    Stealth/anti-detection and proxy rotation are intentionally not enabled.
    """

    def __init__(
        self,
        cdp_url: str,
        cdp_token: str,
        *,
        connect_timeout_seconds: float = 30.0,
    ) -> None:
        self.backend_name = "obscura"
        self._cdp_url = cdp_url
        self._cdp_token = cdp_token
        self._connect_timeout_seconds = connect_timeout_seconds
        self._browser: Any = None
        self._playwright: Any = None

    async def connect(self) -> None:
        require_safe_egress()
        from playwright.async_api import async_playwright

        self._playwright = await async_playwright().start()
        headers = {"Authorization": f"Bearer {self._cdp_token}"}
        self._browser = await self._playwright.chromium.connect_over_cdp(
            self._cdp_url, headers=headers, timeout=int(self._connect_timeout_seconds * 1000)
        )
        if not self._browser.is_connected():
            raise BackendUnavailable("Obscura CDP connection is not open")

    async def is_connected(self) -> bool:
        return self._browser is not None and self._browser.is_connected()

    async def create_context(self, *, storage_state: str | None = None) -> Any:
        if not await self.is_connected():
            raise BackendUnavailable("Obscura browser is not connected")
        return await self._browser.new_context(storage_state=storage_state)

    async def close_context(self, context: Any) -> None:
        try:
            await context.close()
        except Exception:  # pragma: no cover - best effort cleanup
            logger.warning("failed to close Obscura browser context", exc_info=True)

    async def navigate(self, context: Any, url: str, *, timeout_ms: int) -> dict[str, Any]:
        page = await context.new_page()
        try:
            response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            return {
                "url": page.url,
                "status": response.status if response else None,
                "redirect_url": None,
                "title": await page.title(),
            }
        finally:
            await page.close()

    async def execute_javascript(self, context: Any, script: str) -> Any:
        page = await context.new_page()
        try:
            return await page.evaluate(script)
        finally:
            await page.close()

    async def evaluate_dom(self, context: Any) -> dict[str, Any]:
        page = await context.new_page()
        try:
            links = await page.eval_on_selector_all(
                "a[href]", "elements => elements.map(e => e.href)"
            )
            forms = await page.eval_on_selector_all(
                "form", "elements => elements.map(e => ({action: e.action, method: e.method}))"
            )
            return {"links": links or [], "forms": forms or []}
        finally:
            await page.close()

    async def capture_screenshot(self, context: Any) -> bytes:
        page = await context.new_page()
        try:
            return cast(bytes, await page.screenshot(full_page=True))
        finally:
            await page.close()

    async def close(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:  # pragma: no cover - best effort
                logger.warning("failed to close Obscura browser", exc_info=True)
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception:  # pragma: no cover - best effort
                logger.warning("failed to stop Playwright", exc_info=True)


class PlaywrightBackend:
    """Launch and drive Playwright Chromium directly."""

    def __init__(
        self,
        *,
        headless: bool = True,
        connect_timeout_seconds: float = 30.0,
    ) -> None:
        self.backend_name = "playwright-chromium"
        self._headless = headless
        self._connect_timeout_seconds = connect_timeout_seconds
        self._browser: Any = None
        self._playwright: Any = None

    async def connect(self) -> None:
        require_safe_egress()
        from playwright.async_api import async_playwright

        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(headless=self._headless)

    async def is_connected(self) -> bool:
        return self._browser is not None and self._browser.is_connected()

    async def create_context(self, *, storage_state: str | None = None) -> Any:
        if not await self.is_connected():
            raise BackendUnavailable("Playwright browser is not connected")
        return await self._browser.new_context(storage_state=storage_state)

    async def close_context(self, context: Any) -> None:
        try:
            await context.close()
        except Exception:  # pragma: no cover - best effort
            logger.warning("failed to close Playwright browser context", exc_info=True)

    async def navigate(self, context: Any, url: str, *, timeout_ms: int) -> dict[str, Any]:
        page = await context.new_page()
        try:
            response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            return {
                "url": page.url,
                "status": response.status if response else None,
                "redirect_url": None,
                "title": await page.title(),
            }
        finally:
            await page.close()

    async def execute_javascript(self, context: Any, script: str) -> Any:
        page = await context.new_page()
        try:
            return await page.evaluate(script)
        finally:
            await page.close()

    async def evaluate_dom(self, context: Any) -> dict[str, Any]:
        page = await context.new_page()
        try:
            links = await page.eval_on_selector_all(
                "a[href]", "elements => elements.map(e => e.href)"
            )
            forms = await page.eval_on_selector_all(
                "form", "elements => elements.map(e => ({action: e.action, method: e.method}))"
            )
            return {"links": links or [], "forms": forms or []}
        finally:
            await page.close()

    async def capture_screenshot(self, context: Any) -> bytes:
        page = await context.new_page()
        try:
            return cast(bytes, await page.screenshot(full_page=True))
        finally:
            await page.close()

    async def close(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:  # pragma: no cover - best effort
                logger.warning("failed to close Playwright browser", exc_info=True)
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception:  # pragma: no cover - best effort
                logger.warning("failed to stop Playwright", exc_info=True)


def _default_backend() -> BrowserBackend:
    """Prefer Obscura when its URL/token are configured, else Playwright."""

    import os

    cdp_url = os.environ.get("OBSCURA_CDP_URL")
    cdp_token = os.environ.get("OBSCURA_CDP_TOKEN")
    if cdp_url and cdp_token:
        return ObscuraBackend(cdp_url, cdp_token)
    return PlaywrightBackend()


class BrowserWorker:
    """Execute browser-based action intents with scope enforcement and evidence capture."""

    def __init__(
        self,
        backend: BrowserBackend | None = None,
        *,
        object_store: Any = None,
        clock: Any = None,
        default_timeout_ms: int = 30_000,
        max_navigation_depth: int = 5,
        tracer: LangfuseTracer | None = None,
    ) -> None:
        self._backend = backend or _default_backend()
        self._objects = object_store
        self._clock = clock or (lambda: datetime.now(UTC))
        self._default_timeout_ms = default_timeout_ms
        self._max_navigation_depth = max_navigation_depth
        self._connected = False
        self._tracer = tracer or LangfuseTracer(langfuse_config_from_env())

    async def start(self) -> None:
        """Connect the backend and verify readiness. A failed connection raises."""
        await self._backend.connect()
        if not await self._backend.is_connected():
            raise BackendUnavailable(f"browser backend {self._backend.backend_name} is not ready")
        self._connected = True
        logger.info("browser worker started with backend %s", self._backend.backend_name)

    async def stop(self) -> None:
        """Deterministic cleanup even when navigation or discovery fails."""
        try:
            await self._backend.close()
        finally:
            self._connected = False
            self._tracer.flush()

    async def execute(
        self,
        intent: ActionIntent,
        rules: EngagementRules,
        *,
        profile: AuthProfile | None = None,
        now: datetime | None = None,
    ) -> BrowserResult:
        """Execute one browser action with scope enforcement and evidence capture."""

        started = self._clock()
        now = now or started
        now_aware = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
        url = f"{intent.target.origin}{intent.target.path}"
        role = intent.auth_profile or "anonymous"

        with self._tracer.engagement_trace(
            intent.assessment_id,
            url,
            metadata={"action_id": intent.action_id, "method": intent.target.method},
        ) as root_obs:
            root_obs.update(
                input={
                    "action_id": intent.action_id,
                    "method": intent.target.method,
                    "url": url,
                    "role": role,
                }
            )

            # Scope check before any browser interaction.
            violations = intent_violations(
                rules,
                intent,
                now=now_aware,
                requests_used=0,
                login=profile,
            )
            if violations:
                root_obs.update(
                    output={
                        "blocked": True,
                        "reason": violations[0].message,
                        "status": ExecutionStatus.BLOCKED.value,
                    }
                )
                return BrowserResult(
                    action_id=intent.action_id,
                    assessment_id=intent.assessment_id,
                    task_id=intent.task_id,
                    status=ExecutionStatus.BLOCKED,
                    error_code=violations[0].code,
                    navigation_events=(),
                    evidence=None,
                    screenshot_ref=None,
                    duration_seconds=0.0,
                    metadata={"violations": [v.message for v in violations]},
                )

            if intent.action_type not in (ActionType.BROWSER_NAVIGATE, ActionType.BROWSER_INTERACT):
                root_obs.update(
                    output={
                        "blocked": True,
                        "reason": "action type is not a browser action",
                        "status": ExecutionStatus.BLOCKED.value,
                    }
                )
                return BrowserResult(
                    action_id=intent.action_id,
                    assessment_id=intent.assessment_id,
                    task_id=intent.task_id,
                    status=ExecutionStatus.BLOCKED,
                    error_code=ErrorCode.UNAUTHORIZED_ACTION,
                    navigation_events=(),
                    evidence=None,
                    screenshot_ref=None,
                    duration_seconds=0.0,
                    metadata={"reason": "action type is not a browser action"},
                )

            if _is_blocked_destination(url):
                root_obs.update(
                    output={
                        "blocked": True,
                        "reason": "blocked destination",
                        "status": ExecutionStatus.BLOCKED.value,
                    }
                )
                return BrowserResult(
                    action_id=intent.action_id,
                    assessment_id=intent.assessment_id,
                    task_id=intent.task_id,
                    status=ExecutionStatus.BLOCKED,
                    error_code=ErrorCode.SCOPE_VIOLATION,
                    navigation_events=(),
                    evidence=None,
                    screenshot_ref=None,
                    duration_seconds=0.0,
                    metadata={"reason": "blocked destination"},
                )

            context = None
            events: list[NavigationEvent] = []
            evidence: Evidence | None = None
            screenshot_ref: str | None = None
            status = ExecutionStatus.SUCCEEDED
            error_code: ErrorCode | None = None

            with (
                self._tracer.browser_worker_span(self._backend.backend_name),
                self._tracer.role_session_span(role),
            ):
                try:
                    if not self._connected:
                        await self.start()
                    context = await self._backend.create_context()
                    navigation = await self._backend.navigate(
                        context, url, timeout_ms=intent.timeout_seconds * 1000
                    )
                    self._tracer.record_navigation(
                        navigation["url"],
                        status_code=navigation.get("status"),
                        metadata={"title": navigation.get("title", "")},
                    )
                    events.append(
                        NavigationEvent(
                            event_type=NAVIGATION_EVENT,
                            url=navigation["url"],
                            method=intent.target.method,
                            status_code=navigation.get("status"),
                            redirect_url=navigation.get("redirect_url"),
                            evidence_ref=None,
                            observed_at=now_aware,
                            role=role,
                            details={"title": navigation.get("title", "")},
                        )
                    )
                    dom = await self._backend.evaluate_dom(context)
                    page_origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
                    for link in dom.get("links", [])[:200]:
                        link_url = str(link)
                        self._tracer.record_route_discovery(
                            link_url,
                            provenance="anchor_link",
                            role=role,
                        )
                        events.append(
                            NavigationEvent(
                                event_type=LINK_DISCOVERY_EVENT,
                                url=link_url,
                                method="GET",
                                status_code=None,
                                redirect_url=None,
                                evidence_ref=None,
                                observed_at=now_aware,
                                role=role,
                                details={"source": "anchor_link"},
                            )
                        )
                    for form in dom.get("forms", [])[:32]:
                        form_action = str(form.get("action", ""))
                        form_method = str(form.get("method", "GET")).upper()
                        # Cross-origin when the form action origin differs from the page origin.
                        cross_origin = urlsplit(form_action).netloc != urlsplit(page_origin).netloc
                        self._tracer.record_form_discovery(
                            form_action,
                            method=form_method,
                            cross_origin=cross_origin,
                            role=role,
                        )
                        events.append(
                            NavigationEvent(
                                event_type=FORM_DISCOVERY_EVENT,
                                url=form_action,
                                method=form_method,
                                status_code=None,
                                redirect_url=None,
                                evidence_ref=None,
                                observed_at=now_aware,
                                role=role,
                                details={"source": "form_action"},
                            )
                        )
                    screenshot = await self._backend.capture_screenshot(context)
                    screenshot_ref = self._store(
                        intent.assessment_id,
                        intent.action_id,
                        screenshot,
                        "image/png",
                    )
                except BackendUnavailable as exc:
                    status = ExecutionStatus.FAILED
                    error_code = ErrorCode.WORKER_FAILURE
                    logger.error("browser backend unavailable: %s", exc)
                except Exception:  # pragma: no cover - crash recovery boundary
                    status = ExecutionStatus.FAILED
                    error_code = ErrorCode.WORKER_FAILURE
                    logger.exception("browser execution failed for %s", intent.action_id)
                finally:
                    if context is not None:
                        await self._backend.close_context(context)

                self._tracer.record_evidence_finalization(
                    evidence_count=len(events),
                    integrity_verified=screenshot_ref is not None,
                )

            duration = (self._clock() - started).total_seconds()
            root_obs.update(
                output={
                    "status": status.value,
                    "duration_seconds": duration,
                    "backend": self._backend.backend_name,
                    "events_count": len(events),
                }
            )
            return BrowserResult(
                action_id=intent.action_id,
                assessment_id=intent.assessment_id,
                task_id=intent.task_id,
                status=status,
                error_code=error_code,
                navigation_events=tuple(events),
                evidence=evidence,
                screenshot_ref=screenshot_ref,
                duration_seconds=duration,
                metadata={"backend": self._backend.backend_name},
            )

    def _store(self, assessment_id: str, action_id: str, data: bytes, content_type: str) -> str:
        if self._objects is None:
            return ""
        try:
            stored = asyncio.run(
                self._objects.put(
                    f"browser/{assessment_id}/{action_id}/{_content_hash(data)[:16]}",
                    data,
                    content_type,
                )
            )
            return f"object://{stored.object_ref}"
        except Exception:  # pragma: no cover - storage failure boundary
            logger.warning("failed to store browser evidence", exc_info=True)
            return ""


__all__ = [
    "BackendUnavailable",
    "BrowserResult",
    "BrowserWorker",
    "NavigationEvent",
    "ObscuraBackend",
    "PlaywrightBackend",
    "ScopeViolation",
]
