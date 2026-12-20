"""Scope-aware egress proxy. This is the only process that connects to labs.

Every request/response is persisted to PostgreSQL so operators can inspect
traffic history (Burp Suite-style HTTP history) across worker restarts.
"""

from __future__ import annotations

import base64
import contextlib
import hmac
import ipaddress
import socket
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
from evidence.hashing import canonical_json_bytes, sha256_hex
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, status
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.validators import (
    address_allowed,
    engagement_violations,
    origin_violations,
)

from aihacker_database import UnitOfWorkFactory
from contracts.action import ActionIntent
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.enums import TERMINAL_ASSESSMENT_STATES, Decision, ErrorCode
from contracts.policy import PolicyDecision
from workers.models import ForwardRequest, ForwardResponse, PreflightRequest
from workers.proxy_limits import (
    InMemoryProxyLimiter,
    PostgresProxyLimiter,
    ProxyLimiter,
    RateLimitExceeded,
)
from workers.settings import WorkerSettings

Resolver = Callable[[str, int], list[str]]


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve a hostname to unique numeric addresses in deterministic order."""

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = dict.fromkeys(str(info[4][0]) for info in infos)
    return sorted(addresses)


class _PinnedNetworkBackend(httpcore.NetworkBackend):
    """Network backend that connects only to a pre-approved IP.

    The HTTP request/URL keeps the original hostname so TLS SNI and certificate
    verification remain bound to that hostname; the TCP connection is pinned.
    """

    def __init__(self, allowed_ip: str, *, backend: httpcore.NetworkBackend | None = None) -> None:
        self._allowed_ip = allowed_ip
        self._backend = backend or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        # Pin the actual TCP destination; ignore any re-resolved address.
        return self._backend.connect_tcp(
            self._allowed_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def _error_code(reasons: list[str]) -> ErrorCode:
    for reason in reasons:
        code = reason.split(":", 1)[0]
        try:
            return ErrorCode(code)
        except ValueError:
            continue
    return ErrorCode.SCOPE_VIOLATION


def _encoded(value: object) -> str:
    return base64.b64encode(canonical_json_bytes(value)).decode("ascii")


def _header_map(headers: httpx.Headers) -> dict[str, str]:
    """Collapse multi-valued headers into one deterministic mapping."""

    grouped: dict[str, list[str]] = {}
    for key, value in headers.multi_items():
        grouped.setdefault(key, []).append(value)
    return {key: ", ".join(values) for key, values in grouped.items()}


def _host_header(host: str, port: int, scheme: str) -> str:
    # Default ports are omitted: some edges (e.g. Flipkart) reject Host: host:443.
    authority = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme.lower() == "https" else 80
    return authority if port == default_port else f"{authority}:{port}"


def _pinned_netloc(ip: str, port: int, scheme: str) -> str:
    if scheme.lower() == "https":
        raise ValueError("HTTPS pinning uses the network backend, not the URL")
    return f"[{ip}]:{port}" if ipaddress.ip_address(ip).version == 6 else f"{ip}:{port}"


class EgressProxy:
    """Evaluate policy, consume budget, then make one unpinned-redirect request.

    Every exchange is persisted to ``proxy_exchanges`` via the UnitOfWork so
    traffic history survives worker restarts and is queryable through the API.
    """

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        settings: WorkerSettings,
        *,
        resolver: Resolver | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        limiter: ProxyLimiter | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._settings = settings
        self._resolver = resolver or default_resolver
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))
        self._limiter = limiter or InMemoryProxyLimiter()

    def preflight(self, request: PreflightRequest) -> PreflightReport:
        now = self._clock()
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(request.assessment_id)
        if rules is None:
            raise KeyError(f"assessment {request.assessment_id!r} has no engagement rules")

        authorization = engagement_violations(rules, now=now)
        origin = origin_violations(rules, request.origin)
        parts = urlsplit(request.origin)
        host = parts.hostname or ""
        port = parts.port or 80
        addresses = self._resolver(host, port) if host and not origin else []
        allowed = [address for address in addresses if address_allowed(rules, address)]
        checks = [
            PreflightCheck(
                name="authorization",
                passed=not authorization,
                detail=(
                    "engagement authorization and constraints are valid"
                    if not authorization
                    else "; ".join(item.message for item in authorization)
                ),
                error_code=_error_code([item.message for item in authorization])
                if authorization
                else None,
            ),
            PreflightCheck(
                name="origin",
                passed=not origin,
                detail=(
                    f"origin {request.origin} is in scope"
                    if not origin
                    else "; ".join(item.message for item in origin)
                ),
                error_code=_error_code([item.message for item in origin]) if origin else None,
            ),
            PreflightCheck(
                name="dns",
                passed=bool(addresses) and len(allowed) == len(addresses),
                detail=(
                    f"resolved {len(allowed)} permitted address(es): {', '.join(allowed)}"
                    if addresses and len(allowed) == len(addresses)
                    else f"unpermitted or missing addresses: {', '.join(addresses)}"
                ),
                error_code=ErrorCode.SCOPE_VIOLATION
                if not addresses or len(allowed) != len(addresses)
                else None,
            ),
        ]
        return PreflightReport(
            assessment_id=request.assessment_id,
            passed=all(check.passed for check in checks),
            checks=checks,
            checked_at=now,
        )

    def forward(self, request: ForwardRequest) -> ForwardResponse:
        intent = ActionIntent.model_validate(request.intent)
        if intent.assessment_id != request.assessment_id:
            raise ValueError("intent assessment_id does not match the request")
        now = self._clock()

        release_limit: Callable[[], None] | None = None
        try:
            # ---- Phase 1: policy evaluation + DB writes inside one transaction ----
            with self._uow_factory() as unit:
                rules = unit.assessments.get_rules(intent.assessment_id)
                row = unit.assessments.get(intent.assessment_id)
                if rules is None or row is None:
                    raise KeyError(f"assessment {intent.assessment_id!r} does not exist")
                if row.paused or row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                    denied = self._make_decision(
                        intent.assessment_id,
                        f"{ErrorCode.ASSESSMENT_INTERRUPTED.value}: assessment is not active",
                        now,
                    )
                    self._record(unit, intent.assessment_id, denied, now)
                    response = self._denied(denied)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=[],
                        now=now,
                        start_time=None,
                    )
                    return response
                started_at = row.started_at or row.assessment.created_at
                if started_at.tzinfo is None:
                    started_at = started_at.replace(tzinfo=UTC)
                if (
                    now - started_at
                ).total_seconds() >= rules.constraints.max_total_duration_seconds:
                    denied = self._make_decision(
                        intent.assessment_id,
                        f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: total duration exceeded",
                        now,
                    )
                    self._record(unit, intent.assessment_id, denied, now)
                    response = self._denied(denied)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=[],
                        now=now,
                        start_time=None,
                    )
                    return response
                usage = UsageState(requests_used=row.requests_used)
                decision_id = f"dec_{sha256_hex(canonical_json_bytes(['phase1-forward', intent.action_id]))[:16]}"
                initial = evaluate(intent, rules, usage, NetFacts(), now, decision_id=decision_id)
                if initial.decision is not Decision.ALLOW:
                    self._record(unit, intent.assessment_id, initial, now)
                    response = self._denied(initial)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=[],
                        now=now,
                        start_time=None,
                    )
                    return response

                parts = urlsplit(intent.target.origin)
                host = parts.hostname or ""
                port = parts.port or (443 if parts.scheme == "https" else 80)
                addresses = self._resolver(host, port)
                resolved = evaluate(
                    intent,
                    rules,
                    usage,
                    NetFacts(resolved_ips=tuple(addresses)),
                    now,
                    decision_id=decision_id,
                )
                if resolved.decision is not Decision.ALLOW:
                    self._record(unit, intent.assessment_id, resolved, now)
                    response = self._denied(resolved, resolved_ips=addresses)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=addresses,
                        now=now,
                        start_time=None,
                    )
                    return response

                permitted = [address for address in addresses if address_allowed(rules, address)]
                if not permitted:
                    denied = self._make_decision(
                        intent.assessment_id,
                        f"{ErrorCode.SCOPE_VIOLATION.value}: no permitted resolved address",
                        now,
                    )
                    self._record(unit, intent.assessment_id, denied, now)
                    response = self._denied(denied, resolved_ips=addresses)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=addresses,
                        now=now,
                        start_time=None,
                    )
                    return response

                # Enforce per-assessment/target RPS and per-assessment concurrency limits.
                try:
                    release_limit = self._limiter.acquire(
                        assessment_id=intent.assessment_id,
                        target_host=host.lower(),
                        rps=rules.constraints.max_requests_per_second,
                        concurrency=rules.constraints.max_concurrent_requests,
                        global_concurrency=self._settings.max_global_concurrent_requests,
                    )
                except RateLimitExceeded as exc:
                    denied = self._make_decision(
                        intent.assessment_id,
                        f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: {exc}",
                        now,
                    )
                    self._record(unit, intent.assessment_id, denied, now)
                    response = self._denied(denied, resolved_ips=addresses)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=addresses,
                        now=now,
                        start_time=None,
                    )
                    return response

                try:
                    consumed = unit.assessments.increment_requests(
                        intent.assessment_id, max_total=rules.constraints.max_total_requests
                    )
                except Exception:
                    assert release_limit is not None
                    release_limit()
                    raise
                if consumed is None:
                    assert release_limit is not None
                    release_limit()
                    denied = self._make_decision(
                        intent.assessment_id,
                        f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: request budget exhausted",
                        now,
                    )
                    self._record(unit, intent.assessment_id, denied, now)
                    response = self._denied(denied, resolved_ips=addresses)
                    self._persist_traffic(
                        unit,
                        intent,
                        request,
                        response,
                        resolved_ips=addresses,
                        now=now,
                        start_time=None,
                    )
                    return response

                self._record(unit, intent.assessment_id, resolved, now)

                # Capture everything needed for traffic recording before exiting the
                # transaction. The HTTP call happens outside the DB transaction.
                traffic_payload: dict[str, Any] = {
                    "exchange_id": f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}",
                    "assessment_id": intent.assessment_id,
                    "action_id": intent.action_id,
                    "method": intent.target.method,
                    "url": f"{intent.target.origin}{intent.target.path}",
                    "request_headers": dict(request.headers),
                    "request_body_b64": request.body_b64,
                    "resolved_ips": list(addresses),
                    "decision": resolved.decision.value,
                    "error_code": None,
                    "created_at": now,
                }

        except Exception:
            if release_limit is not None:
                with contextlib.suppress(Exception):
                    release_limit()
            raise
        # ---- Phase 2: HTTP call outside the DB transaction ----
        pinned_ip = permitted[0]
        request_url = self._request_url(intent, pinned_ip, host, port)
        request_headers = dict(request.headers)
        request_headers["host"] = _host_header(host, port, parts.scheme)
        body = b""
        if request.body_b64 is not None:
            body = base64.b64decode(request.body_b64, validate=True)
        request_bytes = canonical_json_bytes(
            {
                "method": intent.target.method,
                "url": request_url,
                "headers": request_headers,
                "body_b64": request.body_b64,
            }
        )
        start_time = time.monotonic()
        status_code: int | None = None
        response_headers: dict[str, str] = {}
        response_content = b""
        response_exceeded = False
        try:
            transport = self._transport
            if transport is None and parts.scheme == "https":
                # Pin TCP to the policy-approved IP while keeping hostname/SNI/cert validation.
                transport = httpx.HTTPTransport(verify=True, trust_env=False)
                # httpx verifies cert/SNI using the request URL hostname; backend pins TCP only.
                transport._pool = httpcore.ConnectionPool(
                    network_backend=_PinnedNetworkBackend(pinned_ip),
                    ssl_context=httpx.create_ssl_context(verify=True, trust_env=False),
                )
            with (
                httpx.Client(
                    transport=transport,
                    timeout=self._settings.timeout_seconds,
                    follow_redirects=False,
                    trust_env=False,
                ) as client,
                client.stream(
                    intent.target.method,
                    request_url,
                    headers=request_headers,
                    content=body,
                ) as http_response,
            ):
                status_code = http_response.status_code
                response_headers = _header_map(http_response.headers)
                chunks: list[bytes] = []
                received = 0
                for chunk in http_response.iter_bytes():
                    if received + len(chunk) > self._settings.max_response_bytes:
                        response_exceeded = True
                        break
                    received += len(chunk)
                    chunks.append(chunk)
                response_content = b"".join(chunks)
        except httpx.HTTPError:
            response_time_ms = int((time.monotonic() - start_time) * 1000)
            forward_resp = ForwardResponse(
                decision=resolved,
                request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
                resolved_ips=addresses,
                error_code=ErrorCode.NETWORK_FAILURE.value,
            )
            traffic_payload["status_code"] = None
            traffic_payload["response_time_ms"] = response_time_ms
            traffic_payload["response_headers"] = {}
            traffic_payload["response_body_b64"] = None
            traffic_payload["decision"] = resolved.decision.value
            traffic_payload["error_code"] = ErrorCode.NETWORK_FAILURE.value
            self._persist_traffic_payload(traffic_payload, response_time_ms)
            return forward_resp
        finally:
            if release_limit is not None:
                with contextlib.suppress(Exception):
                    release_limit()

        response_time_ms = int((time.monotonic() - start_time) * 1000)
        if response_exceeded:
            denied = self._make_decision(
                intent.assessment_id,
                f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: response exceeds "
                f"{self._settings.max_response_bytes} bytes",
                now,
            )
            with self._uow_factory() as audit_unit:
                self._record(audit_unit, intent.assessment_id, denied, now)
            forward_resp = ForwardResponse(
                decision=denied,
                status=status_code,
                headers={},
                body_b64=None,
                request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
                resolved_ips=addresses,
                error_code=ErrorCode.RESOURCE_LIMIT_EXCEEDED.value,
            )
            traffic_payload["status_code"] = status_code
            traffic_payload["response_time_ms"] = response_time_ms
            traffic_payload["response_headers"] = {}
            traffic_payload["response_body_b64"] = None
            traffic_payload["decision"] = denied.decision.value
            traffic_payload["error_code"] = ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
            self._persist_traffic_payload(traffic_payload, response_time_ms)
            return forward_resp

        body_b64 = base64.b64encode(response_content).decode("ascii")
        response_bytes = canonical_json_bytes(
            {
                "status": status_code,
                "headers": response_headers,
                "body_b64": body_b64,
            }
        )
        forward_resp = ForwardResponse(
            decision=resolved,
            status=status_code,
            headers=response_headers,
            body_b64=body_b64,
            request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
            response_b64=_encoded({"bytes": response_bytes.decode("utf-8")}),
            resolved_ips=addresses,
        )
        traffic_payload["status_code"] = status_code
        traffic_payload["response_time_ms"] = response_time_ms
        traffic_payload["response_headers"] = response_headers
        traffic_payload["response_body_b64"] = body_b64
        traffic_payload["decision"] = resolved.decision.value
        traffic_payload["error_code"] = None
        self._persist_traffic_payload(traffic_payload, response_time_ms)
        return forward_resp

    def _persist_traffic_payload(
        self, payload: dict[str, Any], response_time_ms: int | None
    ) -> None:
        """Persist one captured exchange to ``proxy_exchanges`` in its own transaction."""
        with self._uow_factory() as unit:
            unit.proxy_exchanges.create(
                exchange_id=payload["exchange_id"],
                assessment_id=payload["assessment_id"],
                action_id=payload["action_id"],
                method=payload["method"],
                url=payload["url"],
                status_code=payload["status_code"],
                response_time_ms=response_time_ms,
                request_headers=payload["request_headers"],
                request_body_b64=payload["request_body_b64"],
                response_headers=payload["response_headers"],
                response_body_b64=payload["response_body_b64"],
                resolved_ips=payload["resolved_ips"],
                decision=payload["decision"],
                error_code=payload["error_code"],
                created_at=payload["created_at"],
            )

    def _persist_traffic(
        self,
        unit: Any,
        intent: ActionIntent,
        request: ForwardRequest,
        response: ForwardResponse,
        *,
        resolved_ips: list[str],
        now: datetime,
        start_time: float | None = None,
        response_time_ms: int | None = None,
    ) -> None:
        """Persist one captured exchange to ``proxy_exchanges`` (denied paths)."""
        exchange_id = (
            f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
        )
        request_headers = dict(request.headers)
        request_body_b64 = request.body_b64

        response_headers: dict[str, str] = {}
        response_body_b64: str | None = None
        status_code: int | None = None
        if response.status is not None:
            status_code = response.status
            response_headers = dict(response.headers)
            response_body_b64 = response.body_b64

        if response_time_ms is None and start_time is not None:
            response_time_ms = int((time.monotonic() - start_time) * 1000)

        unit.proxy_exchanges.create(
            exchange_id=exchange_id,
            assessment_id=intent.assessment_id,
            action_id=intent.action_id,
            method=intent.target.method,
            url=f"{intent.target.origin}{intent.target.path}",
            status_code=status_code,
            response_time_ms=response_time_ms,
            request_headers=request_headers,
            request_body_b64=request_body_b64,
            response_headers=response_headers,
            response_body_b64=response_body_b64,
            resolved_ips=list(resolved_ips),
            decision=response.decision.decision.value,
            error_code=response.error_code,
            created_at=now,
        )

    @staticmethod
    def _request_url(intent: ActionIntent, ip: str, host: str, port: int) -> str:
        parts = urlsplit(intent.target.origin)
        if parts.scheme == "http":
            # Plain HTTP has no SNI; pin by connecting to the IP and set Host.
            netloc = _pinned_netloc(ip, port, parts.scheme)
        else:
            # HTTPS: keep hostname in URL for SNI/cert validation; transport pins TCP.
            netloc = _host_header(host, port, parts.scheme)
        return f"{parts.scheme}://{netloc}{intent.target.path}"

    @staticmethod
    def _denied(
        decision: PolicyDecision, *, resolved_ips: list[str] | None = None
    ) -> ForwardResponse:
        return ForwardResponse(
            decision=decision,
            request_b64=_encoded({"decision": decision.model_dump(mode="json")}),
            resolved_ips=resolved_ips or [],
            error_code=_error_code(list(decision.reasons)).value,
        )

    @staticmethod
    def _make_decision(assessment_id: str, reason: str, now: datetime) -> PolicyDecision:
        from policy_engine.evaluator import POLICY_VERSION

        return PolicyDecision(
            decision_id=f"dec_{sha256_hex(canonical_json_bytes([assessment_id, reason]))[:16]}",
            intent_id="phase1_intent",
            assessment_id=assessment_id,
            decision=Decision.DENY,
            reasons=[reason],
            policy_version=POLICY_VERSION,
            decided_at=now,
        )

    def _record(
        self, unit: Any, assessment_id: str, decision: PolicyDecision, now: datetime
    ) -> None:
        payload = {
            "decision": decision.decision.value,
            "reasons": list(decision.reasons),
            "intent_id": decision.intent_id,
        }
        unit.audit.append(
            event_type="POLICY_DECISION",
            actor="egress-proxy",
            action="forward",
            timestamp=now,
            assessment_id=assessment_id,
            decision=decision.decision.value,
            policy_version=decision.policy_version,
            payload=payload,
        )
        unit.outbox.append(
            assessment_id=assessment_id,
            event_type="POLICY_DECISION",
            payload=payload,
            created_at=now,
        )


def create_proxy_app(
    settings: WorkerSettings | None = None,
    uow_factory: UnitOfWorkFactory | None = None,
    *,
    resolver: Resolver | None = None,
    transport: httpx.BaseTransport | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    resolved_settings = settings or WorkerSettings.from_env()
    proxy_limiter: ProxyLimiter | None = None
    if uow_factory is None:
        from aihacker_database import make_engine, make_session_factory

        engine = make_engine(resolved_settings.database_url)
        uow_factory = UnitOfWorkFactory(make_session_factory(engine))
        if engine.dialect.name == "postgresql":
            proxy_limiter = PostgresProxyLimiter(engine)
    proxy = EgressProxy(
        uow_factory,
        resolved_settings,
        resolver=resolver,
        transport=transport,
        clock=clock,
        limiter=proxy_limiter,
    )
    app = FastAPI(title="KAIROS egress proxy", version="0.1.0")
    app.state.proxy = proxy
    app.state.settings = resolved_settings

    def authorized(
        x_kairos_worker_token: str | None = Header(default=None, alias="X-Kairos-Worker-Token"),
    ) -> None:
        expected = resolved_settings.worker_token
        if not expected or x_kairos_worker_token is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")
        if not hmac.compare_digest(expected, x_kairos_worker_token):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")

    router = APIRouter()

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "kairos-egress-proxy"}

    @router.post("/preflight", dependencies=[Depends(authorized)])
    def preflight(request: PreflightRequest) -> dict[str, Any]:
        try:
            return {"report": proxy.preflight(request).model_dump(mode="json")}
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @router.post("/forward", dependencies=[Depends(authorized)])
    def forward(request: ForwardRequest) -> dict[str, Any]:
        try:
            return proxy.forward(request).model_dump(mode="json")
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    app.include_router(router)
    return app


def main() -> None:
    import uvicorn

    settings = WorkerSettings.from_env()
    uvicorn.run(
        create_proxy_app(settings),
        host=settings.host,
        port=settings.proxy_port,
        log_level="info",
    )


if __name__ == "__main__":  # pragma: no cover
    main()
