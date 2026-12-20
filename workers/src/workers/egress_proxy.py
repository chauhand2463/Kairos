"""Scope-aware egress proxy. This is the only process that connects to labs."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import socket
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from evidence.hashing import canonical_json_bytes, sha256_hex
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, status
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.redaction import REDACTED, redact_headers
from policy_engine.validators import (
    address_allowed,
    engagement_violations,
    origin_violations,
)

from aihacker_database import UnitOfWorkFactory
from contracts.action import ActionIntent
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.enums import Decision, ErrorCode
from contracts.policy import PolicyDecision
from contracts.proxy import ProxyExchange, ProxyTrafficList
from workers.models import ForwardRequest, ForwardResponse, PreflightRequest
from workers.settings import WorkerSettings

Resolver = Callable[[str, int], list[str]]


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve a hostname to unique numeric addresses in deterministic order."""

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = dict.fromkeys(str(info[4][0]) for info in infos)
    return sorted(addresses)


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
    """Collapse multi-valued headers into one deterministic mapping.

    ``dict(httpx.Headers)`` keeps only the last value for repeated names such
    as ``set-cookie``; joining them keeps every cookie observable to the
    session extractor without changing the response contract.
    """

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
        raise ValueError("TLS pinning is a Phase 2 hardening item")
    return f"[{ip}]:{port}" if ipaddress.ip_address(ip).version == 6 else f"{ip}:{port}"


class EgressProxy:
    """Evaluate policy, consume budget, then make one unpinned-redirect request."""

    MAX_TRAFFIC_LOG = 10_000

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        settings: WorkerSettings,
        *,
        resolver: Resolver | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._settings = settings
        self._resolver = resolver or default_resolver
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))
        self._traffic_log: list[ProxyExchange] = []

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
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(intent.assessment_id)
            row = unit.assessments.get(intent.assessment_id)
            if rules is None or row is None:
                raise KeyError(f"assessment {intent.assessment_id!r} does not exist")
            usage = UsageState(requests_used=row.requests_used)
            decision_id = (
                f"dec_{sha256_hex(canonical_json_bytes(['phase1-forward', intent.action_id]))[:16]}"
            )
            initial = evaluate(intent, rules, usage, NetFacts(), now, decision_id=decision_id)
            if initial.decision is not Decision.ALLOW:
                self._record(unit, intent.assessment_id, initial, now)
                response = self._denied(initial)
                self._record_traffic(intent, request, response, resolved_ips=[], now=now)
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
                self._record_traffic(intent, request, response, resolved_ips=addresses, now=now)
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
                self._record_traffic(intent, request, response, resolved_ips=addresses, now=now)
                return response

            consumed = unit.assessments.increment_requests(
                intent.assessment_id, max_total=rules.constraints.max_total_requests
            )
            if consumed is None:
                denied = self._make_decision(
                    intent.assessment_id,
                    f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: request budget exhausted",
                    now,
                )
                self._record(unit, intent.assessment_id, denied, now)
                response = self._denied(denied, resolved_ips=addresses)
                self._record_traffic(intent, request, response, resolved_ips=addresses, now=now)
                return response

            self._record(unit, intent.assessment_id, resolved, now)

        request_url = self._request_url(intent, permitted[0], host, port)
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
        try:
            with httpx.Client(
                transport=self._transport,
                timeout=self._settings.timeout_seconds,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                http_response = client.request(
                    intent.target.method,
                    request_url,
                    headers=request_headers,
                    content=body,
                )
        except httpx.HTTPError:
            forward_resp = ForwardResponse(
                decision=resolved,
                request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
                resolved_ips=addresses,
                error_code=ErrorCode.NETWORK_FAILURE.value,
            )
            self._record_traffic(
                intent,
                request,
                forward_resp,
                resolved_ips=addresses,
                now=now,
            )
            return forward_resp

        response_bytes = canonical_json_bytes(
            {
                "status": http_response.status_code,
                "headers": _header_map(http_response.headers),
                "body_b64": base64.b64encode(http_response.content).decode("ascii"),
            }
        )
        forward_resp = ForwardResponse(
            decision=resolved,
            status=http_response.status_code,
            headers=_header_map(http_response.headers),
            body_b64=base64.b64encode(http_response.content).decode("ascii"),
            request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
            response_b64=_encoded({"bytes": response_bytes.decode("utf-8")}),
            resolved_ips=addresses,
        )
        self._record_traffic(
            intent,
            request,
            forward_resp,
            resolved_ips=addresses,
            now=now,
        )
        return forward_resp

    def _record_traffic(
        self,
        intent: ActionIntent,
        request: ForwardRequest,
        response: ForwardResponse,
        *,
        resolved_ips: list[str],
        now: datetime,
    ) -> None:
        """Append one captured exchange to the in-memory traffic log.

        Credential values never enter this log, using the same redaction the
        evidence path applies: sensitive header names and secret-sourced
        headers are masked, and a body built from ``body_secret_refs`` is
        redacted wholesale because the proxy cannot know which bytes are the
        resolved secret. This keeps the platform invariant that secrets stay
        references everywhere outside the SecretStore, logs included.
        """
        exchange_id = (
            f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
        )
        secret_header_names = {name.lower() for name in intent.header_secret_refs}
        request_headers = redact_headers(
            {
                name: (REDACTED if name.lower() in secret_header_names else value)
                for name, value in request.headers.items()
            }
        )
        request_body_b64 = None if intent.body_secret_refs else request.body_b64

        response_headers: dict[str, str] = {}
        response_body_b64: str | None = None
        status_code: int | None = None
        if response.status is not None:
            status_code = response.status
            response_headers = redact_headers(response.headers)
            response_body_b64 = response.body_b64

        entry = ProxyExchange(
            exchange_id=exchange_id,
            assessment_id=intent.assessment_id,
            action_id=intent.action_id,
            method=intent.target.method,
            url=f"{intent.target.origin}{intent.target.path}",
            status_code=status_code,
            request_headers=request_headers,
            request_body_b64=request_body_b64,
            response_headers=response_headers,
            response_body_b64=response_body_b64,
            resolved_ips=list(resolved_ips),
            decision=response.decision.decision,
            error_code=response.error_code,
            created_at=now,
        )
        self._traffic_log.append(entry)
        if len(self._traffic_log) > self.MAX_TRAFFIC_LOG:
            self._traffic_log = self._traffic_log[-self.MAX_TRAFFIC_LOG :]

    @staticmethod
    def _request_url(intent: ActionIntent, ip: str, host: str, port: int) -> str:
        parts = urlsplit(intent.target.origin)
        if parts.scheme == "http":
            netloc = _pinned_netloc(ip, port, parts.scheme)
        else:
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
    if uow_factory is None:
        from aihacker_database import make_engine, make_session_factory

        engine = make_engine(resolved_settings.database_url)
        uow_factory = UnitOfWorkFactory(make_session_factory(engine))
    proxy = EgressProxy(
        uow_factory,
        resolved_settings,
        resolver=resolver,
        transport=transport,
        clock=clock,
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

    @router.get("/proxy/traffic", dependencies=[Depends(authorized)])
    def proxy_traffic(
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List captured proxy exchanges (Burp Suite-style HTTP history)."""
        items = list(reversed(proxy._traffic_log))
        total = len(items)
        page = items[offset : offset + limit]
        return ProxyTrafficList(
            items=page,
            total=total,
            limit=limit,
            offset=offset,
        ).model_dump(mode="json")

    @router.get("/proxy/traffic/{exchange_id}", dependencies=[Depends(authorized)])
    def proxy_traffic_detail(exchange_id: str) -> dict[str, Any]:
        """Return the full request/response for one captured exchange."""
        for entry in proxy._traffic_log:
            if entry.exchange_id == exchange_id:
                return entry.model_dump(mode="json")
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="exchange not found")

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
