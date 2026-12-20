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
                return self._denied(initial)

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
                return self._denied(resolved, resolved_ips=addresses)

            permitted = [address for address in addresses if address_allowed(rules, address)]
            if not permitted:
                denied = self._make_decision(
                    intent.assessment_id,
                    f"{ErrorCode.SCOPE_VIOLATION.value}: no permitted resolved address",
                    now,
                )
                self._record(unit, intent.assessment_id, denied, now)
                return self._denied(denied, resolved_ips=addresses)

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
                return self._denied(denied, resolved_ips=addresses)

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
                response = client.request(
                    intent.target.method,
                    request_url,
                    headers=request_headers,
                    content=body,
                )
        except httpx.HTTPError:
            return ForwardResponse(
                decision=resolved,
                request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
                resolved_ips=addresses,
                error_code=ErrorCode.NETWORK_FAILURE.value,
            )

        response_bytes = canonical_json_bytes(
            {
                "status": response.status_code,
                "headers": _header_map(response.headers),
                "body_b64": base64.b64encode(response.content).decode("ascii"),
            }
        )
        return ForwardResponse(
            decision=resolved,
            status=response.status_code,
            headers=_header_map(response.headers),
            body_b64=base64.b64encode(response.content).decode("ascii"),
            request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
            response_b64=_encoded({"bytes": response_bytes.decode("utf-8")}),
            resolved_ips=addresses,
        )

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
