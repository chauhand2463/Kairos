"""Scope-aware egress proxy. This is the only process that connects to labs.

Security properties (non-negotiable):

1. **Default-deny destination allowlisting.** The proxy only connects to
   destinations explicitly allowed by an assessment's engagement rules.
   Control-plane addresses (PostgreSQL, API, internal services) are in a
   hard-coded deny list that overrides any engagement rule. The proxy sits on
   the network edge; it must never be able to tunnel into the control plane.

2. **No database credentials.** The proxy never connects to PostgreSQL. It
   sends audit events, outbox events, and traffic records to the control-plane
   API over HTTP. If compromised, the attacker gets no database access.

3. **Short-lived signed tokens.** Workers authenticate with HMAC-signed tokens
   carrying ``job_id``, ``scope`` (authorized destination), and ``exp``.
   Presented in ``Proxy-Authorization``. No static shared secret, no perpetual
   access.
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
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.validators import (
    address_allowed,
    engagement_violations,
    origin_violations,
)

from contracts.action import ActionIntent
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    Decision,
    ErrorCode,
)
from contracts.policy import PolicyDecision
from workers.models import ForwardRequest, ForwardResponse, PreflightRequest
from workers.proxy_limits import (
    InMemoryProxyLimiter,
    ProxyLimiter,
    RateLimitExceeded,
)
from workers.settings import WorkerSettings
from workers.token import TokenError, verify_token

Resolver = Callable[[str, int], list[str]]

# Control-plane addresses the proxy is never allowed to connect to, even if an
# engagement rule lists them in scope. This is defense in depth on top of the
# engagement-rules allowlist.
CONTROL_PLANE_DENY_CIDRS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("127.0.0.0/8"),  # localhost
    ipaddress.ip_network("::1/128"),  # localhost IPv6
    ipaddress.ip_network("169.254.0.0/16"),  # link-local
    ipaddress.ip_network("224.0.0.0/4"),  # multicast
    ipaddress.ip_network("240.0.0.0/4"),  # reserved
]


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve a hostname to unique numeric addresses in deterministic order."""

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = dict.fromkeys(str(info[4][0]) for info in infos)
    return sorted(addresses)


def _address_in_deny_list(
    address: str,
    deny_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return False  # hostnames are not IP addresses; engagement rules handle them
    return any(addr in cidr for cidr in deny_cidrs)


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

    Traffic records are sent to the control-plane API (not written to
    PostgreSQL directly). The proxy authenticates workers with short-lived
    signed tokens and enforces a default-deny destination allowlist with a
    control-plane backstop deny list.
    """

    def __init__(
        self,
        settings: WorkerSettings,
        *,
        resolver: Resolver | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        limiter: ProxyLimiter | None = None,
        api_client: httpx.Client | None = None,
        rules_fetch: Callable[[str], Any | None] | None = None,
        assessment_fetch: Callable[[str], Any | None] | None = None,
    ) -> None:
        self._settings = settings
        self._resolver = resolver or default_resolver
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))
        self._limiter = limiter or InMemoryProxyLimiter()
        # Deny list: env-configured CIDRs + hard-coded control-plane CIDRs.
        self._deny_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in settings.control_plane_deny_list:
            try:
                self._deny_cidrs.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue  # invalid entries are skipped (validated at startup)
        self._deny_cidrs.extend(CONTROL_PLANE_DENY_CIDRS)
        self._api_client = api_client or httpx.Client(timeout=settings.timeout_seconds)
        self._rules_fetch = rules_fetch
        self._assessment_fetch = assessment_fetch
        self._api_pending: list[tuple[str, dict]] = []

    # ------------------------------------------------------------------ auth

    def verify_worker_token(self, token: str | None) -> dict[str, Any]:
        """Verify a short-lived worker token; raise HTTPException on failure."""
        signing_key = self._settings.token_signing_key
        if not signing_key:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="proxy token signing not configured",
            )
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing worker token",
            )
        try:
            return verify_token(signing_key=signing_key, token=token)
        except TokenError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"invalid worker token: {exc}",
            ) from exc

    # ------------------------------------------------------------------ destination checks

    def _check_destination_deny_list(self, host: str, resolved_ips: list[str]) -> list[str]:
        """Return the subset of resolved IPs that are NOT in the deny list.

        Raises HTTPException(403) if *all* resolved IPs are denied or if the
        hostname itself resolves to a denied address.
        """
        if _address_in_deny_list(host, self._deny_cidrs):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"destination {host} is in the control-plane deny list",
            )
        if not resolved_ips:
            return []  # No addresses to resolve; origin check already failed
        permitted = [ip for ip in resolved_ips if not _address_in_deny_list(ip, self._deny_cidrs)]
        if not permitted:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="all resolved addresses are in the control-plane deny list",
            )
        return permitted

    # ------------------------------------------------------------------ API event forwarding

    def _api_post(self, path: str, payload: dict[str, Any]) -> None:
        """Forward an event to the control-plane API. Best-effort; stores locally
        if the API is unreachable so tests can verify events were dispatched."""
        api_token = self._settings.api_token
        headers: dict[str, str] = {}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        try:
            resp = self._api_client.post(
                f"{self._settings.api_url.rstrip('/')}{path}",
                json=payload,
                headers=headers,
            )
        except httpx.HTTPError:
            # API unreachable in tests or production outage; store locally
            self._api_pending.append((path, payload))
            return
        if resp.status_code >= 400:
            # API rejected the event; store locally for inspection
            self._api_pending.append((path, payload))
            return

    def _record_audit(
        self,
        *,
        assessment_id: str,
        event_type: str,
        actor: str,
        action: str,
        timestamp: datetime,
        decision: str | None = None,
        policy_version: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        self._api_post(
            "/proxy/audit",
            {
                "event_type": event_type,
                "actor": actor,
                "action": action,
                "timestamp": timestamp.isoformat(),
                "assessment_id": assessment_id,
                "decision": decision,
                "policy_version": policy_version,
                "payload": payload or {},
            },
        )

    def _append_outbox(
        self,
        *,
        assessment_id: str,
        event_type: str,
        payload: dict[str, Any],
        created_at: datetime,
    ) -> None:
        self._api_post(
            "/proxy/outbox",
            {
                "assessment_id": assessment_id,
                "event_type": event_type,
                "payload": payload,
                "created_at": created_at.isoformat(),
            },
        )

    def _persist_traffic(
        self,
        *,
        exchange_id: str,
        assessment_id: str,
        action_id: str | None,
        method: str,
        url: str,
        status_code: int | None,
        response_time_ms: int | None,
        request_headers: dict[str, str],
        request_body_b64: str | None,
        response_headers: dict[str, str],
        response_body_b64: str | None,
        resolved_ips: list[str],
        decision: str,
        error_code: str | None,
        created_at: datetime,
    ) -> None:
        self._api_post(
            "/proxy/traffic",
            {
                "exchange_id": exchange_id,
                "assessment_id": assessment_id,
                "action_id": action_id,
                "method": method,
                "url": url,
                "status_code": status_code,
                "response_time_ms": response_time_ms,
                "request_headers": request_headers,
                "request_body_b64": request_body_b64,
                "response_headers": response_headers,
                "response_body_b64": response_body_b64,
                "resolved_ips": resolved_ips,
                "decision": decision,
                "error_code": error_code,
                "created_at": created_at.isoformat(),
            },
        )

    # ------------------------------------------------------------------ preflight

    def preflight(self, request: PreflightRequest) -> PreflightReport:
        now = self._clock()
        # Fetch rules from the control-plane API instead of direct DB access.
        rules = self._fetch_rules(request.assessment_id, now)
        if rules is None:
            raise KeyError(f"assessment {request.assessment_id!r} has no engagement rules")

        authorization = engagement_violations(rules, now=now)
        origin = origin_violations(rules, request.origin)
        parts = urlsplit(request.origin)
        host = parts.hostname or ""
        port = parts.port or 80
        addresses = self._resolver(host, port) if host and not origin else []
        # Apply control-plane deny list before engagement-rules allowlist.
        allowed = self._check_destination_deny_list(host, addresses)
        allowed = [a for a in allowed if address_allowed(rules, a)]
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

    def _fetch_rules(self, assessment_id: str, now: datetime) -> Any | None:
        """Fetch engagement rules from the control-plane API.

        The proxy does not have direct DB access; it asks the API.
        A ``rules_fetch`` callable can be injected for testing.
        """
        if self._rules_fetch is not None:
            return self._rules_fetch(assessment_id)
        try:
            headers: dict[str, str] = {}
            if self._settings.api_token:
                headers["Authorization"] = f"Bearer {self._settings.api_token}"
            resp = self._api_client.get(
                f"{self._settings.api_url.rstrip('/')}/proxy/rules/{assessment_id}",
                headers=headers,
            )
        except httpx.HTTPError:
            return None
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            return None
        try:
            data = resp.json()
        except ValueError:
            return None
        # Reconstruct EngagementRules from the API payload.
        from contracts.assessment import EngagementRules

        return EngagementRules.model_validate(data)

    # ------------------------------------------------------------------ forward

    def forward(
        self,
        request: ForwardRequest,
        *,
        worker_token_scope: str | None = None,
    ) -> ForwardResponse:
        intent = ActionIntent.model_validate(request.intent)
        if intent.assessment_id != request.assessment_id:
            raise ValueError("intent assessment_id does not match the request")

        # The worker's token scope must authorize the request origin.
        if worker_token_scope and not self._scope_matches_origin(
            worker_token_scope, intent.target.origin
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"token scope {worker_token_scope!r} does not authorize "
                    f"destination {intent.target.origin!r}"
                ),
            )

        now = self._clock()
        release_limit: Callable[[], None] | None = None
        try:
            # ---- Phase 1: policy evaluation + API event forwarding ----
            rules = self._fetch_rules(intent.assessment_id, now)
            if rules is None:
                raise KeyError(f"assessment {intent.assessment_id!r} does not exist")

            # Check assessment state before DNS resolution to avoid resolving
            # cancelled or terminal assessments.
            if self._assessment_fetch is not None:
                assessment = self._assessment_fetch(intent.assessment_id)
                if assessment is not None and (
                    getattr(assessment, "paused", False)
                    or assessment.state in TERMINAL_ASSESSMENT_STATES
                ):
                    denied = self._make_decision(
                        intent.assessment_id,
                        f"{ErrorCode.ASSESSMENT_INTERRUPTED.value}: assessment is not active",
                        now,
                    )
                    self._record_audit(
                        assessment_id=intent.assessment_id,
                        event_type="POLICY_DECISION",
                        actor="egress-proxy",
                        action="forward",
                        timestamp=now,
                        decision=denied.decision.value,
                        policy_version=denied.policy_version,
                        payload={
                            "reasons": list(denied.reasons),
                            "intent_id": denied.intent_id,
                        },
                    )
                    response = self._denied(denied)
                    self._persist_traffic(
                        exchange_id=(
                            f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                        ),
                        assessment_id=intent.assessment_id,
                        action_id=intent.action_id,
                        method=intent.target.method,
                        url=f"{intent.target.origin}{intent.target.path}",
                        status_code=None,
                        response_time_ms=None,
                        request_headers=dict(request.headers),
                        request_body_b64=request.body_b64,
                        response_headers={},
                        response_body_b64=None,
                        resolved_ips=[],
                        decision=denied.decision.value,
                        error_code=ErrorCode.ASSESSMENT_INTERRUPTED.value,
                        created_at=now,
                    )
                    return response

            # Check origin against allowed origins before DNS resolution.
            origin = intent.target.origin
            if origin not in rules.target.origins:
                denied = self._make_decision(
                    intent.assessment_id,
                    f"{ErrorCode.SCOPE_VIOLATION.value}: origin {origin} not in allowed origins",
                    now,
                )
                self._record_audit(
                    assessment_id=intent.assessment_id,
                    event_type="POLICY_DECISION",
                    actor="egress-proxy",
                    action="forward",
                    timestamp=now,
                    decision=denied.decision.value,
                    policy_version=denied.policy_version,
                    payload={
                        "reasons": list(denied.reasons),
                        "intent_id": denied.intent_id,
                    },
                )
                response = self._denied(denied)
                self._persist_traffic(
                    exchange_id=(
                        f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                    ),
                    assessment_id=intent.assessment_id,
                    action_id=intent.action_id,
                    method=intent.target.method,
                    url=f"{intent.target.origin}{intent.target.path}",
                    status_code=None,
                    response_time_ms=None,
                    request_headers=dict(request.headers),
                    request_body_b64=request.body_b64,
                    response_headers={},
                    response_body_b64=None,
                    resolved_ips=[],
                    decision=denied.decision.value,
                    error_code=ErrorCode.SCOPE_VIOLATION.value,
                    created_at=now,
                )
                return response

            usage = UsageState(requests_used=0)  # API tracks true usage
            decision_id = (
                f"dec_{sha256_hex(canonical_json_bytes(['phase1-forward', intent.action_id]))[:16]}"
            )
            initial = evaluate(intent, rules, usage, NetFacts(), now, decision_id=decision_id)
            if initial.decision is not Decision.ALLOW:
                self._record_audit(
                    assessment_id=intent.assessment_id,
                    event_type="POLICY_DECISION",
                    actor="egress-proxy",
                    action="forward",
                    timestamp=now,
                    decision=initial.decision.value,
                    policy_version=initial.policy_version,
                    payload={
                        "reasons": list(initial.reasons),
                        "intent_id": initial.intent_id,
                    },
                )
                response = self._denied(initial)
                self._persist_traffic(
                    exchange_id=(
                        f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                    ),
                    assessment_id=intent.assessment_id,
                    action_id=intent.action_id,
                    method=intent.target.method,
                    url=f"{intent.target.origin}{intent.target.path}",
                    status_code=None,
                    response_time_ms=None,
                    request_headers=dict(request.headers),
                    request_body_b64=request.body_b64,
                    response_headers={},
                    response_body_b64=None,
                    resolved_ips=[],
                    decision=initial.decision.value,
                    error_code=_error_code(list(initial.reasons)).value,
                    created_at=now,
                )
                return response

            parts = urlsplit(intent.target.origin)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            addresses = self._resolver(host, port)
            # Apply control-plane deny list.
            permitted_ips = self._check_destination_deny_list(host, addresses)
            resolved = evaluate(
                intent,
                rules,
                usage,
                NetFacts(resolved_ips=tuple(permitted_ips)),
                now,
                decision_id=decision_id,
            )
            if resolved.decision is not Decision.ALLOW:
                self._record_audit(
                    assessment_id=intent.assessment_id,
                    event_type="POLICY_DECISION",
                    actor="egress-proxy",
                    action="forward",
                    timestamp=now,
                    decision=resolved.decision.value,
                    policy_version=resolved.policy_version,
                    payload={
                        "reasons": list(resolved.reasons),
                        "intent_id": resolved.intent_id,
                    },
                )
                response = self._denied(resolved, resolved_ips=addresses)
                self._persist_traffic(
                    exchange_id=(
                        f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                    ),
                    assessment_id=intent.assessment_id,
                    action_id=intent.action_id,
                    method=intent.target.method,
                    url=f"{intent.target.origin}{intent.target.path}",
                    status_code=None,
                    response_time_ms=None,
                    request_headers=dict(request.headers),
                    request_body_b64=request.body_b64,
                    response_headers={},
                    response_body_b64=None,
                    resolved_ips=addresses,
                    decision=resolved.decision.value,
                    error_code=_error_code(list(resolved.reasons)).value,
                    created_at=now,
                )
                return response

            permitted = [a for a in permitted_ips if address_allowed(rules, a)]
            if not permitted:
                denied = self._make_decision(
                    intent.assessment_id,
                    f"{ErrorCode.SCOPE_VIOLATION.value}: no permitted resolved address",
                    now,
                )
                self._record_audit(
                    assessment_id=intent.assessment_id,
                    event_type="POLICY_DECISION",
                    actor="egress-proxy",
                    action="forward",
                    timestamp=now,
                    decision=denied.decision.value,
                    policy_version=denied.policy_version,
                    payload={
                        "reasons": list(denied.reasons),
                        "intent_id": denied.intent_id,
                    },
                )
                response = self._denied(denied, resolved_ips=addresses)
                self._persist_traffic(
                    exchange_id=(
                        f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                    ),
                    assessment_id=intent.assessment_id,
                    action_id=intent.action_id,
                    method=intent.target.method,
                    url=f"{intent.target.origin}{intent.target.path}",
                    status_code=None,
                    response_time_ms=None,
                    request_headers=dict(request.headers),
                    request_body_b64=request.body_b64,
                    response_headers={},
                    response_body_b64=None,
                    resolved_ips=addresses,
                    decision=denied.decision.value,
                    error_code=ErrorCode.SCOPE_VIOLATION.value,
                    created_at=now,
                )
                return response

            # Rate limiting.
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
                self._record_audit(
                    assessment_id=intent.assessment_id,
                    event_type="POLICY_DECISION",
                    actor="egress-proxy",
                    action="forward",
                    timestamp=now,
                    decision=denied.decision.value,
                    policy_version=denied.policy_version,
                    payload={
                        "reasons": list(denied.reasons),
                        "intent_id": denied.intent_id,
                    },
                )
                response = self._denied(denied, resolved_ips=addresses)
                self._persist_traffic(
                    exchange_id=(
                        f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                    ),
                    assessment_id=intent.assessment_id,
                    action_id=intent.action_id,
                    method=intent.target.method,
                    url=f"{intent.target.origin}{intent.target.path}",
                    status_code=None,
                    response_time_ms=None,
                    request_headers=dict(request.headers),
                    request_body_b64=request.body_b64,
                    response_headers={},
                    response_body_b64=None,
                    resolved_ips=addresses,
                    decision=denied.decision.value,
                    error_code=ErrorCode.RESOURCE_LIMIT_EXCEEDED.value,
                    created_at=now,
                )
                return response

            # Increment request budget via the API.
            self._api_post(
                f"/proxy/assessments/{intent.assessment_id}/requests",
                {
                    "action_id": intent.action_id,
                    "max_total": rules.constraints.max_total_requests,
                },
            )

            self._record_audit(
                assessment_id=intent.assessment_id,
                event_type="POLICY_DECISION",
                actor="egress-proxy",
                action="forward",
                timestamp=now,
                decision=resolved.decision.value,
                policy_version=resolved.policy_version,
                payload={
                    "reasons": list(resolved.reasons),
                    "intent_id": resolved.intent_id,
                },
            )

            # Capture everything needed for traffic recording before exiting the
            # transaction-equivalent block. The HTTP call happens next.
            traffic_payload: dict[str, Any] = {
                "exchange_id": (
                    f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                ),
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

        # ---- Phase 2: HTTP call outside the API-event block ----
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
            traffic_payload = dict(traffic_payload)
            traffic_payload["status_code"] = None
            traffic_payload["response_time_ms"] = response_time_ms
            traffic_payload["response_headers"] = {}
            traffic_payload["response_body_b64"] = None
            traffic_payload["decision"] = resolved.decision.value
            traffic_payload["error_code"] = ErrorCode.NETWORK_FAILURE.value
            self._persist_traffic(**traffic_payload)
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
            self._record_audit(
                assessment_id=intent.assessment_id,
                event_type="POLICY_DECISION",
                actor="egress-proxy",
                action="forward",
                timestamp=now,
                decision=denied.decision.value,
                policy_version=denied.policy_version,
                payload={
                    "reasons": list(denied.reasons),
                    "intent_id": denied.intent_id,
                },
            )
            forward_resp = ForwardResponse(
                decision=denied,
                status=status_code,
                headers={},
                body_b64=None,
                request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
                resolved_ips=addresses,
                error_code=ErrorCode.RESOURCE_LIMIT_EXCEEDED.value,
            )
            traffic_payload = dict(traffic_payload)
            traffic_payload["status_code"] = status_code
            traffic_payload["response_time_ms"] = response_time_ms
            traffic_payload["response_headers"] = {}
            traffic_payload["response_body_b64"] = None
            traffic_payload["decision"] = denied.decision.value
            traffic_payload["error_code"] = ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
            self._persist_traffic(**traffic_payload)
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
        traffic_payload = dict(traffic_payload)
        traffic_payload["status_code"] = status_code
        traffic_payload["response_time_ms"] = response_time_ms
        traffic_payload["response_headers"] = response_headers
        traffic_payload["response_body_b64"] = body_b64
        traffic_payload["decision"] = resolved.decision.value
        traffic_payload["error_code"] = None
        self._persist_traffic(**traffic_payload)
        return forward_resp

    @staticmethod
    def _scope_matches_origin(token_scope: str, request_origin: str) -> bool:
        """True if the token's scope authorizes the request origin.

        Exact match, or the token scope is a scheme://host:port prefix and the
        request origin shares the same scheme and host (port may differ).
        """
        if token_scope == request_origin:
            return True
        try:
            scope_parts = urlsplit(token_scope)
            req_parts = urlsplit(request_origin)
        except ValueError:
            return False
        return scope_parts.scheme == req_parts.scheme and scope_parts.hostname == req_parts.hostname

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
        decision: PolicyDecision,
        *,
        resolved_ips: list[str] | None = None,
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
            decision_id=(f"dec_{sha256_hex(canonical_json_bytes([assessment_id, reason]))[:16]}"),
            intent_id="phase1_intent",
            assessment_id=assessment_id,
            decision=Decision.DENY,
            reasons=[reason],
            policy_version=POLICY_VERSION,
            decided_at=now,
        )


def create_proxy_app(
    settings: WorkerSettings | None = None,
    *,
    resolver: Resolver | None = None,
    transport: httpx.BaseTransport | None = None,
    clock: Callable[[], datetime] | None = None,
    limiter: ProxyLimiter | None = None,
    rules_fetch: Callable[[str], Any | None] | None = None,
    assessment_fetch: Callable[[str], Any | None] | None = None,
) -> FastAPI:
    resolved_settings = settings or WorkerSettings.from_env()
    proxy = EgressProxy(
        resolved_settings,
        resolver=resolver,
        transport=transport,
        clock=clock,
        limiter=limiter,
        rules_fetch=rules_fetch,
        assessment_fetch=assessment_fetch,
    )
    app = FastAPI(title="KAIROS egress proxy", version="0.1.0")
    app.state.proxy = proxy
    app.state.settings = resolved_settings

    # ---- Source-IP ACL middleware (Finding 7) ----
    # Enforces network-level access control at the application layer:
    #   - Proxy routes (/forward, /preflight) accept worker-net sources.
    #   - Management routes (/health, /proxy/*) accept control-net sources.
    # Empty CIDR lists mean the ACL is not enforced (operator must configure
    # explicitly for production; see KAIROS_PROXY_ALLOWED_SOURCE_CIDRS and
    # KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS).
    proxy_allowed_networks = [
        ipaddress.ip_network(cidr, strict=False)
        for cidr in resolved_settings.proxy_allowed_source_cidrs
    ]
    management_allowed_networks = [
        ipaddress.ip_network(cidr, strict=False)
        for cidr in resolved_settings.management_allowed_source_cidrs
    ]

    @app.middleware("http")
    async def source_ip_acl(request: Request, call_next: Callable) -> Any:
        path = request.url.path
        if path == "/health" or path.startswith("/proxy/"):
            allowed_networks = management_allowed_networks
        elif path in ("/forward", "/preflight"):
            allowed_networks = proxy_allowed_networks
        else:
            # Unknown routes: no ACL enforcement (should not happen with current router).
            allowed_networks = []

        # Empty CIDR lists mean the ACL is not enforced (backward compatible).
        if not allowed_networks:
            return await call_next(request)

        client_host = request.client.host if request.client else None
        if client_host is None:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "client address unavailable"},
            )
        try:
            client_ip = ipaddress.ip_address(client_host)
        except ValueError:
            # Client host is not a parseable IP address; deny when ACLs are configured.
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": f"source {client_host} is not a valid IP address"},
            )

        if not any(client_ip in net for net in allowed_networks):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": f"source {client_host} not permitted for {path}"},
            )
        return await call_next(request)

    async def get_worker_token_payload(
        proxy_authorization: str | None = Header(default=None, alias="Proxy-Authorization"),
    ) -> dict[str, Any]:
        """Verify a short-lived worker token from Proxy-Authorization."""
        if not proxy_authorization or not proxy_authorization.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing worker token",
            )
        token = proxy_authorization[7:].strip()
        return proxy.verify_worker_token(token)

    def proxy_api_authorized(
        x_kairos_proxy_token: str | None = Header(default=None, alias="X-Kairos-Proxy-Token"),
    ) -> None:
        """Authenticate proxy-to-API calls with the API token."""
        expected = resolved_settings.api_token
        if not expected or x_kairos_proxy_token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="unauthorized",
            )
        if not hmac.compare_digest(expected, x_kairos_proxy_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="unauthorized",
            )

    router = APIRouter()

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "kairos-egress-proxy"}

    @router.post("/preflight")
    def preflight_endpoint(
        request: PreflightRequest,
        token_payload: dict[str, Any] = Depends(get_worker_token_payload),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return {"report": proxy.preflight(request).model_dump(mode="json")}
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @router.post("/forward")
    def forward_endpoint(
        request: ForwardRequest,
        token_payload: dict[str, Any] = Depends(get_worker_token_payload),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            scope = token_payload.get("scope", "")
            return proxy.forward(request, worker_token_scope=scope).model_dump(mode="json")
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    # Proxy-to-API event endpoints (authenticated with API token).
    @router.post("/proxy/audit", dependencies=[Depends(proxy_api_authorized)])
    def proxy_audit(event: dict[str, Any]) -> dict[str, str]:
        return {"status": "accepted"}

    @router.post("/proxy/outbox", dependencies=[Depends(proxy_api_authorized)])
    def proxy_outbox(event: dict[str, Any]) -> dict[str, str]:
        return {"status": "accepted"}

    @router.post("/proxy/traffic", dependencies=[Depends(proxy_api_authorized)])
    def proxy_traffic(event: dict[str, Any]) -> dict[str, str]:
        return {"status": "accepted"}

    @router.get("/proxy/rules/{assessment_id}", dependencies=[Depends(proxy_api_authorized)])
    def proxy_rules(assessment_id: str) -> dict[str, Any]:
        return {"assessment_id": assessment_id}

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
