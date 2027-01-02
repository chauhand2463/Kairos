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
import ipaddress
import logging
import socket
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
from evidence.hashing import canonical_json_bytes, sha256_hex
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.redaction import REDACTED, hide_values, redact_bytes, redact_headers
from policy_engine.validators import (
    address_allowed,
    engagement_violations,
    origin_violations,
)

from contracts.action import ActionIntent
from contracts.api_models import PreflightCheck, PreflightReport
from contracts.assessment import AuthProfile, EngagementRules
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    AssessmentState,
    Decision,
    ErrorCode,
    RiskLevel,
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

logger = logging.getLogger(__name__)

# Well inside the time the worker waits for an answer.
RATE_WAIT_SECONDS = 5.0
# How long a site that says "slow down" is left alone if it names no time itself.
SLOW_DOWN_SECONDS = 5.0
MAX_SLOW_DOWN_SECONDS = 86_400.0
# Failures that happen before a request can reach the target.
_NEVER_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)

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


_UNKNOWN_NAME = {
    getattr(socket, name) for name in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, name)
}


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve a hostname to unique numeric addresses in deterministic order.

    A name that does not exist has none. Other failures are raised, because the
    name server may answer a later attempt.
    """

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if exc.errno in _UNKNOWN_NAME:
            return []
        raise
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


def _is_textual_content_type(headers: dict[str, str]) -> bool:
    ct = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ct = v.split(";", 1)[0].strip().lower()
            break
    if not ct:
        return True  # Default to safe redaction when content-type is absent
    return (
        ct.startswith("text/")
        or ct
        in {
            "application/json",
            "application/x-www-form-urlencoded",
            "application/xml",
            "application/javascript",
        }
        or ct.endswith("+json")
        or ct.endswith("+xml")
    )


# The only response headers of a login that are worth keeping and hold no secret.
_PLAIN_LOGIN_HEADERS = frozenset({"content-type", "content-length", "date", "server"})


def _sent_header_secrets(intent: ActionIntent, headers: dict[str, str]) -> list[str]:
    """The secret part of each header the worker filled in from the vault."""

    values: list[str] = []
    sent = {name.lower(): value for name, value in headers.items()}
    for name in intent.header_secret_refs:
        value = sent.get(name.lower(), "")
        before, _, after = intent.header_templates.get(name, "{value}").partition("{value}")
        values.append(value.removeprefix(before).removesuffix(after))
    return values


def _hide_in_headers(
    headers: dict[str, str], secrets: list[str], secret_names: Iterable[str] = ()
) -> dict[str, str]:
    names = {name.lower() for name in secret_names}
    return {
        name: REDACTED
        if name.lower() in names
        else hide_values(value.encode("utf-8"), secrets).decode("utf-8")
        for name, value in redact_headers(headers).items()
    }


def _redact_body_b64(
    body_b64: str | None, headers: dict[str, str], secrets: list[str]
) -> str | None:
    if body_b64 is None:
        return None
    try:
        raw = base64.b64decode(body_b64, validate=True)
    except ValueError:
        return body_b64
    raw = hide_values(raw, secrets)
    if _is_textual_content_type(headers):
        raw = redact_bytes(raw)
    return base64.b64encode(raw).decode("ascii")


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


def _slow_down_seconds(status_code: int, headers: dict[str, str], now: datetime) -> float | None:
    """How long the site asks to be left alone, or None if it does not ask."""

    asked = next((v for k, v in headers.items() if k.lower() == "retry-after"), None)
    if status_code != 429 and not (status_code == 503 and asked is not None):
        return None
    seconds = 0.0
    with contextlib.suppress(ValueError, OverflowError):
        try:
            seconds = float(int(asked or ""))
        except ValueError:
            until = parsedate_to_datetime(asked or "")
            seconds = (until.replace(tzinfo=until.tzinfo or UTC) - now).total_seconds()
    return min(MAX_SLOW_DOWN_SECONDS, max(SLOW_DOWN_SECONDS, seconds))


class TargetPaused(RateLimitExceeded):
    """The site asked to be left alone for longer than a request may wait here."""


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
        # shortcut: a restart forgets this, and so does a second proxy; keep it in the
        # database once more than one proxy runs.
        self._paused_until: dict[str, float] = {}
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
        """Return the resolved IPs that are NOT in the deny list.

        An empty result is an ordinary refusal by the caller. Raising an error here
        would look like a broken proxy, and the runner would try again forever.
        """
        if _address_in_deny_list(host, self._deny_cidrs):
            return []
        return [ip for ip in resolved_ips if not _address_in_deny_list(ip, self._deny_cidrs)]

    # ------------------------------------------------------------------ API event forwarding

    def _api_headers(self) -> dict[str, str]:
        """Only the dedicated proxy token authenticates proxy-to-API calls.

        The operator token is never accepted as a fallback: a missing proxy
        credential must fail closed instead of inheriting operator privileges.
        """
        token = self._settings.proxy_api_token
        return {"Authorization": f"Bearer {token}"} if token else {}

    def _api_get(self, path: str) -> httpx.Response | None:
        url = f"{self._settings.api_url.rstrip('/')}{path}"
        headers = self._api_headers()
        if not headers:
            logger.error("proxy API token is not configured; refusing %s", path)
            return None
        try:
            try:
                return self._api_client.get(url, headers=headers)
            except httpx.RemoteProtocolError:
                return self._api_client.get(url, headers=headers)
        except httpx.HTTPError:
            return None

    def _api_post(self, path: str, payload: dict[str, Any]) -> bool:
        """Forward an event to the control-plane API.

        Returns True only for a successful (HTTP < 400) accepted response.
        Missing credentials, transport failures and HTTP failures return False
        and are logged without the payload or any token. Uncertain POSTs are
        never retried: the call may already have been persisted.
        """
        url = f"{self._settings.api_url.rstrip('/')}{path}"
        headers = self._api_headers()
        if not headers:
            logger.error("event lost, %s: proxy API token is not configured", path)
            return False
        try:
            resp = self._api_client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("event lost, %s did not answer: %s", path, type(exc).__name__)
            return False
        if resp.status_code >= 400:
            logger.error("event lost, %s answered %s", path, resp.status_code)
            return False
        return True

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
    ) -> bool:
        return self._api_post(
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

    def _consume_request_budget(
        self,
        assessment_id: str,
        action_id: str,
        max_total: int,
        *,
        single_use: bool,
    ) -> tuple[bool, ErrorCode, str]:
        """Atomically consume one request budget slot from the control-plane API.

        Fails closed on any error, timeout, malformed response, or HTTP >= 400.
        Never retries an uncertain POST to avoid accidental double-counting.
        A ``single_use`` action is also refused once it was sent before.
        """

        url = f"{self._settings.api_url.rstrip('/')}/proxy/assessments/{assessment_id}/requests"
        headers = self._api_headers()
        if not headers:
            return (
                False,
                ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                "request budget API token is not configured",
            )
        try:
            resp = self._api_client.post(
                url,
                json={
                    "action_id": action_id,
                    "max_total": max_total,
                    "single_use": single_use,
                },
                headers=headers,
            )
        except httpx.TimeoutException:
            return False, ErrorCode.RESOURCE_LIMIT_EXCEEDED, "request budget API timed out"
        except httpx.HTTPError as exc:
            return (
                False,
                ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                f"request budget API failed: {type(exc).__name__}",
            )

        if resp.status_code == 429:
            return False, ErrorCode.RESOURCE_LIMIT_EXCEEDED, "request budget exhausted"
        if single_use and resp.status_code == 409:
            return (
                False,
                ErrorCode.VALIDATION_INCONCLUSIVE,
                "this action was already sent once and its result is unknown; not sent again",
            )
        if resp.status_code != 200:
            return (
                False,
                ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                f"request budget API returned HTTP {resp.status_code}",
            )
        try:
            body = resp.json()
        except ValueError:
            return (
                False,
                ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                "request budget API returned invalid JSON",
            )
        if not isinstance(body, dict) or not isinstance(body.get("consumed"), int):
            return (
                False,
                ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                "request budget API returned malformed confirmation",
            )
        return True, ErrorCode.RESOURCE_LIMIT_EXCEEDED, ""

    def _persist_traffic(
        self,
        *,
        exchange_id: str,
        intent: ActionIntent,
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
        secrets = _sent_header_secrets(intent, request_headers)
        safe_req_headers = _hide_in_headers(request_headers, secrets, intent.header_secret_refs)
        safe_res_headers = _hide_in_headers(response_headers, secrets)
        if intent.body_secret_refs:
            # Credentials went out, so a new session may come back under any name.
            # The worker knows those values and keeps the masked copy as evidence.
            fields = dict.fromkeys(intent.body_secret_refs, REDACTED)
            safe_req_body: str | None = _encoded(fields)
            safe_res_body = None
            safe_res_headers = {
                name: value if name.lower() in _PLAIN_LOGIN_HEADERS else REDACTED
                for name, value in safe_res_headers.items()
            }
        else:
            safe_req_body = _redact_body_b64(request_body_b64, request_headers, secrets)
            safe_res_body = _redact_body_b64(response_body_b64, response_headers, secrets)
        self._api_post(
            "/proxy/traffic",
            {
                "exchange_id": exchange_id,
                "assessment_id": intent.assessment_id,
                "action_id": intent.action_id,
                "method": method,
                "url": url,
                "status_code": status_code,
                "response_time_ms": response_time_ms,
                "request_headers": safe_req_headers,
                "request_body_b64": safe_req_body,
                "response_headers": safe_res_headers,
                "response_body_b64": safe_res_body,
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
                    else f"addresses that are not permitted: {', '.join(addresses)}"
                    if addresses
                    else f"no address was found for {host}"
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
        resp = self._api_get(f"/proxy/rules/{assessment_id}")
        if resp is None:
            return None
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            return None
        try:
            data = resp.json()
        except ValueError:
            return None
        return EngagementRules.model_validate(data)

    def _fetch_login(self, intent: ActionIntent) -> AuthProfile | None:
        """The login recorded for this profile, asked from the control-plane API.

        The worker's word is not enough here. Without a clear answer there is no
        login, and the request is judged like any other form.
        """
        if not intent.body_secret_refs:
            return None
        resp = self._api_get(
            f"/proxy/assessments/{intent.assessment_id}/auth-profiles/{intent.auth_profile}"
        )
        if resp is None or resp.status_code != 200:
            return None
        try:
            return AuthProfile.model_validate(resp.json())
        except ValueError:
            return None

    def _fetch_assessment_state(self, assessment_id: str) -> dict[str, Any] | None:
        """Fetch assessment state and usage counters from the control-plane API."""
        if self._assessment_fetch is not None:
            return self._assessment_fetch(assessment_id)
        resp = self._api_get(f"/proxy/assessments/{assessment_id}/state")
        if resp is None:
            return None
        if resp.status_code >= 400:
            return None
        try:
            data = resp.json()
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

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

            # Check assessment state, duration, and usage before DNS resolution.
            state = self._fetch_assessment_state(intent.assessment_id)
            if state is None:
                raise KeyError(f"assessment {intent.assessment_id!r} does not exist")
            if state["paused"] or AssessmentState(state["state"]) in TERMINAL_ASSESSMENT_STATES:
                denied = self._make_decision(
                    intent,
                    f"{ErrorCode.ASSESSMENT_INTERRUPTED.value}: assessment is not active",
                    now,
                )
                return self._deny(intent, request, denied, now=now)

            started_at = datetime.fromisoformat(state["started_at"] or state["created_at"])
            if started_at.tzinfo is None:
                started_at = started_at.replace(tzinfo=UTC)
            if (now - started_at).total_seconds() >= rules.constraints.max_total_duration_seconds:
                denied = self._make_decision(
                    intent,
                    f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: total duration exceeded",
                    now,
                )
                return self._deny(intent, request, denied, now=now)

            usage = UsageState(requests_used=state["requests_used"])
            decision_id = (
                f"dec_{sha256_hex(canonical_json_bytes(['phase1-forward', intent.action_id]))[:16]}"
            )
            login = self._fetch_login(intent)
            initial = evaluate(
                intent, rules, usage, NetFacts(), now, decision_id=decision_id, login=login
            )
            if initial.decision is not Decision.ALLOW:
                return self._deny(intent, request, initial, now=now)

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
                login=login,
            )
            if resolved.decision is not Decision.ALLOW:
                return self._deny(intent, request, resolved, now=now, resolved_ips=addresses)

            permitted = [a for a in permitted_ips if address_allowed(rules, a)]
            if not permitted:
                denied = self._make_decision(
                    intent,
                    f"{ErrorCode.SCOPE_VIOLATION.value}: no permitted resolved address",
                    now,
                )
                return self._deny(intent, request, denied, now=now, resolved_ips=addresses)

            # Rate limiting.
            try:
                release_limit = self._wait_for_slot(intent.assessment_id, host.lower(), rules)
            except RateLimitExceeded as exc:
                code = (
                    ErrorCode.TARGET_UNAVAILABLE
                    if isinstance(exc, TargetPaused)
                    else ErrorCode.RESOURCE_LIMIT_EXCEEDED
                )
                denied = self._make_decision(
                    intent,
                    f"{code.value}: {exc}",
                    now,
                )
                return self._deny(intent, request, denied, now=now, resolved_ips=addresses)

            # Fail-closed request budget consumption (never retried on uncertain POST).
            ok, err_code, err_reason = self._consume_request_budget(
                intent.assessment_id,
                intent.action_id,
                rules.constraints.max_total_requests,
                single_use=intent.risk_level is RiskLevel.STATE_CHANGING,
            )
            if not ok:
                if release_limit is not None:
                    with contextlib.suppress(Exception):
                        release_limit()
                    release_limit = None
                denied = self._make_decision(
                    intent,
                    f"{err_code.value}: {err_reason}",
                    now,
                )
                return self._deny(intent, request, denied, now=now, resolved_ips=addresses)

            audited = self._record_audit(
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
            if not audited:
                # A decision that cannot be audited must never reach the target.
                if release_limit is not None:
                    with contextlib.suppress(Exception):
                        release_limit()
                    release_limit = None
                denied = self._make_decision(
                    intent,
                    f"{ErrorCode.WORKER_FAILURE.value}: policy decision audit could not be persisted",
                    now,
                )
                return self._denied(denied, resolved_ips=addresses)

            # Capture everything needed for traffic recording before exiting the
            # transaction-equivalent block. The HTTP call happens next.
            traffic_payload: dict[str, Any] = {
                "exchange_id": (
                    f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
                ),
                "intent": intent,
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
                    if time.monotonic() - start_time > self._settings.timeout_seconds:
                        # The client's own timeout only limits one read, so a target
                        # that drips bytes could otherwise hold the request open.
                        raise httpx.ReadTimeout("response took too long")
                    if received + len(chunk) > self._settings.max_response_bytes:
                        response_exceeded = True
                        break
                    received += len(chunk)
                    chunks.append(chunk)
                response_content = b"".join(chunks)
        except httpx.HTTPError as exc:
            response_time_ms = int((time.monotonic() - start_time) * 1000)
            # A form whose answer was lost may still have changed the target.
            unknown = intent.risk_level is RiskLevel.STATE_CHANGING and not isinstance(
                exc, _NEVER_SENT
            )
            failure = ErrorCode.VALIDATION_INCONCLUSIVE if unknown else ErrorCode.NETWORK_FAILURE
            forward_resp = ForwardResponse(
                decision=resolved,
                request_b64=_encoded({"bytes": request_bytes.decode("utf-8")}),
                resolved_ips=addresses,
                error_code=failure.value,
            )
            traffic_payload = dict(traffic_payload)
            traffic_payload["status_code"] = None
            traffic_payload["response_time_ms"] = response_time_ms
            traffic_payload["response_headers"] = {}
            traffic_payload["response_body_b64"] = None
            traffic_payload["decision"] = resolved.decision.value
            traffic_payload["error_code"] = failure.value
            self._persist_traffic(**traffic_payload)
            return forward_resp
        finally:
            if release_limit is not None:
                with contextlib.suppress(Exception):
                    release_limit()

        response_time_ms = int((time.monotonic() - start_time) * 1000)
        pause = _slow_down_seconds(status_code, response_headers, self._clock())
        if pause is not None:
            self._paused_until[host.lower()] = max(
                self._paused_until.get(host.lower(), 0.0), time.monotonic() + pause
            )
        if response_exceeded:
            denied = self._make_decision(
                intent,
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
        if pause is not None:
            # "Slow down" says nothing about the page, so it must not pass for its content.
            forward_resp = forward_resp.model_copy(
                update={
                    "body_b64": None,
                    "response_b64": None,
                    "error_code": ErrorCode.TARGET_UNAVAILABLE.value,
                }
            )
        traffic_payload = dict(traffic_payload)
        traffic_payload["status_code"] = status_code
        traffic_payload["response_time_ms"] = response_time_ms
        traffic_payload["response_headers"] = response_headers
        traffic_payload["response_body_b64"] = body_b64
        traffic_payload["decision"] = resolved.decision.value
        traffic_payload["error_code"] = forward_resp.error_code
        self._persist_traffic(**traffic_payload)
        return forward_resp

    def _wait_for_slot(
        self, assessment_id: str, target_host: str, rules: EngagementRules
    ) -> Callable[[], None]:
        """Slow the caller down to the allowed rate instead of refusing its request."""

        give_up = time.monotonic() + RATE_WAIT_SECONDS
        while True:
            pause = self._paused_until.get(target_host, 0.0) - time.monotonic()
            if pause > 0:
                if time.monotonic() + pause > give_up:
                    raise TargetPaused(f"the site asked to slow down, {pause:.0f} seconds left")
                time.sleep(pause)
                continue
            try:
                return self._limiter.acquire(
                    assessment_id=assessment_id,
                    target_host=target_host,
                    rps=rules.constraints.max_requests_per_second,
                    concurrency=rules.constraints.max_concurrent_requests,
                    global_concurrency=self._settings.max_global_concurrent_requests,
                )
            except RateLimitExceeded:
                if time.monotonic() >= give_up:
                    raise
                time.sleep(0.1)

    @staticmethod
    def _scope_matches_origin(token_scope: str, request_origin: str) -> bool:
        """True only if the token's scope is exactly the request origin (scheme, host, port)."""
        if token_scope == request_origin:
            return True
        try:
            scope_parts = urlsplit(token_scope)
            req_parts = urlsplit(request_origin)
            return (scope_parts.scheme, scope_parts.hostname, scope_parts.port) == (
                req_parts.scheme,
                req_parts.hostname,
                req_parts.port,
            )
        except ValueError:
            return False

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

    def _deny(
        self,
        intent: ActionIntent,
        request: ForwardRequest,
        decision: PolicyDecision,
        *,
        now: datetime,
        resolved_ips: list[str] | None = None,
    ) -> ForwardResponse:
        """Record the denial (audit + traffic) and build the proxy response."""
        ips = list(resolved_ips or [])
        self._record_audit(
            assessment_id=intent.assessment_id,
            event_type="POLICY_DECISION",
            actor="egress-proxy",
            action="forward",
            timestamp=now,
            decision=decision.decision.value,
            policy_version=decision.policy_version,
            payload={"reasons": list(decision.reasons), "intent_id": decision.intent_id},
        )
        response = self._denied(decision, resolved_ips=ips)
        self._persist_traffic(
            exchange_id=(
                f"px_{sha256_hex(canonical_json_bytes([intent.action_id, now.isoformat()]))[:20]}"
            ),
            intent=intent,
            method=intent.target.method,
            url=f"{intent.target.origin}{intent.target.path}",
            status_code=None,
            response_time_ms=None,
            request_headers=dict(request.headers),
            request_body_b64=request.body_b64,
            response_headers={},
            response_body_b64=None,
            resolved_ips=ips,
            decision=decision.decision.value,
            error_code=response.error_code,
            created_at=now,
        )
        return response

    @staticmethod
    def _make_decision(intent: ActionIntent, reason: str, now: datetime) -> PolicyDecision:
        from policy_engine.evaluator import POLICY_VERSION

        # The runner only accepts a decision that names the action it asked about.
        return PolicyDecision(
            decision_id=f"dec_{sha256_hex(canonical_json_bytes([intent.action_id, reason]))[:16]}",
            intent_id=intent.action_id,
            assessment_id=intent.assessment_id,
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
    # Fail-closed semantics:
    #   - ACL env var unset → no enforcement (backward compatible for dev).
    #   - ACL env var set but empty CIDR list → deny all (fail-closed).
    #   - ACL env var set with valid CIDRs → enforce allowlist.
    #   - Invalid CIDR → ValueError at WorkerSettings.from_env() startup.
    # The middleware uses request.client.host (the actual TCP peer address),
    # never X-Forwarded-For, so a spoofed X-Forwarded-For header cannot bypass
    # the ACL.
    proxy_cidrs, proxy_configured = (
        resolved_settings.proxy_allowed_source_cidrs,
        resolved_settings._proxy_acl_configured,
    )
    management_cidrs, management_configured = (
        resolved_settings.management_allowed_source_cidrs,
        resolved_settings._management_acl_configured,
    )
    proxy_allowed_networks = [ipaddress.ip_network(cidr, strict=False) for cidr in proxy_cidrs]
    management_allowed_networks = [
        ipaddress.ip_network(cidr, strict=False) for cidr in management_cidrs
    ]

    @app.middleware("http")
    async def source_ip_acl(request: Request, call_next: Callable[[Request], Any]) -> Any:
        path = request.url.path
        if path == "/health" or path.startswith("/proxy/"):
            allowed_networks = management_allowed_networks
            acl_configured = management_configured
        elif path in ("/forward", "/preflight"):
            allowed_networks = proxy_allowed_networks
            acl_configured = proxy_configured
        else:
            # Unknown routes: no ACL enforcement (should not happen with current router).
            allowed_networks = []
            acl_configured = False

        # Fail-closed: ACL is configured but the CIDR list is empty → deny all.
        if acl_configured and not allowed_networks:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": f"ACL configured but no sources permitted for {path}"},
            )
        # Backward compatible: ACL not configured → no enforcement.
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

    def require_same_assessment(token_payload: dict[str, Any], assessment_id: str) -> None:
        if token_payload["job_id"] != assessment_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="the worker token belongs to another assessment",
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
        require_same_assessment(token_payload, request.assessment_id)
        if not proxy._scope_matches_origin(token_payload["scope"], request.origin):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="the worker token does not authorize this origin",
            )
        try:
            return {"report": proxy.preflight(request).model_dump(mode="json")}
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @router.post("/forward")
    def forward_endpoint(
        request: ForwardRequest,
        token_payload: dict[str, Any] = Depends(get_worker_token_payload),  # noqa: B008
    ) -> dict[str, Any]:
        require_same_assessment(token_payload, request.assessment_id)
        try:
            scope = token_payload.get("scope", "")
            return proxy.forward(request, worker_token_scope=scope).model_dump(mode="json")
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
