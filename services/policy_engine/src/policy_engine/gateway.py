"""Policy for reconnaissance tools behind the tool gateway (ADR 016).

Pure functions, like ``validators``. The gateway supplies resolved addresses and
the raw request path; it never decides anything itself.
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from urllib.parse import unquote_to_bytes

from contracts.assessment import EngagementRules
from contracts.enums import ActionType, ErrorCode, ToolCapability
from contracts.gateway import GatewayDnsQuery, GatewayWebRequest
from contracts.validation import host_in_domain, normalize_hostname
from policy_engine.validators import (
    Violation,
    _literal_ip,
    _origin_host,
    _path_matches,
    address_allowed,
    discovery_host_violations,
    engagement_violations,
    is_non_public_address,
    origin_violations,
)

# A tool that is not listed here cannot get a grant.
TOOL_CAPABILITIES: Final[dict[str, ToolCapability]] = {
    "subfinder": ToolCapability.PASSIVE_SOURCE,
    "dnsx": ToolCapability.DNS,
    "httpx": ToolCapability.WEB,
    "katana": ToolCapability.WEB,
}


@dataclass(frozen=True, slots=True)
class ToolBuild:
    """The one reviewed build of a tool. The runner image contains exactly this."""

    version: str
    image_digest: str


# ``workers/tool-runner`` pins the same builds; a test keeps the two in step.
TOOL_BUILDS: Final[dict[str, ToolBuild]] = {
    "subfinder": ToolBuild(
        "2.17.0", "sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf"
    ),
    "dnsx": ToolBuild(
        "1.2.2", "sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec"
    ),
    "httpx": ToolBuild(
        "1.13.1", "sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360"
    ),
}

# Public datasets that learn the root domain being mapped. They are not targets,
# so no engagement can add to this list; changing it is a reviewed code change.
PASSIVE_SOURCE_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "api.certspotter.com",
        "api.hackertarget.com",
        "crt.sh",
        "otx.alienvault.com",
        "web.archive.org",
    }
)

DNS_RECORD_TYPES: Final[frozenset[str]] = frozenset(
    {"A", "AAAA", "CAA", "CNAME", "MX", "NS", "SOA", "TXT"}
)
READ_ONLY_METHODS: Final[frozenset[str]] = frozenset({"GET", "HEAD"})
_MAX_DECODE_ROUNDS = 4


def _scope(message: str) -> Violation:
    return Violation(code=ErrorCode.SCOPE_VIOLATION, message=message)


def _unauthorized(message: str) -> Violation:
    return Violation(code=ErrorCode.UNAUTHORIZED_ACTION, message=message)


def tool_grant_violations(
    rules: EngagementRules, tool_id: str, *, now: datetime
) -> tuple[Violation, ...]:
    """Decide whether one tool may run at all under this engagement."""

    violations = list(engagement_violations(rules, now=now))
    if ActionType.TOOL_RUN not in rules.allowed_action_types:
        violations.append(_scope("action type TOOL_RUN is not allowed"))
    capability = TOOL_CAPABILITIES.get(tool_id)
    if capability is None:
        violations.append(_unauthorized(f"tool {tool_id!r} is not approved for the gateway"))
    elif capability is ToolCapability.PASSIVE_SOURCE and rules.discovery is None:
        violations.append(_scope("engagement does not authorize hostname discovery"))
    return tuple(violations)


def tool_input_violations(
    rules: EngagementRules, tool_id: str, inputs: Sequence[str], *, now: datetime
) -> tuple[Violation, ...]:
    """Check a run's inputs before it starts; the gateway still checks its traffic."""

    capability = TOOL_CAPABILITIES.get(tool_id)
    if capability is None or tool_id not in TOOL_BUILDS:
        return (_unauthorized(f"tool {tool_id!r} has no approved build"),)
    violations: list[Violation] = []
    for value in inputs:
        if capability is ToolCapability.DNS:
            violations.extend(
                dns_violations(
                    rules, capability, GatewayDnsQuery(name=value[:253], record_type="A"), now=now
                )
                if len(value) <= 253
                else (_scope("hostname is too long"),)
            )
        elif capability is ToolCapability.PASSIVE_SOURCE:
            violations.extend(discovery_host_violations(rules, value, now=now))
        else:
            violations.extend(origin_violations(rules, value))
            host = (_origin_host(value) or "").lower()
            if _is_excluded_host(rules, host):
                violations.append(_scope(f"host {host!r} is excluded by the engagement"))
    return tuple(dict.fromkeys(violations))


def dns_violations(
    rules: EngagementRules, capability: ToolCapability, query: GatewayDnsQuery, *, now: datetime
) -> tuple[Violation, ...]:
    """A name may be looked up when discovery covers it or it is a target host."""

    violations = list(engagement_violations(rules, now=now))
    if capability is not ToolCapability.DNS:
        violations.append(_unauthorized(f"{capability.value} tools may not send DNS queries"))
    if query.record_type not in DNS_RECORD_TYPES:
        violations.append(_scope(f"DNS record type {query.record_type} is not allowed"))
    try:
        host = normalize_hostname(query.name)
    except ValueError as exc:
        violations.append(_scope(f"hostname {query.name!r} is invalid: {exc}"))
        return tuple(violations)
    if _is_excluded_host(rules, host):
        violations.append(_scope(f"host {host!r} is excluded by the engagement"))
    elif not _is_target_host(rules, host):
        violations.extend(
            item
            for item in discovery_host_violations(rules, host, now=now)
            if item not in violations
        )
    return tuple(violations)


def web_violations(
    rules: EngagementRules,
    capability: ToolCapability,
    request: GatewayWebRequest,
    *,
    now: datetime,
) -> tuple[Violation, ...]:
    """A web request needs an authorized origin; discovery scope is never enough."""

    violations = list(engagement_violations(rules, now=now))
    if request.method not in READ_ONLY_METHODS:
        violations.append(_unauthorized(f"method {request.method} is not read-only"))
    host = request.host
    if capability is ToolCapability.PASSIVE_SOURCE:
        if rules.discovery is None:
            violations.append(_scope("engagement does not authorize hostname discovery"))
        if host not in PASSIVE_SOURCE_HOSTS or request.scheme != "https" or request.port != 443:
            violations.append(_scope(f"{host!r} is not an approved passive source"))
        violations.extend(
            _scope(f"passive source resolved to non-public address {address!r}")
            for address in request.resolved_ips
            if is_non_public_address(address)
        )
    elif capability is ToolCapability.WEB:
        authority = f"[{host}]" if ":" in host else host
        origin = f"{request.scheme}://{authority}:{request.port}"
        violations.extend(origin_violations(rules, origin))
        if _is_excluded_host(rules, host):
            violations.append(_scope(f"host {host!r} is excluded by the engagement"))
        if not _path_permitted(rules, request.path):
            violations.append(_scope(f"path {request.path!r} is excluded or not allowed"))
    else:
        violations.append(_unauthorized(f"{capability.value} tools may not send web requests"))
    # One forbidden answer rejects the whole set: a rebinding host mixes them.
    violations.extend(
        _scope(f"resolved address {address!r} is not permitted")
        for address in request.resolved_ips
        if not address_allowed(rules, address)
    )
    return tuple(violations)


def _is_excluded_host(rules: EngagementRules, host: str) -> bool:
    return rules.discovery is not None and any(
        host_in_domain(host, excluded) for excluded in rules.discovery.excluded_hosts
    )


def _is_target_host(rules: EngagementRules, host: str) -> bool:
    return _literal_ip(host) is None and any(
        (_origin_host(origin) or "").lower() == host for origin in rules.target.origins
    )


def path_readings(path: str) -> tuple[str, ...] | None:
    """Every way a server may reasonably read ``path``; None when it is ambiguous.

    ``/%61dmin``, ``//admin``, ``/x/../admin`` and ``/admin;a=1`` all reach
    ``/admin`` on common servers, so an exclusion has to match each reading.
    """

    decoded = path
    for _ in range(_MAX_DECODE_ROUNDS):
        previous = decoded
        decoded = unquote_to_bytes(decoded.encode("utf-8", "surrogateescape")).decode(
            "utf-8", "surrogateescape"
        )
        if decoded == previous:
            break
    else:
        return None
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in decoded):
        return None
    decoded = decoded.replace("\\", "/")
    plain = "/".join(segment.split(";", 1)[0] for segment in decoded.split("/"))
    resolved = "/" + posixpath.normpath("/" + plain).lstrip("/")
    return tuple(dict.fromkeys((path, decoded, plain, resolved)))


def _path_permitted(rules: EngagementRules, path: str) -> bool:
    readings = path_readings(path)
    if readings is None:
        return False
    for rule in rules.target.excluded_paths:
        rule_forms = path_readings(rule) or (rule,)
        if any(
            _path_matches(form.casefold(), reading.casefold())
            for form in rule_forms
            for reading in readings
        ):
            return False
    return all(
        any(_path_matches(allowed, reading) for allowed in rules.target.allowed_paths)
        for reading in readings
    )
