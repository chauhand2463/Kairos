"""Pure rules-of-engagement validators.

No I/O: no DNS, no sockets, no clock reads. Callers supply ``now`` and,
when the egress proxy has already resolved a hostname, the resolved
address. Every function returns deterministic violations; the model never
gets a vote here.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from contracts.action import ActionIntent
from contracts.assessment import EngagementRules
from contracts.enums import RISK_RANK, ErrorCode, RiskLevel, ScanProfile
from contracts.validation import host_in_domain, normalize_hostname, origin_matches

READ_ONLY_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

SCAN_PROFILE_MAX_RISK: dict[ScanProfile, RiskLevel] = {
    ScanProfile.PASSIVE: RiskLevel.PASSIVE,
    ScanProfile.ACTIVE: RiskLevel.CONTROLLED,
    ScanProfile.DEEP: RiskLevel.CONTROLLED,
    # Only the explicitly opted-in profile may propose a state-changing action,
    # and even then ``constraints.state_modification`` must also be true.
    ScanProfile.WEAPONIZED: RiskLevel.STATE_CHANGING,
}


@dataclass(frozen=True, slots=True)
class Violation:
    code: ErrorCode
    message: str


def _scope(message: str) -> Violation:
    return Violation(code=ErrorCode.SCOPE_VIOLATION, message=message)


def _unauthorized(message: str) -> Violation:
    return Violation(code=ErrorCode.UNAUTHORIZED_ACTION, message=message)


def _origin_host(origin: str) -> str | None:
    try:
        return urlsplit(origin).hostname
    except ValueError:
        return None


def _literal_ip(host: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if host is None:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_non_public_address(
    address: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """True when an address is not globally routable (private, loopback, etc.)."""

    parsed = ipaddress.ip_address(address) if isinstance(address, str) else address
    return not parsed.is_global


def _is_always_blocked_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Always deny loopback/link-local/multicast/unspecified/reserved.
    # Also inspect IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) by its mapped v4.
    candidates = [address]
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        candidates.append(address.ipv4_mapped)
    return any(
        candidate.is_loopback
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_unspecified
        or candidate.is_reserved
        for candidate in candidates
    )


def address_allowed(rules: EngagementRules, address: str) -> bool:
    """Check a literal or resolved address against the engagement allow-list.

    Public/global addresses are allowed when in scope. Non-public addresses are
    denied unless they are explicitly approved private-range addresses in a
    configured CIDR. Loopback/link-local/multicast/unspecified/reserved are
    always denied.
    """

    parsed = _literal_ip(address)
    if parsed is None:
        return False
    if _is_always_blocked_address(parsed):
        return False
    if not is_non_public_address(parsed):
        return True
    # Non-public but not "always blocked" (e.g. RFC1918/ULA): require explicit CIDR.
    if not rules.allow_private_ranges or not rules.allowed_private_cidrs:
        return False
    for cidr in rules.allowed_private_cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        candidate = parsed
        # Allow an IPv4-mapped IPv6 address only when it matches an IPv4 CIDR.
        if parsed.version == 6 and parsed.ipv4_mapped is not None and network.version == 4:
            candidate = parsed.ipv4_mapped
        if candidate.version == network.version and candidate in network:
            return True
    return False


def origin_violations(rules: EngagementRules, origin: str) -> tuple[Violation, ...]:
    """Validate an origin against the engagement target and private-range policy."""

    if not any(origin_matches(origin, pattern) for pattern in rules.target.origins):
        return (_scope(f"origin {origin!r} is not in the engagement scope"),)
    violations: list[Violation] = []
    host = _origin_host(origin)
    address = _literal_ip(host)
    if address is not None and not address_allowed(rules, host or ""):
        violations.append(_scope(f"address {host!r} is not permitted by the engagement"))
    if is_excluded_host(rules, (host or "").lower()):
        # Also for the web scan: a wildcard origin may cover an excluded host.
        violations.append(_scope(f"host {host!r} is excluded by the engagement"))
    return tuple(violations)


def is_excluded_host(rules: EngagementRules, host: str) -> bool:
    return rules.discovery is not None and any(
        host_in_domain(host, excluded) for excluded in rules.discovery.excluded_hosts
    )


def path_allowed(rules: EngagementRules, path: str) -> bool:
    """Excluded paths win over allowed paths, with segment-boundary prefixes.

    A path may legitimately carry a query string (controlled active probes add
    parameters). Scope is decided by the path component only, so an exact
    allowed path such as ``/api/search`` still matches ``/api/search?q=...``.
    """

    path_only = path.split("?", 1)[0].split("#", 1)[0] or "/"
    if any(_path_matches(excluded, path_only) for excluded in rules.target.excluded_paths):
        return False
    return any(_path_matches(allowed, path_only) for allowed in rules.target.allowed_paths)


def _path_matches(rule: str, path: str) -> bool:
    if rule == "/":
        return True
    base = rule.rstrip("/")
    return path == base or path.startswith(base + "/")


def engagement_violations(rules: EngagementRules, *, now: datetime) -> tuple[Violation, ...]:
    """Validate authorization, expiry and origin patterns before any action."""

    violations: list[Violation] = []
    if not rules.authorization.approved:
        violations.append(_unauthorized("engagement authorization is not approved"))
    if rules.authorization.expires_at <= now:
        violations.append(_unauthorized("engagement authorization has expired"))
    for origin in rules.target.origins:
        if "*" in origin and not rules.allow_wildcard_origins:
            violations.append(
                _scope(f"wildcard origin {origin!r} requires allow_wildcard_origins=true")
            )
        host = _origin_host(origin)
        address = _literal_ip(host)
        if address is not None and not address_allowed(rules, host or ""):
            violations.append(_scope(f"origin address {host!r} is not permitted by the engagement"))
    overlap = set(rules.constraints.allowed_categories) & set(
        rules.constraints.prohibited_categories
    )
    for category in sorted(overlap):
        violations.append(_scope(f"category {category!r} is both allowed and prohibited"))
    return tuple(violations)


def discovery_host_violations(
    rules: EngagementRules, hostname: str, *, now: datetime
) -> tuple[Violation, ...]:
    """Validate one hostname against the engagement's discovery scope.

    An empty result means the host may be mapped. It does not authorize a
    connection: every request still needs ``intent_violations`` to pass.
    """

    violations = list(engagement_violations(rules, now=now))
    if rules.discovery is None:
        violations.append(_scope("engagement does not authorize hostname discovery"))
        return tuple(violations)
    try:
        host = normalize_hostname(hostname)
    except ValueError as exc:
        violations.append(_scope(f"hostname {hostname!r} is invalid: {exc}"))
        return tuple(violations)
    if any(host_in_domain(host, excluded) for excluded in rules.discovery.excluded_hosts):
        violations.append(_scope(f"host {host!r} is excluded by the engagement"))
    elif not any(host_in_domain(host, root) for root in rules.discovery.root_domains):
        violations.append(_scope(f"host {host!r} is not inside an authorized root domain"))
    return tuple(violations)


def intent_violations(
    rules: EngagementRules,
    intent: ActionIntent,
    *,
    now: datetime,
    resolved_address: str | None = None,
    requests_used: int = 0,
) -> tuple[Violation, ...]:
    """Validate one proposed action against the engagement. Pure and deterministic."""

    violations = list(engagement_violations(rules, now=now))
    if intent.action_type not in rules.allowed_action_types:
        violations.append(_scope(f"action type {intent.action_type.value} is not allowed"))
    profile_limit = SCAN_PROFILE_MAX_RISK[rules.scan_profile]
    if RISK_RANK[intent.risk_level] > RISK_RANK[profile_limit]:
        violations.append(
            _unauthorized(
                f"risk level {intent.risk_level.value} exceeds scan profile "
                f"{rules.scan_profile.value} ({profile_limit.value})"
            )
        )
    if intent.auth_profile not in rules.permitted_profiles:
        violations.append(_unauthorized(f"auth profile {intent.auth_profile!r} is not permitted"))
    if requests_used >= rules.constraints.max_total_requests:
        violations.append(
            Violation(
                code=ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                message="assessment request budget is exhausted",
            )
        )
    violations.extend(origin_violations(rules, intent.target.origin))
    if not path_allowed(rules, intent.target.path):
        violations.append(_scope(f"path {intent.target.path!r} is excluded or not allowed"))
    if resolved_address is not None and not address_allowed(rules, resolved_address):
        violations.append(_scope(f"resolved address {resolved_address!r} is not permitted"))
    if intent.risk_level is RiskLevel.STATE_CHANGING and not rules.constraints.state_modification:
        violations.append(_unauthorized("STATE_CHANGING actions require state_modification=true"))
    method = intent.target.method.upper()
    if method not in READ_ONLY_METHODS and intent.risk_level is not RiskLevel.STATE_CHANGING:
        violations.append(
            _unauthorized(f"method {method} can change state; it requires STATE_CHANGING risk")
        )
    return tuple(violations)
