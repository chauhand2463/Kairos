"""Pure rules-of-engagement validators.

No I/O: no DNS, no sockets, no clock reads. Callers supply ``now`` and,
when the egress proxy has already resolved a hostname, the resolved
address. Every function returns deterministic violations; the model never
gets a vote here.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote_to_bytes, urlsplit

from contracts.action import ActionIntent, Target
from contracts.assessment import AuthProfile, EngagementRules
from contracts.authorization_proof import proof_problems
from contracts.enums import (
    RISK_RANK,
    ActionType,
    EngagementType,
    ErrorCode,
    RiskLevel,
    ScanProfile,
)
from contracts.validation import (
    host_in_domain,
    is_private_hostname,
    normalize_hostname,
    origin_matches,
)

READ_ONLY_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
_MAX_DECODE_ROUNDS = 4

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
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address]
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        candidates = [address.ipv4_mapped]
    else:
        candidates = [address]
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

    A public address belongs to somebody, so only a REAL_WORLD engagement, which
    records that owner's permission, may reach it. Non-public addresses are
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
        return rules.engagement_type is EngagementType.REAL_WORLD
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


def path_allowed(rules: EngagementRules, path: str) -> bool:
    """True when every reading of ``path`` is allowed and none is excluded.

    A path may legitimately carry a query string (controlled active probes add
    parameters). Scope is decided by the path component only, so an exact
    allowed path such as ``/api/search`` still matches ``/api/search?q=...``.
    """

    readings = path_readings(path.split("?", 1)[0].split("#", 1)[0] or "/")
    if readings is None:
        return False
    if any(
        _path_matches(form.casefold(), reading.casefold())
        for rule in rules.target.excluded_paths
        for form in path_readings(rule) or (rule,)
        for reading in readings
    ):
        return False
    allowed = [
        form for rule in rules.target.allowed_paths for form in path_readings(rule) or (rule,)
    ]
    return all(any(_path_matches(form, reading) for form in allowed) for reading in readings)


def _path_matches(rule: str, path: str) -> bool:
    if rule == "/":
        return True
    base = rule.rstrip("/")
    return path == base or path.startswith(base + "/")


def mode_violations(rules: EngagementRules) -> tuple[Violation, ...]:
    """Check that the engagement's mode fits what it targets.

    LAB needs no written permission, so it may only name lab targets. REAL_WORLD
    may name anything, so it needs usable proof of permission.
    """

    if rules.engagement_type is EngagementType.REAL_WORLD:
        return tuple(
            _unauthorized(f"REAL_WORLD engagement: {problem}")
            for problem in proof_problems(
                program_name=rules.program_name,
                authorization_source=rules.authorization_source,
                evidence_of_authorization=rules.evidence_of_authorization,
                program_policy_reference=rules.program_policy_reference,
            )
        )
    hint = "use REAL_WORLD mode with proof of permission for a public target"
    violations: list[Violation] = []
    for origin in rules.target.origins:
        host = _origin_host(origin) or ""
        address = _literal_ip(host)
        is_lab = is_private_hostname(host) if address is None else is_non_public_address(address)
        if not is_lab:
            violations.append(_scope(f"LAB mode only accepts lab targets, not {host!r}; {hint}"))
    for root in rules.discovery.root_domains if rules.discovery is not None else ():
        if not is_private_hostname(root):
            violations.append(_scope(f"LAB mode cannot map public domain {root!r}; {hint}"))
    return tuple(violations)


def lab_network_violations(
    rules: EngagementRules, lab_networks: Sequence[str]
) -> tuple[Violation, ...]:
    """Keep a LAB engagement inside the lab networks this installation has.

    Without this, a LAB engagement could name the operator's own office or home
    network as its private range and scan it without written permission.
    """

    if rules.engagement_type is not EngagementType.LAB:
        return ()
    if not lab_networks:
        return (_scope("this installation has no lab network; use REAL_WORLD mode with proof"),)
    allowed = [ipaddress.ip_network(network) for network in lab_networks]
    return tuple(
        _scope(
            f"private range {cidr!r} is outside the lab network; use {' or '.join(lab_networks)}"
        )
        for cidr in rules.allowed_private_cidrs
        if not _inside_any(ipaddress.ip_network(cidr, strict=False), allowed)
    )


def _inside_any(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    allowed: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    for candidate in allowed:
        if isinstance(network, ipaddress.IPv4Network):
            if isinstance(candidate, ipaddress.IPv4Network) and network.subnet_of(candidate):
                return True
        elif isinstance(candidate, ipaddress.IPv6Network) and network.subnet_of(candidate):
            return True
    return False


def engagement_violations(rules: EngagementRules, *, now: datetime) -> tuple[Violation, ...]:
    """Validate authorization, expiry, mode and origin patterns before any action."""

    violations: list[Violation] = []
    if not rules.authorization.approved:
        violations.append(_unauthorized("engagement authorization is not approved"))
    if rules.authorization.expires_at <= now:
        violations.append(_unauthorized("engagement authorization has expired"))
    violations.extend(mode_violations(rules))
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


_UNSAFE_LINK_RE = re.compile(
    r"(log|sign)[-_]?(out|off)(?![a-z])|(delete|remove|destroy|purge|wipe|erase|truncate)(?!d)",
    re.IGNORECASE,
)


def unsafe_to_open(path: str) -> bool:
    """A link that would log the scan out, or that says it deletes something.

    Some sites delete on a plain GET, and a scan may be logged in as their admin.
    """

    return _UNSAFE_LINK_RE.search(path) is not None


def login_target(profile: AuthProfile) -> Target:
    """The one request target the operator recorded as this profile's login."""

    parts = urlsplit(profile.login_url or "")
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Target(origin=f"{parts.scheme}://{host}:{port}", path=path, method=profile.login_method)


def is_declared_login(intent: ActionIntent, profile: AuthProfile | None) -> bool:
    """True only for the exact login that the operator recorded for this profile.

    ``profile`` must come from the control plane, never from the caller of the
    proxy. Any other site, page, method, account or field is an ordinary form.
    """

    return (
        profile is not None
        and profile.login_url is not None
        and intent.action_type is ActionType.HTTP_REQUEST
        and intent.risk_level is RiskLevel.LOW
        and intent.assessment_id == profile.assessment_id
        and intent.auth_profile == profile.profile_id
        and intent.target == login_target(profile)
        and intent.body_secret_refs
        == {
            profile.username_field: profile.username_secret_ref,
            profile.password_field: profile.password_secret_ref,
        }
    )


def intent_violations(
    rules: EngagementRules,
    intent: ActionIntent,
    *,
    now: datetime,
    resolved_address: str | None = None,
    requests_used: int = 0,
    login: AuthProfile | None = None,
) -> tuple[Violation, ...]:
    """Validate one proposed action against the engagement. Pure and deterministic.

    The operator's own login may be sent in every scan profile, because recording
    it is the permission to use it. Scope, address, budget and expiry still apply.
    """

    declared_login = is_declared_login(intent, login)
    violations = list(engagement_violations(rules, now=now))
    if intent.action_type not in rules.allowed_action_types:
        violations.append(_scope(f"action type {intent.action_type.value} is not allowed"))
    profile_limit = SCAN_PROFILE_MAX_RISK[rules.scan_profile]
    if RISK_RANK[intent.risk_level] > RISK_RANK[profile_limit] and not declared_login:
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
    if (
        method not in READ_ONLY_METHODS
        and intent.risk_level is not RiskLevel.STATE_CHANGING
        and not declared_login
    ):
        violations.append(
            _unauthorized(f"method {method} can change state; it requires STATE_CHANGING risk")
        )
    return tuple(violations)
