"""Scan-profile policy and bounded, non-destructive probe planning.

Profiles only add deterministic work on top of passive discovery:

``PASSIVE``    observed HTTP exchanges and response analysis only.
``ACTIVE``     a small set of controlled reflection/error/redirect probes on
               parameters that were already observed in evidence.
``DEEP``       the same checks over a larger parameter and request budget.
``WEAPONIZED`` maximum non-destructive coverage. It never sends persistence,
               denial-of-service, exfiltration or state-changing payloads; that
               line is structural, not a configuration option.

The planner never invents an endpoint. A probe candidate must come from stored
route/parameter inventory that is itself backed by verified evidence.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex
from policy_engine.validators import intent_violations, path_allowed

from contracts.action import ActionIntent, Target
from contracts.assessment import (
    ACTIVE_CHECK_CATEGORIES,
    EngagementRules,
    has_active_check_category,
)
from contracts.enums import (
    ActionType,
    ParameterLocation,
    ParameterType,
    RiskLevel,
    ScanProfile,
    profile_at_least,
)
from orchestrator.analysis import (
    CHECK_OPEN_REDIRECT,
    CHECK_REFLECTED_XSS,
    CHECK_SQL_ERROR,
)
from orchestrator.discovery import template_segment

logger = logging.getLogger(__name__)

PROFILE_MAX_PROBES: dict[ScanProfile, int] = {
    ScanProfile.PASSIVE: 0,
    ScanProfile.ACTIVE: 12,
    ScanProfile.DEEP: 24,
    ScanProfile.WEAPONIZED: 48,
}

# A profile never exceeds CONTROLLED. STATE_CHANGING remains gated by the
# engagement's own state_modification flag and is never planned here.
PROFILE_MAX_RISK: dict[ScanProfile, RiskLevel] = {
    ScanProfile.PASSIVE: RiskLevel.PASSIVE,
    ScanProfile.ACTIVE: RiskLevel.CONTROLLED,
    ScanProfile.DEEP: RiskLevel.CONTROLLED,
    ScanProfile.WEAPONIZED: RiskLevel.CONTROLLED,
}

CHECK_CATEGORY: dict[str, str] = {
    CHECK_REFLECTED_XSS: "injection",
    CHECK_SQL_ERROR: "injection",
    CHECK_OPEN_REDIRECT: "access_control",
}

_CHECK_RISK: dict[str, RiskLevel] = {
    CHECK_REFLECTED_XSS: RiskLevel.CONTROLLED,
    CHECK_SQL_ERROR: RiskLevel.CONTROLLED,
    CHECK_OPEN_REDIRECT: RiskLevel.CONTROLLED,
}

_REDIRECT_PARAMETER_NAMES = frozenset(
    {
        "next",
        "url",
        "uri",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "return",
        "return_to",
        "returnto",
        "continue",
        "dest",
        "destination",
        "target",
        "goto",
    }
)
_TEMPLATE_RE = re.compile(r"\{[a-z]+\}")


@dataclass(frozen=True, slots=True)
class ProbeCandidate:
    """One observed parameter on an observed route, ready for a controlled probe."""

    origin: str
    method: str
    observed_url: str
    name: str
    location: ParameterLocation
    observed_type: ParameterType
    owning_profile: str


def _canary(check_id: str, assessment_id: str, path: str, parameter: str) -> str:
    digest = sha256_hex(canonical_json_bytes([check_id, assessment_id, path, parameter]))[:16]
    if check_id == CHECK_REFLECTED_XSS:
        return f"<kx{digest}>"
    if check_id == CHECK_OPEN_REDIRECT:
        return f"https://kairos.invalid/kx{digest}"
    return f"kx{digest}'"


def _path_with_parameter(observed_url: str, name: str, value: str) -> str | None:
    parts = urlsplit(observed_url)
    path = parts.path or "/"
    if _TEMPLATE_RE.search(path):
        # A templated identifier is not a concrete route; probing it would be a
        # guess. Only concrete, evidence-backed paths are eligible.
        return None
    pairs = [
        (key, item) for key, item in parse_qsl(parts.query, keep_blank_values=True) if key != name
    ]
    pairs.append((name, value))
    candidate = f"{path}?{urlencode(pairs)}"
    return candidate if len(candidate) <= 2000 else None


def _placeholder_occurrence(name: str) -> tuple[str, int] | None:
    """Decode a recorded PATH parameter name into (stem, 1-based occurrence)."""

    match = re.fullmatch(r"([a-z]+)(\d*)", name)
    if match is None:
        return None
    stem = match.group(1)
    occurrence = int(match.group(2)) if match.group(2) else 1
    if occurrence < 1:
        return None
    return stem, occurrence


def _path_with_path_parameter(observed_url: str, name: str, value: str) -> str | None:
    """Substitute the concrete segment a PATH parameter was templated from.

    The observed URL is concrete (``/product/123``); discovery recorded the
    placeholder it normalized to (``{id}`` -> name ``id``). The canary replaces
    exactly that segment occurrence, percent-encoded, on the same route.
    """

    parsed = _placeholder_occurrence(name)
    if parsed is None:
        return None
    stem, occurrence = parsed
    parts = urlsplit(observed_url)
    segments = (parts.path or "/").split("/")
    seen = 0
    for index, segment in enumerate(segments):
        placeholder = template_segment(segment)
        if placeholder is None or placeholder.strip("{}") != stem:
            continue
        seen += 1
        if seen != occurrence:
            continue
        segments[index] = quote(value, safe="")
        break
    else:
        return None
    path = "/".join(segments)
    candidate = f"{path}?{parts.query}" if parts.query else path
    return candidate if len(candidate) <= 2000 else None


def _checks_for(candidate: ProbeCandidate, rules: EngagementRules) -> tuple[str, ...]:
    checks: list[str] = []
    if candidate.location in (ParameterLocation.PATH, ParameterLocation.QUERY):
        if candidate.observed_type in (ParameterType.STRING, ParameterType.UNKNOWN):
            checks.append(CHECK_REFLECTED_XSS)
        if candidate.observed_type in (
            ParameterType.STRING,
            ParameterType.INTEGER,
            ParameterType.NUMBER,
            ParameterType.UNKNOWN,
        ):
            checks.append(CHECK_SQL_ERROR)
        # Redirect targets are a query-parameter phenomenon; a path segment is
        # never planned as an open-redirect probe.
        if (
            candidate.location is ParameterLocation.QUERY
            and candidate.name.lower() in _REDIRECT_PARAMETER_NAMES
        ):
            checks.append(CHECK_OPEN_REDIRECT)
    elif candidate.location in (ParameterLocation.FORM, ParameterLocation.BODY):
        # Observed form/body fields are probed with planner-authored canaries
        # (``body_values``): deterministic literals, never credential values.
        if candidate.observed_type in (ParameterType.STRING, ParameterType.UNKNOWN):
            checks.append(CHECK_REFLECTED_XSS)
        if candidate.observed_type in (
            ParameterType.STRING,
            ParameterType.INTEGER,
            ParameterType.NUMBER,
            ParameterType.UNKNOWN,
        ):
            checks.append(CHECK_SQL_ERROR)
    else:
        # HEADER/COOKIE values are transport-controlled (auth, session);
        # injecting planner literals there would corrupt identity context.
        return ()
    allowed = set(rules.constraints.allowed_categories)
    prohibited = set(rules.constraints.prohibited_categories)
    return tuple(
        check
        for check in checks
        if CHECK_CATEGORY[check] in allowed and CHECK_CATEGORY[check] not in prohibited
    )


_PATH_SLOT_RE = re.compile(r"^path\[(\d+)\]$")


def probe_signal(intent: ActionIntent) -> tuple[str, str, str] | None:
    """Recognize a controlled probe from its own canary, never from metadata."""

    parts = urlsplit(intent.target.path)
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if value.startswith("<kx") and value.endswith(">"):
            return CHECK_REFLECTED_XSS, value, name
        if value.startswith("https://kairos.invalid/"):
            return CHECK_OPEN_REDIRECT, value, name
        if re.fullmatch(r"kx[0-9a-f]{16}'", value):
            return CHECK_SQL_ERROR, value, name
    # Path-segment probes: the canary is percent-encoded in the segment, so it
    # is recognized after decoding. The parameter is the positional slot.
    for index, segment in enumerate(parts.path.split("/")):
        decoded = unquote(segment)
        if decoded.startswith("<kx") and decoded.endswith(">"):
            return CHECK_REFLECTED_XSS, decoded, f"path[{index}]"
        if re.fullmatch(r"kx[0-9a-f]{16}'", decoded):
            return CHECK_SQL_ERROR, decoded, f"path[{index}]"
    # Body probes: the planner carries its canaries as literal body values.
    for name, value in intent.body_values.items():
        if value.startswith("<kx") and value.endswith(">"):
            return CHECK_REFLECTED_XSS, value, name
        if re.fullmatch(r"kx[0-9a-f]{16}'", value):
            return CHECK_SQL_ERROR, value, name
    return None


def control_action_id(assessment_id: str, check_id: str, path: str, method: str = "GET") -> str:
    digest = sha256_hex(canonical_json_bytes([assessment_id, "control", check_id, path, method]))[
        :20
    ]
    return f"act_{digest}"


def control_task_id(assessment_id: str, check_id: str, path: str, method: str = "GET") -> str:
    digest = sha256_hex(canonical_json_bytes([assessment_id, "control", check_id, path, method]))[
        :20
    ]
    return f"tsk_{digest}"


def _control_value(check_id: str, digest: str) -> str:
    # Control markers must not match ``probe_signal``; otherwise a benign
    # control request would itself look like a test probe.
    if check_id == CHECK_REFLECTED_XSS:
        return f"<ctl{digest}>"
    if check_id == CHECK_OPEN_REDIRECT:
        return f"/kxctl{digest}"
    return f"kxctl{digest}"


def plan_control_probes(
    assessment_id: str,
    rules: EngagementRules,
    probes: list[ActionIntent],
    *,
    now: datetime,
) -> list[ActionIntent]:
    """Plan one benign control exchange for each active probe.

    A control differs from its test only in the probed parameter value, so the
    differential validator can attribute the signal to the probe rather than to
    a cached page or an unrelated state change. Controls are still bounded by
    the same policy predicates and request budget as every other action.
    """

    controls: list[ActionIntent] = []
    seen: set[str] = set()
    for probe in probes:
        signal = probe_signal(probe)
        if signal is None:
            continue
        check_id, _canary, parameter = signal
        digest = sha256_hex(
            canonical_json_bytes([assessment_id, "control-value", check_id, probe.target.path])
        )[:16]
        control_value = _control_value(check_id, digest)
        if probe.body_values:
            # Body probe: the control differs from the test only in the probed
            # field's value; the URL stays identical.
            body = dict(probe.body_values)
            body[parameter] = control_value
            intent = ActionIntent(
                action_id=control_action_id(
                    assessment_id, check_id, probe.target.path, probe.target.method
                ),
                task_id=control_task_id(
                    assessment_id, check_id, probe.target.path, probe.target.method
                ),
                assessment_id=assessment_id,
                action_type=ActionType.HTTP_REQUEST,
                target=Target(
                    origin=probe.target.origin,
                    path=probe.target.path,
                    method=probe.target.method,
                ),
                auth_profile=probe.auth_profile,
                # A form submission can create or change data: state-changing.
                risk_level=RiskLevel.STATE_CHANGING,
                purpose=(
                    f"Differential control for {check_id} on "
                    f"{urlsplit(probe.target.path).path} parameter {parameter!r}"
                )[:300],
                expected_evidence=["http_exchange"],
                timeout_seconds=15,
                scope_reference=None,
                body_values=body,
                body_content_type=probe.body_content_type,
                header_secret_refs=dict(probe.header_secret_refs),
                header_templates=dict(probe.header_templates),
            )
            if intent_violations(rules, intent, now=now):
                continue
            if intent.action_id not in seen:
                seen.add(intent.action_id)
                controls.append(intent)
            continue
        parts = urlsplit(probe.target.path)
        slot = _PATH_SLOT_RE.fullmatch(parameter)
        if slot is not None:
            # Path-segment probe: the control replaces exactly the segment the
            # probe carried its canary in, keeping the rest of the route.
            index = int(slot.group(1))
            segments = (parts.path or "/").split("/")
            if index >= len(segments):
                continue
            segments[index] = quote(control_value, safe="")
            path = "/".join(segments)
            if parts.query:
                path = f"{path}?{parts.query}"
        else:
            pairs = [
                (key, value)
                for key, value in parse_qsl(parts.query, keep_blank_values=True)
                if key != parameter
            ]
            pairs.append((parameter, control_value))
            path = f"{parts.path or '/'}?{urlencode(pairs)}"
        if len(path) > 2000 or not path_allowed(rules, path):
            continue
        action_id = control_action_id(
            assessment_id, check_id, probe.target.path, probe.target.method
        )
        if action_id in seen:
            continue
        seen.add(action_id)
        intent = ActionIntent(
            action_id=action_id,
            task_id=control_task_id(
                assessment_id, check_id, probe.target.path, probe.target.method
            ),
            assessment_id=assessment_id,
            action_type=ActionType.HTTP_REQUEST,
            target=Target(origin=probe.target.origin, path=path, method=probe.target.method),
            # The control replays under the same identity as its probe, so the
            # differential compares like with like; POST controls are
            # state-changing for the same reason their probes are.
            auth_profile=probe.auth_profile,
            risk_level=(RiskLevel.STATE_CHANGING if probe.body_values else _CHECK_RISK[check_id]),
            purpose=(
                f"Differential control for {check_id} on "
                f"{urlsplit(probe.target.path).path} parameter {parameter!r}"
            )[:300],
            expected_evidence=["http_exchange"],
            timeout_seconds=15,
            scope_reference=None,
            header_secret_refs=dict(probe.header_secret_refs),
            header_templates=dict(probe.header_templates),
        )
        if intent_violations(rules, intent, now=now):
            continue
        controls.append(intent)
    return controls


def plan_active_probes(
    assessment_id: str,
    rules: EngagementRules,
    candidates: list[ProbeCandidate],
    *,
    now: datetime,
    limit: int | None = None,
    sessions: Mapping[str, tuple[dict[str, str], dict[str, str]]] | None = None,
) -> list[ActionIntent]:
    """Plan deterministic controlled probes from observed inventory only.

    Planning is pure: no DNS, no socket, no clock read. Every generated intent
    is re-validated with the same policy predicates the egress proxy uses.

    ``sessions`` maps an established auth profile id to its
    ``(header_secret_refs, header_templates)`` pair. Observations owned by such
    a profile are replayed under that identity with secret references only;
    observations owned by any other profile are never replayed anonymously.
    """

    profile = rules.scan_profile
    if not profile_at_least(profile, ScanProfile.ACTIVE):
        return []
    if profile is ScanProfile.WEAPONIZED and not rules.allow_weaponized:
        return []
    requested = limit if limit is not None else PROFILE_MAX_PROBES[profile]
    cap = min(requested, PROFILE_MAX_PROBES[profile])
    if cap < 1:
        return []
    if not has_active_check_category(rules.constraints):
        logger.warning(
            "scan profile %s has no allowed category matching its active checks (%s); "
            "no active probes will be planned for %s",
            profile.value,
            ", ".join(sorted(ACTIVE_CHECK_CATEGORIES)),
            assessment_id,
        )
        return []

    # Destructive testing is outside this planner regardless of profile. A
    # caller that sets the flag still only receives controlled probes.
    intents: list[ActionIntent] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for candidate in candidates:
        if len(intents) >= cap:
            break
        auth_profile = "anonymous"
        header_secret_refs: dict[str, str] = {}
        header_templates: dict[str, str] = {}
        if candidate.owning_profile != "anonymous":
            session = (sessions or {}).get(candidate.owning_profile)
            if session is None:
                # Never replay an authenticated observation anonymously; only
                # an established session may carry it forward.
                continue
            header_secret_refs, header_templates = session
            auth_profile = candidate.owning_profile
        method_upper = candidate.method.upper()
        is_body_probe = candidate.location in (ParameterLocation.FORM, ParameterLocation.BODY)
        # Query/path probes stay GET (as before). A POST can change state, so
        # policy requires STATE_CHANGING risk and the state_modification
        # opt-in; body probes therefore only exist on the deepest profile.
        if is_body_probe:
            if method_upper != "POST":
                continue
            if not (
                rules.constraints.state_modification
                and profile_at_least(profile, ScanProfile.WEAPONIZED)
            ):
                continue
            method = "POST"
        elif method_upper != "GET":
            continue
        else:
            method = "GET"
        for check_id in _checks_for(candidate, rules):
            if len(intents) >= cap:
                break
            canary = _canary(check_id, assessment_id, candidate.observed_url, candidate.name)
            path: str | None
            body_values: dict[str, str] = {}
            body_content_type = "application/json"
            if is_body_probe:
                # The form action path carries no canary; the body does.
                path = urlsplit(candidate.observed_url).path or "/"
                body_values = {candidate.name: canary}
                body_content_type = "application/x-www-form-urlencoded"
            elif candidate.location is ParameterLocation.PATH:
                path = _path_with_path_parameter(candidate.observed_url, candidate.name, canary)
            else:
                path = _path_with_parameter(candidate.observed_url, candidate.name, canary)
            if path is None or not path_allowed(rules, path):
                continue
            key = (method, path, check_id, candidate.name, auth_profile)
            if key in seen:
                continue
            seen.add(key)
            scope = [assessment_id, "active", check_id, path, auth_profile]
            if is_body_probe:
                scope.append("body")
                scope.append(candidate.name)
            digest = sha256_hex(canonical_json_bytes(scope))[:20]
            intent = ActionIntent(
                action_id=f"act_{digest}",
                assessment_id=assessment_id,
                task_id=f"tsk_{digest}",
                action_type=ActionType.HTTP_REQUEST,
                target=Target(origin=candidate.origin, path=path, method=method),
                auth_profile=auth_profile,
                # A form submission can create or change data: state-changing.
                risk_level=(RiskLevel.STATE_CHANGING if is_body_probe else _CHECK_RISK[check_id]),
                purpose=(
                    f"Controlled {check_id} probe of parameter {candidate.name!r} "
                    f"on {urlsplit(candidate.observed_url).path} under {auth_profile}"
                )[:300],
                expected_evidence=["http_exchange"],
                timeout_seconds=15,
                scope_reference=None,
                body_values=body_values,
                body_content_type=body_content_type,
                header_secret_refs=dict(header_secret_refs),
                header_templates=dict(header_templates),
            )
            if intent_violations(rules, intent, now=now):
                continue
            intents.append(intent)
    return intents
