"""Deterministic, evidence-backed response analysis.

Every issue produced here is derived from bytes the worker captured through the
scope-aware proxy and whose SHA-256 hashes the caller has already verified.
Nothing in this module opens a socket, resolves DNS, reads a lab filesystem or
trusts a model. A finding is therefore never AI-only, and it is capped at
``PROBABLE`` until an independent differential control exists.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex
from evidence.http_artifact import decode_http_artifact

from contracts.enums import ConfidenceStatus, ParameterLocation
from contracts.evidence import Evidence
from contracts.finding import (
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
)
from correlation import ConfidenceInputs, assess_confidence, classify, compute_cvss

# Checks are stable identifiers: they appear in finding ids, audit events and
# the API, so renaming one is a data migration, not a cosmetic edit.
CHECK_SECURITY_HEADERS = "security_headers"
CHECK_COOKIE_FLAGS = "cookie_flags"
CHECK_VERSION_DISCLOSURE = "version_disclosure"
CHECK_DEBUG_DISCLOSURE = "debug_disclosure"
CHECK_DIRECTORY_LISTING = "directory_listing"
CHECK_CORS_CREDENTIALS = "cors_credentials"
CHECK_REFLECTED_XSS = "reflected_xss"
CHECK_SQL_ERROR = "sql_error"
CHECK_OPEN_REDIRECT = "open_redirect"
# Deterministic executor for the web.authz.object-access skill (REPLAY_AS +
# COMPARE): an object owned by one identity appearing in another identity's
# stored, integrity-verified response.
CHECK_OBJECT_ACCESS = "object_access"
CHECK_ADMIN_ACCESS = "admin_access"
CHECK_SESSION_FIXATION = "session_fixation"

# Object ids shorter than this are too generic to attribute reliably (e.g. "1").
MIN_OBJECT_VALUE_LENGTH = 4

PASSIVE_CHECKS = (
    CHECK_SECURITY_HEADERS,
    CHECK_COOKIE_FLAGS,
    CHECK_VERSION_DISCLOSURE,
    CHECK_DEBUG_DISCLOSURE,
    CHECK_DIRECTORY_LISTING,
    CHECK_CORS_CREDENTIALS,
)
ACTIVE_CHECKS = (CHECK_REFLECTED_XSS, CHECK_SQL_ERROR, CHECK_OPEN_REDIRECT)

MAX_BODY_SCAN_BYTES = 2_000_000
MAX_COOKIES = 32

_SQL_ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "unclosed quotation mark after the character string",
    "syntax error at or near",
    "sqlstate[",
    "ora-00933",
    "ora-01756",
    "microsoft ole db provider for sql server",
    "sqlite error",
    "pg::syntaxerror",
    "quoted string not properly terminated",
)
_DEBUG_SIGNATURES = (
    "traceback (most recent call last)",
    "werkzeug debugger",
    "django debug",
    "stack trace:",
    "at java.lang.",
    "org.springframework.beans",
    "x-debug-token",
)
_COOKIE_RE = re.compile(r"(?i)(?:^|,\s*)(?P<name>[!#$%&'*+\-.^_`|~0-9A-Za-z]+)=(?P<value>[^,]*)")


@dataclass(frozen=True, slots=True)
class SecurityIssue:
    """One deterministic observation and the remediation it implies."""

    check_id: str
    title: str
    cwe: str
    owasp_category: str
    confidence: ConfidenceStatus
    rationale: str
    remediation: str
    affected_url: str
    affected_method: str
    evidence_ref: str
    parameter: str | None = None
    category: str = "configuration"
    fingerprint: str = ""
    # The exact signal that made an active check probable. The differential
    # validator requires it in the test artifact and its absence in the
    # control artifact before it can confirm the finding.
    marker: str | None = None
    evidence_refs: tuple[str, ...] = ()
    reproducible: bool = False
    reproduction_steps: tuple[str, ...] = ()


def _fingerprint(*parts: str) -> str:
    return sha256_hex(canonical_json_bytes(list(parts)))[:16]


def _is_html(headers: dict[str, str], body: bytes) -> bool:
    content_type = headers.get("content-type", "").lower()
    if "html" in content_type:
        return True
    return body.lstrip()[:32].lower().startswith((b"<!doctype html", b"<html"))


def _cookie_segments(set_cookie: str) -> list[str]:
    """Split a joined ``set-cookie`` header without splitting attribute values."""

    segments: list[str] = []
    for match in _COOKIE_RE.finditer(set_cookie):
        start = match.start("name")
        segments.append(set_cookie[start:])
    return segments[:MAX_COOKIES]


def _cookie_name(segment: str) -> str | None:
    match = _COOKIE_RE.search(segment)
    return match.group("name") if match else None


def _passive_security_headers(
    evidence: Evidence, headers: dict[str, str], body: bytes
) -> list[SecurityIssue]:
    if not _is_html(headers, body):
        return []
    csp = headers.get("content-security-policy", "")
    missing: list[str] = []
    if not csp:
        missing.append("Content-Security-Policy")
    if not headers.get("x-content-type-options"):
        missing.append("X-Content-Type-Options")
    if not headers.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        missing.append("X-Frame-Options (or CSP frame-ancestors)")
    if not headers.get("referrer-policy"):
        missing.append("Referrer-Policy")
    if evidence.target.url.startswith("https://") and not headers.get("strict-transport-security"):
        missing.append("Strict-Transport-Security")
    if not headers.get("permissions-policy"):
        missing.append("Permissions-Policy")
    if not missing:
        return []
    return [
        SecurityIssue(
            check_id=CHECK_SECURITY_HEADERS,
            title="Missing HTTP security headers",
            cwe="CWE-693",
            owasp_category="A05:2021 - Security Misconfiguration",
            confidence=ConfidenceStatus.PROBABLE,
            rationale=(
                "The response is missing defensive headers: "
                + ", ".join(missing)
                + ". Missing headers do not prove exploitability on their own, "
                "so this observation stays PROBABLE."
            ),
            remediation=(
                "Send a restrictive Content-Security-Policy, X-Content-Type-Options: nosniff, "
                "a frame-ancestors directive or X-Frame-Options: DENY, a Referrer-Policy and "
                "Permissions-Policy on every HTML response. Add HSTS on HTTPS origins."
            ),
            affected_url=evidence.target.url,
            affected_method=evidence.target.method,
            evidence_ref=evidence.evidence_id,
            fingerprint=_fingerprint(CHECK_SECURITY_HEADERS, evidence.target.url),
        )
    ]


def _passive_cookie_flags(evidence: Evidence, headers: dict[str, str]) -> list[SecurityIssue]:
    issues: list[SecurityIssue] = []
    for segment in _cookie_segments(headers.get("set-cookie", "")):
        name = _cookie_name(segment)
        if not name:
            continue
        lowered = segment.lower()
        missing: list[str] = []
        if "secure" not in lowered:
            missing.append("Secure")
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if not missing:
            continue
        issues.append(
            SecurityIssue(
                check_id=CHECK_COOKIE_FLAGS,
                title=f"Cookie {name!r} is missing security attributes",
                cwe="CWE-614",
                owasp_category="A05:2021 - Security Misconfiguration",
                confidence=ConfidenceStatus.PROBABLE,
                rationale=(
                    f"The Set-Cookie header for {name!r} omits "
                    + ", ".join(missing)
                    + ". The cookie value is never stored or reported."
                ),
                remediation=(
                    "Mark session cookies Secure and HttpOnly and set SameSite=Lax or Strict. "
                    "Use the __Host- prefix for cookies that do not need a Domain attribute."
                ),
                affected_url=evidence.target.url,
                affected_method=evidence.target.method,
                evidence_ref=evidence.evidence_id,
                fingerprint=_fingerprint(CHECK_COOKIE_FLAGS, evidence.target.url, name),
            )
        )
    return issues


def _passive_version_disclosure(evidence: Evidence, headers: dict[str, str]) -> list[SecurityIssue]:
    disclosed: list[str] = []
    for header in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(header, "").strip()
        if value and re.search(r"\d", value):
            disclosed.append(f"{header}: {value}")
    if not disclosed:
        return []
    return [
        SecurityIssue(
            check_id=CHECK_VERSION_DISCLOSURE,
            title="Technology version disclosure",
            cwe="CWE-200",
            owasp_category="A05:2021 - Security Misconfiguration",
            confidence=ConfidenceStatus.PROBABLE,
            rationale=(
                "The response advertises a specific product version ("
                + "; ".join(disclosed)
                + "). This helps an attacker target known defects."
            ),
            remediation=(
                "Suppress or genericise Server and X-Powered-By headers at the reverse proxy."
            ),
            affected_url=evidence.target.url,
            affected_method=evidence.target.method,
            evidence_ref=evidence.evidence_id,
            fingerprint=_fingerprint(CHECK_VERSION_DISCLOSURE, evidence.target.url),
        )
    ]


def _passive_body_checks(
    evidence: Evidence, headers: dict[str, str], body: bytes
) -> list[SecurityIssue]:
    text = body[:MAX_BODY_SCAN_BYTES].decode("utf-8", errors="replace")
    lowered = text.lower()
    issues: list[SecurityIssue] = []

    for signature in _DEBUG_SIGNATURES:
        if signature in lowered:
            issues.append(
                SecurityIssue(
                    check_id=CHECK_DEBUG_DISCLOSURE,
                    title="Debug or stack-trace information disclosed",
                    cwe="CWE-209",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confidence=ConfidenceStatus.PROBABLE,
                    rationale=(
                        "The response body contains a framework debug artefact "
                        f"({signature!r}). The captured bytes are the evidence."
                    ),
                    remediation=(
                        "Disable debug mode and verbose error pages in production; return a "
                        "generic error identifier and log details server-side."
                    ),
                    affected_url=evidence.target.url,
                    affected_method=evidence.target.method,
                    evidence_ref=evidence.evidence_id,
                    fingerprint=_fingerprint(CHECK_DEBUG_DISCLOSURE, evidence.target.url),
                )
            )
            break

    if "<title>index of /" in lowered or "directory listing for" in lowered:
        issues.append(
            SecurityIssue(
                check_id=CHECK_DIRECTORY_LISTING,
                title="Directory listing is enabled",
                cwe="CWE-548",
                owasp_category="A05:2021 - Security Misconfiguration",
                confidence=ConfidenceStatus.PROBABLE,
                rationale="The response body is an automatically generated directory index.",
                remediation="Disable automatic directory indexes on the web server.",
                affected_url=evidence.target.url,
                affected_method=evidence.target.method,
                evidence_ref=evidence.evidence_id,
                fingerprint=_fingerprint(CHECK_DIRECTORY_LISTING, evidence.target.url),
            )
        )

    allow_origin = headers.get("access-control-allow-origin", "").strip()
    allow_credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    if allow_origin == "*" and allow_credentials == "true":
        issues.append(
            SecurityIssue(
                check_id=CHECK_CORS_CREDENTIALS,
                title="CORS allows any origin with credentials",
                cwe="CWE-942",
                owasp_category="A05:2021 - Security Misconfiguration",
                confidence=ConfidenceStatus.PROBABLE,
                rationale=(
                    "Access-Control-Allow-Origin is '*' while "
                    "Access-Control-Allow-Credentials is 'true'. Browsers reject this "
                    "combination, but it signals a broken CORS policy that is likely to be "
                    "relaxed elsewhere; no cross-origin read was attempted."
                ),
                remediation=(
                    "Reflect only explicitly allow-listed origins and never combine a wildcard "
                    "with credentials."
                ),
                affected_url=evidence.target.url,
                affected_method=evidence.target.method,
                evidence_ref=evidence.evidence_id,
                fingerprint=_fingerprint(CHECK_CORS_CREDENTIALS, evidence.target.url),
            )
        )
    return issues


def detect_object_access_issues(
    objects: Sequence[Any],
    evidence_items: Sequence[Evidence],
    *,
    read_response: Callable[[Evidence], bytes | None],
    admins: Collection[str] = (),
) -> list[SecurityIssue]:
    """Execute the object-access skill deterministically over stored evidence.

    A candidate needs a successful owner baseline, an anonymous response that
    does not expose the object, and two successful responses under another
    authenticated profile for the same request. ``admins`` may read what others
    own, so they are never reported as that other profile. The verdict is capped
    at PROBABLE; confirmation remains a separate validation step.
    """

    issues: list[SecurityIssue] = []
    seen_objects: set[tuple[str, str, str, str]] = set()
    evidence_by_id = {item.evidence_id: item for item in evidence_items}
    by_target: dict[tuple[str, str], list[Evidence]] = {}
    for evidence in evidence_items:
        if evidence.artifacts.response_ref is None:
            continue
        target_key = (evidence.target.method.upper(), evidence.target.url)
        by_target.setdefault(target_key, []).append(evidence)

    response_cache: dict[str, tuple[int | None, bytes] | None] = {}

    def response_parts(evidence: Evidence) -> tuple[int | None, bytes] | None:
        if evidence.evidence_id not in response_cache:
            response = read_response(evidence)
            if response is None:
                response_cache[evidence.evidence_id] = None
            else:
                status, _headers, body = decode_http_artifact(response)
                response_cache[evidence.evidence_id] = (status, body)
        return response_cache[evidence.evidence_id]

    for obj in objects:
        # Repositories may return records or dictionaries.
        owner = obj.owning_profile if hasattr(obj, "owning_profile") else obj.get("owning_profile")
        value = obj.object_value if hasattr(obj, "object_value") else obj.get("object_value")
        evidence_ref = obj.evidence_ref if hasattr(obj, "evidence_ref") else obj.get("evidence_ref")
        if not isinstance(owner, str) or owner == "anonymous" or not evidence_ref:
            continue
        if not isinstance(value, str) or len(value) < MIN_OBJECT_VALUE_LENGTH:
            continue

        owner_evidence = evidence_by_id.get(evidence_ref)
        if (
            owner_evidence is None
            or owner_evidence.context.auth_profile != owner
            or owner_evidence.target.method.upper() != "GET"
        ):
            continue
        owner_response = response_parts(owner_evidence)
        if owner_response is None:
            continue
        owner_status, _owner_body = owner_response
        if owner_status is None or not 200 <= owner_status < 300:
            continue

        matching = by_target.get(
            (owner_evidence.target.method.upper(), owner_evidence.target.url), []
        )
        anonymous_responses: list[tuple[Evidence, tuple[int | None, bytes]]] = []
        for item in matching:
            if item.context.auth_profile != "anonymous":
                continue
            parts = response_parts(item)
            if parts is not None:
                anonymous_responses.append((item, parts))
        if not anonymous_responses:
            continue
        if any(
            status is not None and 200 <= status < 300 and _object_visible(value, body)
            for _item, (status, body) in anonymous_responses
        ):
            continue
        if any(
            status is None or not (200 <= status < 300 or status in {401, 403, 404})
            for _item, (status, _body) in anonymous_responses
        ):
            continue

        by_viewer: dict[str, list[Evidence]] = {}
        for evidence in matching:
            viewer = evidence.context.auth_profile
            if viewer in {"anonymous", owner, *admins}:
                continue
            response = response_parts(evidence)
            if response is None:
                continue
            status, body = response
            if status is not None and 200 <= status < 300 and _object_visible(value, body):
                by_viewer.setdefault(viewer, []).append(evidence)

        anonymous_evidence = sorted(
            (item for item, _parts in anonymous_responses),
            key=lambda item: (item.observed_at, item.evidence_id),
        )[0]
        for viewer, responses in sorted(by_viewer.items()):
            repeated = sorted(
                {item.evidence_id: item for item in responses}.values(),
                key=lambda item: (item.observed_at, item.evidence_id),
            )
            if len(repeated) < 2:
                continue
            object_key = (owner_evidence.target.url, value, owner, viewer)
            if object_key in seen_objects:
                continue
            seen_objects.add(object_key)
            first, second = repeated[:2]
            # Report replay treats the first proof reference as the deciding response.
            references = tuple(
                dict.fromkeys(
                    (
                        second.evidence_id,
                        owner_evidence.evidence_id,
                        anonymous_evidence.evidence_id,
                        first.evidence_id,
                    )
                )
            )
            issues.append(
                SecurityIssue(
                    check_id=CHECK_OBJECT_ACCESS,
                    title=(
                        f"Object {value!r} owned by {owner!r} is readable under identity {viewer!r}"
                    ),
                    cwe="CWE-639",
                    owasp_category="A01:2021 - Broken Access Control",
                    confidence=ConfidenceStatus.PROBABLE,
                    rationale=(
                        f"The owner response succeeded, the anonymous response did not expose "
                        f"object {value!r}, and two responses under {viewer!r} did."
                    ),
                    remediation=(
                        "Enforce object-level authorization: reject requests for objects "
                        "the authenticated identity does not own."
                    ),
                    affected_url=owner_evidence.target.url,
                    affected_method=owner_evidence.target.method,
                    evidence_ref=second.evidence_id,
                    category="access_control",
                    fingerprint=_fingerprint(
                        CHECK_OBJECT_ACCESS,
                        owner_evidence.target.url,
                        value,
                        owner,
                        viewer,
                    ),
                    evidence_refs=references,
                    reproducible=True,
                    reproduction_steps=(
                        f"Replay owner evidence {owner_evidence.evidence_id}.",
                        f"Replay anonymous evidence {anonymous_evidence.evidence_id} as the "
                        "negative control.",
                        f"Replay evidence {first.evidence_id} and {second.evidence_id} under "
                        f"identity {viewer!r}; compare the object-specific response.",
                    ),
                )
            )
    return issues


_ADMIN_PATH_RE = re.compile(r"(?<![a-z])(?:super)?admin", re.IGNORECASE)
_WORD_RE = re.compile(rb"\w+")
# What a site answers when it does not let you in; many send you to their login page.
_REFUSED_STATUSES = frozenset({301, 302, 303, 307, 308, 401, 403, 404})


def is_admin_role(role: str) -> bool:
    return "admin" in role.lower()


def is_admin_path(path: str) -> bool:
    # shortcut: only addresses that say "admin", add more words when a real site needs them.
    return _ADMIN_PATH_RE.search(path.partition("?")[0]) is not None


def _same_page(first: bytes, second: bytes) -> bool:
    """Nine of ten words are the same, so a changing date or token does not matter."""

    words, others = (set(_WORD_RE.findall(body[:MAX_BODY_SCAN_BYTES])) for body in (first, second))
    return bool(words) and len(words & others) >= 0.9 * len(words | others)


def detect_admin_access_issues(
    evidence_items: Sequence[Evidence],
    roles: Mapping[str, str],
    *,
    read_response: Callable[[Evidence], bytes | None],
) -> list[SecurityIssue]:
    """Find admin pages that a user who is not an admin can read.

    ``roles`` holds the role the operator declared for each logged-in profile. The site
    must refuse a visitor without a login, and must give the other user what it gives the
    admin, twice. The verdict is capped at PROBABLE, like every check without a control.
    """

    by_url: dict[str, dict[str, list[tuple[Evidence, int, bytes]]]] = {}
    for evidence in sorted(evidence_items, key=lambda item: (item.observed_at, item.evidence_id)):
        url = evidence.target.url
        if evidence.target.method.upper() != "GET" or not is_admin_path(urlsplit(url).path):
            continue
        response = read_response(evidence)
        status, headers, body = (
            (None, {}, b"") if response is None else decode_http_artifact(response)
        )
        if status is None:
            continue
        if 200 <= status < 300 and not re.search("html|json", headers.get("content-type", "")):
            continue  # a script or picture of the admin pages is not an admin page
        viewer = evidence.context.auth_profile
        by_url.setdefault(url, {}).setdefault(viewer, []).append((evidence, status, body))

    issues: list[SecurityIssue] = []
    for url, answers in sorted(by_url.items()):
        refused = answers.get("anonymous", [])
        admin = next(
            (
                (evidence, body)
                for viewer, items in sorted(answers.items())
                if is_admin_role(roles.get(viewer, ""))
                for evidence, status, body in items
                if 200 <= status < 300
            ),
            None,
        )
        if (
            admin is None
            or not refused
            or any(status not in _REFUSED_STATUSES for _evidence, status, _body in refused)
        ):
            continue
        for viewer, items in sorted(answers.items()):
            if viewer not in roles or is_admin_role(roles[viewer]):
                continue
            seen = [
                evidence
                for evidence, status, body in items
                if 200 <= status < 300 and _same_page(admin[1], body)
            ]
            if len(seen) < 2:
                continue
            first, second = seen[:2]
            control = refused[0][0]
            issues.append(
                SecurityIssue(
                    check_id=CHECK_ADMIN_ACCESS,
                    title=f"Admin page is readable by {viewer!r}, whose role is {roles[viewer]!r}",
                    cwe="CWE-285",
                    owasp_category="A01:2021 - Broken Access Control",
                    confidence=ConfidenceStatus.PROBABLE,
                    rationale=(
                        f"The site refused a visitor without a login, but gave {viewer!r} the "
                        "same content as the admin, two times."
                    ),
                    remediation=(
                        "Check the role on the server for every admin page and admin API, and "
                        "answer 403 to everyone else. Hiding the link is not enough."
                    ),
                    affected_url=url,
                    affected_method="GET",
                    # Report replay treats the first proof reference as the deciding response.
                    evidence_ref=second.evidence_id,
                    category="access_control",
                    fingerprint=_fingerprint(CHECK_ADMIN_ACCESS, url, viewer),
                    evidence_refs=(
                        second.evidence_id,
                        admin[0].evidence_id,
                        control.evidence_id,
                        first.evidence_id,
                    ),
                    reproducible=True,
                    reproduction_steps=(
                        f"Replay admin evidence {admin[0].evidence_id}.",
                        f"Replay evidence {control.evidence_id} without a login; it is refused.",
                        f"Replay evidence {first.evidence_id} and {second.evidence_id} as "
                        f"{viewer!r}; compare them with the admin's answer.",
                    ),
                )
            )
    return issues


def session_fixation_issue(
    profile_id: str, login_url: str, evidence_ids: Sequence[str]
) -> SecurityIssue:
    """One PROBABLE session-fixation observation from the worker's login comparison.

    The worker already compared the pre-login and post-login session ids with
    plaintext it never stored; this records that verdict against its evidence.
    """

    refs = tuple(dict.fromkeys(evidence_ids))
    return SecurityIssue(
        check_id=CHECK_SESSION_FIXATION,
        title=f"Session id of {profile_id!r} is not replaced at login",
        cwe="CWE-384",
        owasp_category="A07:2021 - Identification and Authentication Failures",
        confidence=ConfidenceStatus.PROBABLE,
        rationale=(
            "A session cookie set before login was still valid after a successful login: "
            "the pre-login session id was neither replaced nor cleared."
        ),
        remediation=(
            "Issue a fresh session identifier on every login and invalidate any "
            "pre-login session, so a fixed id cannot be reused."
        ),
        affected_url=login_url,
        affected_method="POST",
        evidence_ref=refs[0] if refs else "",
        category="access_control",
        fingerprint=_fingerprint(CHECK_SESSION_FIXATION, profile_id),
        evidence_refs=refs,
        reproducible=True,
        reproduction_steps=(
            "Obtain a session cookie from the pre-login page.",
            "Log in with valid credentials while presenting that cookie.",
            "Observe that the same session id is still accepted afterwards.",
        ),
    )


def _object_visible(value: str, body: bytes) -> bool:
    return value.encode("utf-8") in body


def detect_passive_issues(evidence: Evidence, artifact_bytes: bytes) -> tuple[SecurityIssue, ...]:
    """Return deterministic passive observations for one verified response."""

    status, headers, body = decode_http_artifact(artifact_bytes)
    if status is None or not 200 <= status < 300:
        # Redirect and error pages are not application content; analyzing them
        # fabricates findings (e.g. a 503 from an edge proxy).
        return ()
    issues = [
        *_passive_security_headers(evidence, headers, body),
        *_passive_cookie_flags(evidence, headers),
        *_passive_version_disclosure(evidence, headers),
        *_passive_body_checks(evidence, headers, body),
    ]
    return tuple(issues)


def detect_active_issue(
    evidence: Evidence,
    artifact_bytes: bytes,
    *,
    check_id: str,
    canary: str,
    parameter: str,
    location: ParameterLocation = ParameterLocation.QUERY,
) -> SecurityIssue | None:
    """Return an issue when a controlled probe produced its expected signal."""

    _, headers, body = decode_http_artifact(artifact_bytes)
    text = body[:MAX_BODY_SCAN_BYTES].decode("utf-8", errors="replace")
    common: dict[str, Any] = {
        "affected_url": evidence.target.url,
        "affected_method": evidence.target.method,
        "evidence_ref": evidence.evidence_id,
        "parameter": parameter,
        "category": "injection",
    }

    if check_id == CHECK_REFLECTED_XSS:
        if canary not in text:
            return None
        return SecurityIssue(
            check_id=CHECK_REFLECTED_XSS,
            title="User-controlled value is reflected without encoding",
            cwe="CWE-79",
            owasp_category="A03:2021 - Injection",
            confidence=ConfidenceStatus.PROBABLE,
            rationale=(
                f"The {location.value.lower()} parameter {parameter!r} reflected the "
                "unique control marker verbatim. Browser execution was not attempted, "
                "so this stays PROBABLE."
            ),
            remediation=(
                "Contextually encode reflected values and enforce a strict "
                "Content-Security-Policy. Validate input on the server as defence in depth."
            ),
            fingerprint=_fingerprint(CHECK_REFLECTED_XSS, evidence.target.url, parameter),
            marker=canary,
            **common,
        )

    if check_id == CHECK_SQL_ERROR:
        lowered = text.lower()
        signature = next(
            (item for item in _SQL_ERROR_SIGNATURES if item in lowered),
            None,
        )
        if signature is None:
            return None
        return SecurityIssue(
            check_id=CHECK_SQL_ERROR,
            title="Database error triggered by a controlled quote probe",
            cwe="CWE-89",
            owasp_category="A03:2021 - Injection",
            confidence=ConfidenceStatus.PROBABLE,
            rationale=(
                f"A single quote in parameter {parameter!r} produced a database error "
                "signature. This indicates unchecked interpolation but does not prove "
                "data extraction; no destructive payload was sent."
            ),
            remediation=(
                "Use parameterized queries for every database access and return generic "
                "errors to clients."
            ),
            fingerprint=_fingerprint(CHECK_SQL_ERROR, evidence.target.url, parameter),
            marker=signature,
            **common,
        )

    if check_id == CHECK_OPEN_REDIRECT:
        redirect_location = headers.get("location", "")
        if "kairos.invalid" not in redirect_location:
            return None
        return SecurityIssue(
            check_id=CHECK_OPEN_REDIRECT,
            title="Redirect target is controlled by a request parameter",
            cwe="CWE-601",
            owasp_category="A01:2021 - Broken Access Control",
            confidence=ConfidenceStatus.PROBABLE,
            rationale=(
                f"Parameter {parameter!r} caused a redirect to an external marker host. "
                "The redirect was observed and not followed."
            ),
            remediation=(
                "Resolve redirect targets against an allow-list of local paths and reject "
                "absolute or scheme-relative input."
            ),
            fingerprint=_fingerprint(CHECK_OPEN_REDIRECT, evidence.target.url, parameter),
            marker="kairos.invalid",
            **common,
        )
    return None


def active_marker(check_id: str, canary: str, artifact_bytes: bytes) -> str | None:
    """Return the exact signal an active check matched, or ``None``.

    The differential validator uses this marker against both the test and the
    control response. It is derived from captured bytes, never from intent
    metadata.
    """

    _, headers, body = decode_http_artifact(artifact_bytes)
    text = body[:MAX_BODY_SCAN_BYTES].decode("utf-8", errors="replace")
    if check_id == CHECK_REFLECTED_XSS:
        return canary if canary in text else None
    if check_id == CHECK_SQL_ERROR:
        lowered = text.lower()
        return next((item for item in _SQL_ERROR_SIGNATURES if item in lowered), None)
    if check_id == CHECK_OPEN_REDIRECT:
        return "kairos.invalid" if "kairos.invalid" in headers.get("location", "").lower() else None
    return None


def finding_id_for(
    assessment_id: str,
    check_id: str,
    affected_url: str,
    parameter: str | None,
    *,
    discriminator: str = "",
) -> str:
    """Stable finding id shared by recording and later confirmation."""

    identity = [assessment_id, check_id, affected_url, parameter or ""]
    if discriminator:
        identity.append(discriminator)
    return "fnd_" + sha256_hex(canonical_json_bytes(identity))[:20]


def issues_to_findings(
    issues: tuple[SecurityIssue, ...] | list[SecurityIssue],
    *,
    assessment_id: str,
    scope_certainty: float = 1.0,
) -> list[Finding]:
    """Convert deterministic observations into cap-respecting Finding contracts.

    Classification, CVSS and the confidence score come from the maintained
    correlation tables and engine — never from the model. Callers must only
    pass issues whose evidence they integrity-verified before calling.
    """

    findings: list[Finding] = []
    seen: set[str] = set()
    for issue in issues:
        affected_url, discriminator = issue.affected_url, ""
        if issue.check_id in PASSIVE_CHECKS:
            # Same page, same observation: one finding, whatever values the query carried.
            affected_url, discriminator = affected_url.partition("?")[0], issue.rationale
        elif issue.check_id in (CHECK_OBJECT_ACCESS, CHECK_ADMIN_ACCESS, CHECK_SESSION_FIXATION):
            discriminator = issue.fingerprint
        finding_id = finding_id_for(
            assessment_id,
            issue.check_id,
            affected_url,
            issue.parameter,
            discriminator=discriminator,
        )
        if finding_id in seen:
            continue
        seen.add(finding_id)
        if issue.confidence is ConfidenceStatus.CONFIRMED:
            # Defensive: this module has no independent control, so it must
            # never mint a CONFIRMED finding even if a caller asks it to.
            raise ValueError("deterministic analysis cannot mint CONFIRMED findings")
        entry = classify(issue.check_id)
        cvss = compute_cvss(issue.check_id)
        if cvss is None:
            raise ValueError(f"check {issue.check_id!r} has no CVSS vector")
        cvss_version, score, rating = cvss
        evidence_refs = list(issue.evidence_refs) or [issue.evidence_ref]
        confidence = assess_confidence(
            ConfidenceInputs(
                evidence_refs=len(evidence_refs),
                evidence_verified=True,
                reproducible=issue.reproducible,
                differential_proven=False,
                scope_certainty=scope_certainty,
            )
        )
        findings.append(
            Finding(
                finding_id=finding_id,
                assessment_id=assessment_id,
                title=issue.title,
                classification=FindingClassification(
                    cwe=entry.cwe if entry is not None else issue.cwe,
                    owasp_category=(
                        entry.owasp_category if entry is not None else issue.owasp_category
                    ),
                ),
                severity=FindingSeverity(
                    rating=rating,
                    score=score,
                    cvss_version=cvss_version,
                    rationale=issue.rationale,
                ),
                confidence=FindingConfidence(status=issue.confidence, score=confidence.score),
                affected=FindingAffected(
                    url=issue.affected_url,
                    method=issue.affected_method,
                    parameter=issue.parameter,
                ),
                proof=FindingProof(
                    evidence_refs=evidence_refs,
                    reproduction_steps=list(issue.reproduction_steps)
                    or [
                        f"Replay the stored {issue.affected_method} request for "
                        f"{issue.affected_url} through the scope-aware proxy.",
                        f"Re-verify the captured response hash for evidence {issue.evidence_ref}.",
                    ],
                    verified=False,
                ),
                remediation=FindingRemediation(summary=issue.remediation),
            )
        )
    return findings
