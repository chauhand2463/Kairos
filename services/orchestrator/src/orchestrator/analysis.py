"""Deterministic, evidence-backed response analysis.

Every issue produced here is derived from bytes the worker captured through the
scope-aware proxy and whose SHA-256 hashes the caller has already verified.
Nothing in this module opens a socket, resolves DNS, reads a lab filesystem or
trusts a model. A finding is therefore never AI-only, and it is capped at
``PROBABLE`` until an independent differential control exists.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from evidence.hashing import canonical_json_bytes, sha256_hex
from evidence.http_artifact import decode_http_artifact

from contracts.enums import ConfidenceStatus, ParameterLocation, SeverityRating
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
    severity: SeverityRating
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
    severity = (
        SeverityRating.MEDIUM
        if "Content-Security-Policy" in missing
        and any("X-Frame-Options" in item for item in missing)
        else SeverityRating.LOW
    )
    return [
        SecurityIssue(
            check_id=CHECK_SECURITY_HEADERS,
            title="Missing HTTP security headers",
            cwe="CWE-693",
            owasp_category="A05:2021 - Security Misconfiguration",
            severity=severity,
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
                severity=SeverityRating.MEDIUM,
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
            severity=SeverityRating.LOW,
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
                    severity=SeverityRating.MEDIUM,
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
                severity=SeverityRating.MEDIUM,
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
                severity=SeverityRating.HIGH,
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
) -> list[SecurityIssue]:
    """Execute the object-access skill deterministically over stored evidence.

    For every inventory object with a non-anonymous owning profile, a response
    captured under a *different* identity that still contains the object value
    is a cross-identity access candidate (REPLAY_AS + COMPARE semantics). The
    verdict is capped at PROBABLE: confirmation requires the operator's
    explicitly controlled test object, never this heuristic alone.
    """

    issues: list[SecurityIssue] = []
    seen: set[tuple[str, str]] = set()
    for evidence in evidence_items:
        if evidence.artifacts.response_ref is None:
            continue
        viewer = evidence.context.auth_profile
        if not viewer:
            continue
        response = read_response(evidence)
        if response is None:
            continue
        status, _headers, body = decode_http_artifact(response)
        if status is None or not 200 <= status < 300:
            continue
        for obj in objects:
            # Repos return records or dicts depending on the implementation.
            owner = (
                obj.owning_profile if hasattr(obj, "owning_profile") else obj.get("owning_profile")
            )
            value = (
                obj.object_value if hasattr(obj, "object_value") else obj.get("object_value")
            )
            if owner is None or owner == viewer:
                # Anonymous-owned or own-object content is not a violation.
                continue
            value = value or ""
            if len(value) < MIN_OBJECT_VALUE_LENGTH:
                # Too generic to attribute (e.g. "1", "true").
                continue
            if value.encode("utf-8") not in body:
                continue
            key = (evidence.evidence_id, value)
            if key in seen:
                continue
            seen.add(key)
            issues.append(
                SecurityIssue(
                    check_id=CHECK_OBJECT_ACCESS,
                    title=(
                        f"Object {value!r} owned by {owner!r} is readable under "
                        f"identity {viewer!r}"
                    ),
                    cwe="CWE-639",
                    owasp_category="A01:2021 - Broken Access Control",
                    severity=SeverityRating.HIGH,
                    confidence=ConfidenceStatus.PROBABLE,
                    rationale=(
                        f"Response captured under {viewer!r} contains the object value "
                        f"{value!r} recorded as owned by {owner!r}."
                    ),
                    remediation=(
                        "Enforce object-level authorization: reject requests for objects "
                        "the authenticated identity does not own."
                    ),
                    affected_url=evidence.target.url,
                    affected_method=evidence.target.method,
                    evidence_ref=evidence.evidence_id,
                    parameter=None,
                    category="access_control",
                    fingerprint=_fingerprint(
                        CHECK_OBJECT_ACCESS,
                        evidence.target.url,
                        value,
                    ),
                )
            )
    return issues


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
    common = {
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
            severity=SeverityRating.MEDIUM,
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
            severity=SeverityRating.HIGH,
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
            severity=SeverityRating.MEDIUM,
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
) -> str:
    """Stable finding id shared by recording and later confirmation."""

    return (
        "fnd_"
        + sha256_hex(
            canonical_json_bytes(
                [
                    assessment_id,
                    check_id,
                    affected_url,
                    parameter or "",
                ]
            )
        )[:20]
    )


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
        finding_id = finding_id_for(
            assessment_id,
            issue.check_id,
            issue.affected_url,
            issue.parameter,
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
        # One integrity-verified exchange exists (the caller verified it);
        # there is no differential control yet, so the engine caps at PROBABLE.
        confidence = assess_confidence(
            ConfidenceInputs(
                evidence_refs=1,
                evidence_verified=True,
                reproducible=False,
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
                    rating=issue.severity,
                    score=cvss[1] if cvss is not None else None,
                    cvss_version=cvss[0] if cvss is not None else None,
                    rationale=issue.rationale,
                ),
                confidence=FindingConfidence(status=issue.confidence, score=confidence.score),
                affected=FindingAffected(
                    url=issue.affected_url,
                    method=issue.affected_method,
                    parameter=issue.parameter,
                ),
                proof=FindingProof(
                    evidence_refs=[issue.evidence_ref],
                    reproduction_steps=[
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
