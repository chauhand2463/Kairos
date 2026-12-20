"""Deterministic response-analysis tests; no socket, DNS or target source is read."""

from __future__ import annotations

import base64
import json

from evidence.hashing import canonical_json_bytes
from orchestrator.analysis import (
    CHECK_COOKIE_FLAGS,
    CHECK_CORS_CREDENTIALS,
    CHECK_DEBUG_DISCLOSURE,
    CHECK_DIRECTORY_LISTING,
    CHECK_OPEN_REDIRECT,
    CHECK_REFLECTED_XSS,
    CHECK_SECURITY_HEADERS,
    CHECK_SQL_ERROR,
    CHECK_VERSION_DISCLOSURE,
    detect_active_issue,
    detect_passive_issues,
    issues_to_findings,
)

from contracts.enums import ConfidenceStatus, SeverityRating
from tests.fixtures.samples import sample_evidence


def _artifact(
    body: bytes,
    *,
    headers: dict[str, str] | None = None,
    status: int = 200,
    content_type: str = "text/html; charset=utf-8",
) -> bytes:
    """Build the exact nested envelope the egress proxy stores as evidence."""

    merged = dict(headers or {})
    inner = canonical_json_bytes(
        {
            "status": status,
            "headers": merged
            if "content-type" in {key.lower() for key in merged}
            else {"content-type": content_type, **merged},
            "body_b64": base64.b64encode(body).decode("ascii"),
        }
    )
    return canonical_json_bytes({"bytes": inner.decode("utf-8")})


def _checks(artifact: bytes) -> set[str]:
    return {issue.check_id for issue in detect_passive_issues(sample_evidence(), artifact)}


def _url_body(text: str) -> bytes:
    # Canonical evidence bytes are the only thing this parser reads.
    return text.encode("utf-8")


def test_missing_security_headers_are_reported_as_probable() -> None:
    issues = detect_passive_issues(
        sample_evidence(),
        _artifact(_url_body("<html><body>ok</body></html>")),
    )
    assert [issue.check_id for issue in issues] == [CHECK_SECURITY_HEADERS]
    issue = issues[0]
    assert issue.confidence is ConfidenceStatus.PROBABLE
    assert issue.severity in (SeverityRating.LOW, SeverityRating.MEDIUM)
    assert "Content-Security-Policy" in issue.rationale


def test_complete_security_headers_do_not_produce_a_finding() -> None:
    headers = {
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "strict-transport-security": "max-age=63072000",
        "permissions-policy": "geolocation=()",
    }
    assert CHECK_SECURITY_HEADERS not in _checks(
        _artifact(_url_body("<html></html>"), headers=headers)
    )


def test_cookie_flags_are_reported_without_exposing_the_value() -> None:
    issues = detect_passive_issues(
        sample_evidence(),
        _artifact(
            _url_body("<html></html>"),
            headers={"set-cookie": "session=super-secret-value; Path=/"},
        ),
    )
    cookie = next(issue for issue in issues if issue.check_id == CHECK_COOKIE_FLAGS)
    assert cookie.severity is SeverityRating.MEDIUM
    assert "super-secret-value" not in cookie.rationale
    assert "Secure" in cookie.rationale
    assert "HttpOnly" in cookie.rationale


def test_version_disclosure_requires_a_numeric_version() -> None:
    artifact = _artifact(
        _url_body("<html></html>"),
        headers={"set-cookie": "a=b; Secure; HttpOnly; SameSite=Lax"},
    )
    assert CHECK_VERSION_DISCLOSURE not in _checks(artifact)
    disclosed = _artifact(
        _url_body("<html></html>"),
        headers={
            "set-cookie": "a=b; Secure; HttpOnly; SameSite=Lax",
            "server": "nginx/1.25.3",
        },
    )
    assert CHECK_VERSION_DISCLOSURE in _checks(disclosed)


def test_debug_and_directory_listing_signatures_are_detected() -> None:
    debug = _artifact(
        _url_body("Traceback (most recent call last): boom"),
        headers={"set-cookie": "a=b; Secure; HttpOnly; SameSite=Lax"},
    )
    assert CHECK_DEBUG_DISCLOSURE in _checks(debug)
    listing = _artifact(
        _url_body("<title>Index of /backup</title>"),
        headers={"set-cookie": "a=b; Secure; HttpOnly; SameSite=Lax"},
    )
    assert CHECK_DIRECTORY_LISTING in _checks(listing)


def test_cors_wildcard_with_credentials_is_high() -> None:
    issues = detect_passive_issues(
        sample_evidence(),
        _artifact(
            _url_body("<html></html>"),
            headers={
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
            },
        ),
    )
    cors = next(issue for issue in issues if issue.check_id == CHECK_CORS_CREDENTIALS)
    assert cors.severity is SeverityRating.HIGH
    assert cors.confidence is ConfidenceStatus.PROBABLE


def test_reflected_xss_requires_the_unique_canary() -> None:
    canary = "<kx0123456789abcdef>"
    artifact = _artifact(_url_body(f"<html><p>{canary}</p></html>"))
    issue = detect_active_issue(
        sample_evidence(),
        artifact,
        check_id=CHECK_REFLECTED_XSS,
        canary=canary,
        parameter="q",
    )
    assert issue is not None
    assert issue.check_id == CHECK_REFLECTED_XSS
    assert issue.parameter == "q"
    assert issue.confidence is ConfidenceStatus.PROBABLE

    absent = _artifact(_url_body("<html><p>escaped &lt;kx&gt;</p></html>"))
    assert (
        detect_active_issue(
            sample_evidence(),
            absent,
            check_id=CHECK_REFLECTED_XSS,
            canary=canary,
            parameter="q",
        )
        is None
    )


def test_sql_error_signature_is_detected() -> None:
    artifact = _artifact(
        _url_body("You have an error in your SQL syntax; check the manual"),
        headers={"content-type": "application/json"},
    )
    issue = detect_active_issue(
        sample_evidence(),
        artifact,
        check_id=CHECK_SQL_ERROR,
        canary="kx0123456789abcdef'",
        parameter="id",
    )
    assert issue is not None
    assert issue.severity is SeverityRating.HIGH
    assert issue.cwe == "CWE-89"


def test_open_redirect_is_detected_from_the_location_header() -> None:
    artifact = _artifact(
        _url_body(""),
        status=302,
        headers={"location": "https://kairos.invalid/kx0123456789abcdef"},
    )
    issue = detect_active_issue(
        sample_evidence(),
        artifact,
        check_id=CHECK_OPEN_REDIRECT,
        canary="https://kairos.invalid/kx0123456789abcdef",
        parameter="next",
    )
    assert issue is not None
    assert issue.cwe == "CWE-601"


def test_findings_are_evidence_linked_and_never_confirmed() -> None:
    issues = detect_passive_issues(sample_evidence(), _artifact(_url_body("<html></html>")))
    findings = issues_to_findings(issues, assessment_id="asmt_001")

    assert findings
    for finding in findings:
        assert finding.confidence.status is not ConfidenceStatus.CONFIRMED
        assert finding.proof.verified is False
        assert finding.proof.evidence_refs == ["ev_001"]
        assert finding.affected.url == "https://shop.example.test:443/api/orders/ord_001"


def test_plain_json_artifact_is_not_treated_as_html() -> None:
    artifact = _artifact(
        _url_body('{"ok": true}'),
        headers={"content-type": "application/json"},
    )
    assert CHECK_SECURITY_HEADERS not in _checks(artifact)


def test_non_2xx_pages_are_not_analyzed_as_application_content() -> None:
    for status in (301, 404, 503):
        artifact = _artifact(_url_body("<html><body>error</body></html>"), status=status)
        assert _checks(artifact) == set()


def test_artifact_accepts_plain_body_bytes_for_direct_parsing() -> None:
    issues = detect_passive_issues(
        sample_evidence(), json.dumps({"status": 200, "headers": {}, "body_b64": ""}).encode()
    )
    # An empty body is not HTML, so no header finding is fabricated.
    assert issues == ()
