"""Deterministic response-analysis tests; no socket, DNS or target source is read."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from evidence.hashing import canonical_json_bytes
from orchestrator.analysis import (
    CHECK_ADMIN_ACCESS,
    CHECK_COOKIE_FLAGS,
    CHECK_CORS_CREDENTIALS,
    CHECK_DEBUG_DISCLOSURE,
    CHECK_DIRECTORY_LISTING,
    CHECK_OBJECT_ACCESS,
    CHECK_OPEN_REDIRECT,
    CHECK_REFLECTED_XSS,
    CHECK_SECURITY_HEADERS,
    CHECK_SQL_ERROR,
    CHECK_VERSION_DISCLOSURE,
    SecurityIssue,
    detect_active_issue,
    detect_admin_access_issues,
    detect_object_access_issues,
    detect_passive_issues,
    issues_to_findings,
)

from contracts.enums import ConfidenceStatus, SeverityRating
from contracts.evidence import EvidenceContext
from contracts.finding import Finding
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


def test_cors_wildcard_with_credentials_is_probable() -> None:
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


def test_a_page_is_reported_once_whatever_its_query_and_each_cookie_separately() -> None:
    base = sample_evidence()

    def issues(url: str, cookies: str) -> list[SecurityIssue]:
        evidence = base.model_copy(
            update={"target": base.target.model_copy(update={"url": url, "method": "GET"})}
        )
        page = _artifact(_url_body("<html></html>"), headers={"set-cookie": cookies})
        return list(detect_passive_issues(evidence, page))

    page = "https://shop.example.test:443/search"
    findings = issues_to_findings(
        [
            *issues(page, "a=1"),
            *issues(f"{page}?q=kx1", "a=2"),
            *issues(f"{page}?q=kx2", "a=3, b=4"),
            *issues("https://shop.example.test:443/", "a=5"),
        ],
        assessment_id="asmt_001",
    )

    assert sorted((item.affected.url, item.title) for item in findings) == [
        ("https://shop.example.test:443/", "Cookie 'a' is missing security attributes"),
        ("https://shop.example.test:443/", "Missing HTTP security headers"),
        (page, "Cookie 'a' is missing security attributes"),
        (page, "Missing HTTP security headers"),
        (f"{page}?q=kx2", "Cookie 'b' is missing security attributes"),
    ]
    assert {item.severity.rating for item in findings} == {SeverityRating.LOW}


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


class _Obj:
    def __init__(
        self,
        object_value: str,
        owning_profile: str | None,
        evidence_ref: str | None = None,
    ) -> None:
        self.object_value = object_value
        self.owning_profile = owning_profile
        self.evidence_ref = evidence_ref


def _viewer_evidence(
    viewer: str,
    suffix: str,
    *,
    url: str | None = None,
    method: str = "GET",
):  # type: ignore[no-untyped-def]
    base = sample_evidence()
    return base.model_copy(
        update={
            "evidence_id": f"ev_{suffix}",
            "context": EvidenceContext(auth_profile=viewer),
            "target": base.target.model_copy(
                update={"url": url or base.target.url, "method": method}
            ),
        }
    )


def test_object_owned_by_another_identity_is_a_probable_access_candidate() -> None:
    owner = _viewer_evidence("user_a", "owner")
    anonymous = _viewer_evidence("anonymous", "anonymous")
    viewer = _viewer_evidence("user_b", "viewer")
    repeated_viewer = _viewer_evidence("user_b", "viewer_repeat")
    responses = {
        owner.evidence_id: _artifact(
            b'{"order":"ord_0001","owner":"alice"}',
            content_type="application/json",
        ),
        anonymous.evidence_id: _artifact(
            b'{"error":"unauthorized"}',
            status=403,
            content_type="application/json",
        ),
        viewer.evidence_id: _artifact(
            b'{"order":"ord_0001","owner":"alice","status":"delivered"}',
            content_type="application/json",
        ),
        repeated_viewer.evidence_id: _artifact(
            b'{"order":"ord_0001","owner":"alice","status":"delivered"}',
            content_type="application/json",
        ),
    }
    issues = detect_object_access_issues(
        [_Obj("ord_0001", "user_a", owner.evidence_id)],
        [owner, anonymous, viewer, repeated_viewer],
        read_response=lambda evidence: responses[evidence.evidence_id],
    )
    assert [issue.check_id for issue in issues] == [CHECK_OBJECT_ACCESS]
    assert issues[0].confidence is ConfidenceStatus.PROBABLE
    assert issues[0].reproducible is True
    assert set(issues[0].evidence_refs) == {
        owner.evidence_id,
        anonymous.evidence_id,
        viewer.evidence_id,
        repeated_viewer.evidence_id,
    }
    assert issues[0].cwe == "CWE-639"
    # An admin may read the orders of others.
    assert not detect_object_access_issues(
        [_Obj("ord_0001", "user_a", owner.evidence_id)],
        [owner, anonymous, viewer, repeated_viewer],
        read_response=lambda evidence: responses[evidence.evidence_id],
        admins=["user_b"],
    )
    # The recorded object value is shown; no credential or session value is.
    assert "ord_0001" in issues[0].title


def test_findings_for_different_viewer_profiles_remain_distinct() -> None:
    owner = _viewer_evidence("user_a", "owner")
    anonymous = _viewer_evidence("anonymous", "anonymous")
    viewers = [
        _viewer_evidence(profile, suffix)
        for profile, suffix in (
            ("user_b", "b1"),
            ("user_b", "b2"),
            ("user_c", "c1"),
            ("user_c", "c2"),
        )
    ]
    responses = {
        evidence.evidence_id: _artifact(
            b'{"order":"ord_0001","status":"dynamic"}',
            content_type="application/json",
        )
        for evidence in [owner, *viewers]
    }
    responses[anonymous.evidence_id] = _artifact(
        b'{"error":"unauthorized"}',
        status=403,
        content_type="application/json",
    )
    issues = detect_object_access_issues(
        [_Obj("ord_0001", "user_a", owner.evidence_id)],
        [owner, anonymous, *viewers],
        read_response=lambda evidence: responses[evidence.evidence_id],
    )

    findings = issues_to_findings(issues, assessment_id="asmt_001")

    assert len(findings) == 2
    assert len({finding.finding_id for finding in findings}) == 2


def test_public_or_non_repeated_access_is_not_reported() -> None:
    owner = _viewer_evidence("user_a", "owner")
    anonymous = _viewer_evidence("anonymous", "anonymous")
    viewer = _viewer_evidence("user_b", "viewer")
    repeated_viewer = _viewer_evidence("user_b", "viewer_repeat")
    object_record = _Obj("ord_0001", "user_a", owner.evidence_id)
    body = _artifact(b'{"order":"ord_0001"}', content_type="application/json")

    public_responses = {
        owner.evidence_id: body,
        anonymous.evidence_id: body,
        viewer.evidence_id: body,
        repeated_viewer.evidence_id: body,
    }
    assert (
        detect_object_access_issues(
            [object_record],
            [owner, anonymous, viewer, repeated_viewer],
            read_response=lambda evidence: public_responses[evidence.evidence_id],
        )
        == []
    )

    private_responses = {
        owner.evidence_id: body,
        anonymous.evidence_id: _artifact(b'{"error":"unauthorized"}', status=403),
        viewer.evidence_id: body,
    }
    assert (
        detect_object_access_issues(
            [object_record],
            [owner, anonymous, viewer],
            read_response=lambda evidence: private_responses[evidence.evidence_id],
        )
        == []
    )


def test_other_identity_must_request_the_owners_exact_get_url() -> None:
    owner = _viewer_evidence("user_a", "owner")
    anonymous = _viewer_evidence("anonymous", "anonymous")
    first = _viewer_evidence("user_b", "viewer", url=f"{owner.target.url}?other=1")
    second = _viewer_evidence("user_b", "viewer_repeat", url=f"{owner.target.url}?other=1")
    body = _artifact(b'{"order":"ord_0001"}', content_type="application/json")
    evidence = [owner, anonymous, first, second]
    assert (
        detect_object_access_issues(
            [_Obj("ord_0001", "user_a", owner.evidence_id)],
            evidence,
            read_response=lambda _evidence: body,
        )
        == []
    )


def test_owners_own_responses_are_not_cross_profile_access() -> None:
    owner = _viewer_evidence("user_a", "owner")
    body = _artifact(b'{"order":"ord_0001"}', content_type="application/json")
    assert (
        detect_object_access_issues(
            [_Obj("ord_0001", "user_a", owner.evidence_id)],
            [owner],
            read_response=lambda _evidence: body,
        )
        == []
    )


def test_generic_short_values_and_error_pages_never_become_candidates() -> None:
    short = _artifact(b'{"id":"1"}', content_type="application/json")
    assert (
        detect_object_access_issues(
            [_Obj("1", "user_a")],
            [_viewer_evidence("user_b", "b")],
            read_response=lambda _evidence: short,
        )
        == []
    )
    error_page = _artifact(b"ord_0001 not found", status=404)
    assert (
        detect_object_access_issues(
            [_Obj("ord_0001", "user_a")],
            [_viewer_evidence("user_b", "b")],
            read_response=lambda _evidence: error_page,
        )
        == []
    )


ADMIN_URL = "https://shop.example.test:443/api/admin/users"
ADMIN_LIST = b'{"users":[{"name":"alice","role":"user"},{"name":"root","role":"admin"}],"id":"r1"}'
REFUSED = _artifact(b'{"error":"no"}', status=403, content_type="application/json")


def _admin_page_findings(
    *,
    visitor: bytes = REFUSED,
    user: bytes = _artifact(ADMIN_LIST, content_type="application/json"),
    admin: bytes = _artifact(ADMIN_LIST, content_type="application/json"),
    url: str = ADMIN_URL,
    viewers: tuple[str, ...] = ("user", "user"),
) -> list[Finding]:
    answers = {"anonymous": visitor, "admin": admin, "user": user}
    issues = detect_admin_access_issues(
        [
            _viewer_evidence(profile, f"{profile}{number}", url=url)
            for number, profile in enumerate(("anonymous", "admin", *viewers))
        ],
        {"user": "user", "admin": "admin"},
        read_response=lambda evidence: answers[evidence.context.auth_profile],
    )
    assert {issue.check_id for issue in issues} <= {CHECK_ADMIN_ACCESS}
    return issues_to_findings(issues, assessment_id="asmt_001")


def test_an_admin_page_that_a_normal_user_can_read_is_reported() -> None:
    [finding] = _admin_page_findings()
    assert finding.classification.cwe == "CWE-285"
    assert finding.severity.rating is SeverityRating.HIGH
    assert finding.confidence.status is ConfidenceStatus.PROBABLE
    assert len(set(finding.proof.evidence_refs)) == 4
    # A login page instead of a 403 is also a refusal, and a changing token is no difference.
    login = _artifact(b"", status=302, content_type="text/html")
    page = b"<h1>All customers</h1>" + b" ".join(b"name%d" % n for n in range(40))
    assert _admin_page_findings(
        visitor=login, admin=_artifact(page + b" t1"), user=_artifact(page + b" t2")
    )


@pytest.mark.parametrize(
    "case",
    [
        {"user": REFUSED},
        {"user": _artifact(b'{"message":"only for admins"}', content_type="application/json")},
        {"visitor": _artifact(ADMIN_LIST, content_type="application/json")},
        {"visitor": _artifact(b"broken", status=503)},
        {"admin": REFUSED},
        {"url": "https://shop.example.test:443/api/badminton"},
        {"viewers": ("user",)},
        {"viewers": ()},
        {
            "admin": _artifact(b"let a = 1", content_type="text/javascript"),
            "user": _artifact(b"let a = 1", content_type="text/javascript"),
        },
    ],
)
def test_a_protected_public_or_unclear_admin_page_is_not_reported(case: dict[str, Any]) -> None:
    assert _admin_page_findings(**case) == []
