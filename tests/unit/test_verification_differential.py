"""Differential confirmation tests. In-memory only; no target or network I/O."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import pytest
from evidence.hashing import build_integrity

from contracts.enums import ConfidenceStatus, EvidenceType
from contracts.evidence import (
    Evidence,
    EvidenceArtifacts,
    EvidenceContext,
    EvidenceTarget,
)
from contracts.finding import DifferentialControl
from verification import DifferentialArtifacts, validate_differential

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
ASSESSMENT_ID = "asmt_001"
MARKER = "<kx0123456789abcdef>"
TEST_URL = f"https://shop.example.test:443/search?q={MARKER}"
CONTROL_URL = "https://shop.example.test:443/search?q=%3Cctl0123456789abcdef%3E"


def _artifact(
    body: bytes,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> bytes:
    inner = json.dumps(
        {
            "status": status,
            "headers": headers or {"content-type": "text/html; charset=utf-8"},
            "body_b64": base64.b64encode(body).decode("ascii"),
        },
        sort_keys=True,
    )
    return json.dumps({"bytes": inner}, sort_keys=True).encode("utf-8")


def _evidence(evidence_id: str, url: str, request: bytes, response: bytes) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        assessment_id=ASSESSMENT_ID,
        task_id="task_001",
        type=EvidenceType.HTTP_EXCHANGE,
        target=EvidenceTarget(url=url, method="GET"),
        context=EvidenceContext(auth_profile="anonymous"),
        artifacts=EvidenceArtifacts(
            request_ref=f"object://assessments/{ASSESSMENT_ID}/requests/{evidence_id}",
            response_ref=f"object://assessments/{ASSESSMENT_ID}/responses/{evidence_id}",
        ),
        integrity=build_integrity(request, response),
        observed_at=NOW,
    )


def _control(test_ref: str = "ev_test", control_ref: str = "ev_control") -> DifferentialControl:
    return DifferentialControl(
        candidate_id="fnd_001",
        assessment_id=ASSESSMENT_ID,
        check_id="reflected_xss",
        test_evidence_ref=test_ref,
        control_evidence_ref=control_ref,
        marker=MARKER,
        parameter="q",
    )


def _pair(
    *,
    test_body: bytes = f"<html>results for {MARKER}</html>".encode(),
    control_body: bytes = b"<html>no results</html>",
    test_headers: dict[str, str] | None = None,
    control_headers: dict[str, str] | None = None,
) -> tuple[Evidence, Evidence, DifferentialArtifacts]:
    test_request = f"GET /search?q={MARKER} HTTP/1.1".encode()
    control_request = b"GET /search?q=%3Cctl0123456789abcdef%3E HTTP/1.1"
    test_response = _artifact(test_body, headers=test_headers)
    control_response = _artifact(control_body, headers=control_headers)
    return (
        _evidence("ev_test", TEST_URL, test_request, test_response),
        _evidence("ev_control", CONTROL_URL, control_request, control_response),
        DifferentialArtifacts(
            test_request=test_request,
            test_response=test_response,
            control_request=control_request,
            control_response=control_response,
        ),
    )


def test_signal_only_in_test_exchange_confirms() -> None:
    test, control, artifacts = _pair()

    result = validate_differential(_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.CONFIRMED
    assert result.evidence_refs == ["ev_test", "ev_control"]
    assert result.checks["marker_in_test"] is True
    assert result.checks["marker_absent_from_control"] is True
    assert result.checks["only_probe_parameter_differs"] is True
    assert result.checks["test_integrity"] is True
    assert result.checks["control_integrity"] is True


def test_marker_in_both_exchanges_stays_probable() -> None:
    test, control, artifacts = _pair(
        control_body=f"<html>cached {MARKER}</html>".encode(),
    )

    result = validate_differential(_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.PROBABLE
    assert result.checks["marker_absent_from_control"] is False
    assert any("control response" in reason for reason in result.reasons)


def test_tampered_test_bytes_are_inconclusive() -> None:
    test, control, artifacts = _pair()
    tampered = DifferentialArtifacts(
        test_request=artifacts.test_request,
        test_response=artifacts.test_response + b" ",
        control_request=artifacts.control_request,
        control_response=artifacts.control_response,
    )

    result = validate_differential(_control(), test, control, tampered)

    assert result.verdict is ConfidenceStatus.INCONCLUSIVE
    assert result.evidence_refs == []
    assert result.checks["test_integrity"] is False


def test_reference_mismatch_is_inconclusive() -> None:
    test, control, artifacts = _pair()

    result = validate_differential(_control(test_ref="ev_other"), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.INCONCLUSIVE
    assert result.checks["references_match"] is False


def test_different_endpoints_are_inconclusive() -> None:
    test, control, artifacts = _pair()
    control = control.model_copy(
        update={
            "target": EvidenceTarget(
                url="https://shop.example.test:443/other?q=%3Cctl%3E",
                method="GET",
            )
        }
    )

    result = validate_differential(_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.INCONCLUSIVE
    assert result.checks["same_endpoint"] is False


def test_extra_differing_parameter_is_inconclusive() -> None:
    test, control, artifacts = _pair()
    test = test.model_copy(
        update={
            "target": EvidenceTarget(
                url=f"https://shop.example.test:443/search?q={MARKER}&page=2",
                method="GET",
            )
        }
    )

    result = validate_differential(_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.INCONCLUSIVE
    assert result.checks["only_probe_parameter_differs"] is False


def test_open_redirect_marker_in_location_header_confirms() -> None:
    test, control, artifacts = _pair(
        test_body=b"<html>moved</html>",
        test_headers={"location": "https://kairos.invalid/redirect", "content-type": "text/html"},
    )
    control_model = _control().model_copy(update={"marker": "kairos.invalid"})

    result = validate_differential(control_model, test, control, artifacts)

    assert result.verdict is ConfidenceStatus.CONFIRMED
    assert result.checks["marker_in_test"] is True


def test_identical_responses_are_not_confirmed() -> None:
    test, control, artifacts = _pair(
        test_body=b"<html>same</html>",
        control_body=b"<html>same</html>",
    )

    result = validate_differential(_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.PROBABLE
    assert result.checks["responses_differ"] is False


def _path_pair() -> tuple[Evidence, Evidence, DifferentialArtifacts]:
    """A path-segment probe pair: the canary replaces one concrete segment."""

    test_url = f"https://shop.example.test:443/api/product/{MARKER}"
    control_url = "https://shop.example.test:443/api/product/%3Cctl0123456789abcdef%3E"
    test_request = f"GET /api/product/{MARKER} HTTP/1.1".encode()
    control_request = b"GET /api/product/%3Cctl0123456789abcdef%3E HTTP/1.1"
    test_response = _artifact(f"<html>product {MARKER}</html>".encode())
    control_response = _artifact(b"<html>product not found</html>")
    return (
        _evidence("ev_test", test_url, test_request, test_response),
        _evidence("ev_control", control_url, control_request, control_response),
        DifferentialArtifacts(
            test_request=test_request,
            test_response=test_response,
            control_request=control_request,
            control_response=control_response,
        ),
    )


def _path_control() -> DifferentialControl:
    return _control().model_copy(update={"parameter": "path[3]"})


def test_path_segment_probe_with_only_the_slot_differing_confirms() -> None:
    test, control, artifacts = _path_pair()

    result = validate_differential(_path_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.CONFIRMED
    assert result.checks["same_endpoint"] is True
    assert result.checks["only_probe_parameter_differs"] is True
    assert result.checks["marker_in_test"] is True
    assert result.checks["marker_absent_from_control"] is True


def test_path_probe_differing_outside_the_slot_is_inconclusive() -> None:
    test, control, artifacts = _path_pair()
    control = control.model_copy(
        update={
            "target": EvidenceTarget(
                url="https://shop.example.test:443/api/account/%3Cctl0123456789abcdef%3E",
                method="GET",
            )
        }
    )

    result = validate_differential(_path_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.INCONCLUSIVE
    assert result.checks["same_endpoint"] is False


def test_path_probe_with_an_extra_query_change_is_inconclusive() -> None:
    test, control, artifacts = _path_pair()
    test = test.model_copy(
        update={
            "target": EvidenceTarget(
                url=f"https://shop.example.test:443/product/{MARKER}?page=2",
                method="GET",
            )
        }
    )

    result = validate_differential(_path_control(), test, control, artifacts)

    assert result.verdict is ConfidenceStatus.INCONCLUSIVE
    assert result.checks["only_probe_parameter_differs"] is False


@pytest.mark.parametrize(
    ("control_body", "verdict"),
    [
        (b"a" * 2_000_001 + MARKER.encode(), ConfidenceStatus.PROBABLE),
        (MARKER.encode() + b"a" * 7_000_000, ConfidenceStatus.INCONCLUSIVE),
    ],
)
def test_a_big_control_page_never_confirms(control_body: bytes, verdict: ConfidenceStatus) -> None:
    test, control, artifacts = _pair(control_body=control_body)

    assert validate_differential(_control(), test, control, artifacts).verdict is verdict
