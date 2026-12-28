"""Independent differential validation for active findings.

The deterministic analyzer can only say ``PROBABLE``: a reflection, SQL error or
external redirect may be caused by the request, by a cached page or by an
unrelated state change. This module compares a test exchange with a paired
control exchange that differs only in the probed parameter value.

It never performs target I/O. It re-reads both artifacts, re-hashes them and
requires the exact signal marker in the test response and its absence in the
control response before returning ``CONFIRMED``. A caller cannot supply a
boolean verdict; only the checks below can.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from evidence.hashing import verify_integrity
from evidence.http_artifact import decode_http_artifact

from contracts.enums import ConfidenceStatus, EvidenceType
from contracts.evidence import Evidence
from contracts.finding import DifferentialControl, ValidationResult

DEFAULT_DIFFERENTIAL_VALIDATOR_ID = "differential-control@0.1.0"


@dataclass(frozen=True, slots=True)
class DifferentialArtifacts:
    """The already-read bytes for a test/control pair."""

    test_request: bytes
    test_response: bytes
    control_request: bytes
    control_response: bytes


def validate_differential(
    control: DifferentialControl,
    test_evidence: Evidence,
    control_evidence: Evidence,
    artifacts: DifferentialArtifacts,
    *,
    validator_id: str = DEFAULT_DIFFERENTIAL_VALIDATOR_ID,
) -> ValidationResult:
    """Return ``CONFIRMED`` only for a reproducible test/control difference."""

    checks: dict[str, bool] = {}
    reasons: list[str] = []
    markers: list[str] = []

    checks["references_match"] = (
        control.test_evidence_ref == test_evidence.evidence_id
        and control.control_evidence_ref == control_evidence.evidence_id
    )
    if not checks["references_match"]:
        reasons.append("differential control references do not match the supplied evidence")

    checks["assessment_scope"] = (
        test_evidence.assessment_id == control.assessment_id
        and control_evidence.assessment_id == control.assessment_id
    )
    checks["supported_type"] = (
        test_evidence.type is EvidenceType.HTTP_EXCHANGE
        and control_evidence.type is EvidenceType.HTTP_EXCHANGE
    )
    if not checks["assessment_scope"]:
        reasons.append("both exchanges must belong to the same assessment")
    if not checks["supported_type"]:
        reasons.append("differential validation requires HTTP_EXCHANGE evidence")

    test_integrity = verify_integrity(
        test_evidence.integrity,
        artifacts.test_request,
        artifacts.test_response,
    )
    control_integrity = verify_integrity(
        control_evidence.integrity,
        artifacts.control_request,
        artifacts.control_response,
    )
    checks["test_integrity"] = test_integrity
    checks["control_integrity"] = control_integrity
    if not test_integrity:
        reasons.append("test evidence bytes do not match the stored hashes")
    if not control_integrity:
        reasons.append("control evidence bytes do not match the stored hashes")

    checks["same_endpoint"] = _same_endpoint(test_evidence, control_evidence, control)
    if not checks["same_endpoint"]:
        reasons.append("test and control exchanges are not for the same endpoint")
    checks["only_probe_parameter_differs"] = _only_probe_parameter_differs(
        test_evidence, control_evidence, control
    )
    if not checks["only_probe_parameter_differs"]:
        reasons.append("test and control requests differ in more than the probed parameter")

    test_status, test_headers, test_body = decode_http_artifact(artifacts.test_response)
    control_status, control_headers, control_body = decode_http_artifact(artifacts.control_response)
    # An answer that is too big to read may hold the marker, so it proves nothing.
    checks["responses_readable"] = test_status is not None and control_status is not None
    if not checks["responses_readable"]:
        reasons.append("a response is too large or damaged, so it could not be compared")
    marker = control.marker.casefold()
    test_haystack = _haystack(test_headers, test_body)
    control_haystack = _haystack(control_headers, control_body)
    checks["marker_in_test"] = marker in test_haystack
    checks["marker_absent_from_control"] = marker not in control_haystack
    checks["responses_differ"] = test_body != control_body or test_headers != control_headers
    if not checks["marker_in_test"]:
        reasons.append("the signal marker is not present in the test response")
    if not checks["marker_absent_from_control"]:
        reasons.append("the signal marker also appears in the control response")
    if not checks["responses_differ"]:
        reasons.append("test and control responses are byte-identical")
    else:
        markers.append(f"marker:{control.marker}")

    scope_ok = all(
        checks[key]
        for key in (
            "references_match",
            "assessment_scope",
            "supported_type",
            "test_integrity",
            "control_integrity",
            "same_endpoint",
            "only_probe_parameter_differs",
            "responses_readable",
        )
    )
    differential_ok = all(
        checks[key] for key in ("marker_in_test", "marker_absent_from_control", "responses_differ")
    )
    if not scope_ok:
        verdict = ConfidenceStatus.INCONCLUSIVE
    elif differential_ok:
        verdict = ConfidenceStatus.CONFIRMED
        reasons.append("the signal appears only in the test exchange, not in the control")
    else:
        verdict = ConfidenceStatus.PROBABLE
        reasons.append("evidence is reproducible but the differential signal is not proven")

    return ValidationResult(
        candidate_id=control.candidate_id,
        validator=validator_id,
        checks=checks,
        markers_matched=markers,
        evidence_refs=(
            [test_evidence.evidence_id, control_evidence.evidence_id]
            if test_integrity and control_integrity
            else []
        ),
        verdict=verdict,
        reasons=reasons,
    )


_PATH_SLOT_RE = re.compile(r"^path\[(\d+)\]$")


def _differing_segments(test_path: str, control_path: str) -> list[int] | None:
    """Return the indexes of differing path segments, or None on shape mismatch."""

    test_segments = test_path.split("/")
    control_segments = control_path.split("/")
    if len(test_segments) != len(control_segments):
        return None
    return [
        index
        for index, (a, b) in enumerate(zip(test_segments, control_segments, strict=True))
        if a != b
    ]


def _same_endpoint(
    test_evidence: Evidence, control_evidence: Evidence, control: DifferentialControl
) -> bool:
    test = urlsplit(test_evidence.target.url)
    control_url = urlsplit(control_evidence.target.url)
    if (
        test.scheme.lower() != control_url.scheme.lower()
        or test.netloc.lower() != control_url.netloc.lower()
        or test_evidence.target.method.upper() != control_evidence.target.method.upper()
    ):
        return False
    if test.path == control_url.path:
        return True
    # A path-segment probe (parameter ``path[i]``) may differ from its control
    # only in the probed slot; every other pair must share an identical path.
    slot = _PATH_SLOT_RE.fullmatch(control.parameter or "")
    if slot is None:
        return False
    differing = _differing_segments(test.path, control_url.path)
    return differing is not None and differing == [int(slot.group(1))]


def _only_probe_parameter_differs(
    test_evidence: Evidence,
    control_evidence: Evidence,
    control: DifferentialControl,
) -> bool:
    parameter = control.parameter
    if parameter is None:
        return False
    test_url = urlsplit(test_evidence.target.url)
    control_url = urlsplit(control_evidence.target.url)
    test_pairs = parse_qsl(test_url.query, keep_blank_values=True)
    control_pairs = parse_qsl(control_url.query, keep_blank_values=True)
    test_values = dict(test_pairs)
    control_values = dict(control_pairs)
    if parameter in test_values:
        # Query probe: identical path and keys, one differing value.
        test_keys = [name for name, _ in test_pairs]
        control_keys = [name for name, _ in control_pairs]
        if test_url.path != control_url.path or test_keys != control_keys:
            return False
        if test_values.get(parameter) == control_values.get(parameter):
            return False
        return all(
            test_values[name] == control_values[name] for name in test_keys if name != parameter
        )
    # Path probe: the parameter names the positional slot (``path[i]``). The
    # query must be identical and the only differing segment the probed slot;
    # the marker gates run against the responses and attribute the signal.
    slot = _PATH_SLOT_RE.fullmatch(parameter)
    if slot is None:
        return False
    if test_pairs != control_pairs:
        return False
    differing = _differing_segments(test_url.path, control_url.path)
    return differing is not None and differing == [int(slot.group(1))]


def _haystack(headers: dict[str, str], body: bytes) -> str:
    text = body.decode("utf-8", errors="replace")
    header_text = "\n".join(f"{key}: {value}" for key, value in sorted(headers.items()))
    return f"{header_text}\n{text}".casefold()
