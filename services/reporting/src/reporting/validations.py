"""Reconstruct validation records from append-only audit evidence.

The platform does not currently persist ``ValidationResult`` rows. When the
deterministic differential validator confirms a finding it records the
validator id, checks and evidence references in a ``FINDING_CONFIRMED``
audit event. Reports and replay views may show those recorded checks, but any
unrecorded marker/reason detail is stated as reconstructed rather than
invented.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import JsonValue, ValidationError

from contracts.audit import AuditEvent
from contracts.enums import ConfidenceStatus
from contracts.finding import ValidationResult
from contracts.reporting import ReportLimitation


def _is_string_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _parse_confirmation(event: AuditEvent, payload: dict[str, Any]) -> ValidationResult:
    finding_id = payload.get("finding_id")
    validator = payload.get("validator")
    checks = payload.get("checks")
    evidence_refs = payload.get("evidence_refs")
    if not isinstance(finding_id, str) or not finding_id:
        raise ValueError("audit confirmation has no finding_id")
    if not isinstance(validator, str) or not validator:
        raise ValueError("audit confirmation has no validator id")
    if not isinstance(checks, dict) or not checks:
        raise ValueError("audit confirmation has no checks")
    if not all(isinstance(key, str) and isinstance(value, bool) for key, value in checks.items()):
        raise ValueError("audit confirmation checks are not booleans")
    if not _is_string_list(evidence_refs) or not evidence_refs:
        raise ValueError("audit confirmation has no evidence references")
    return ValidationResult(
        candidate_id=finding_id,
        validator=validator,
        checks=dict(sorted(checks.items())),
        markers_matched=[],
        evidence_refs=list(evidence_refs),
        verdict=ConfidenceStatus.CONFIRMED,
        reasons=[
            f"Reconstructed from recorded audit event {event.event_id}; original "
            "marker and reason detail was not persisted."
        ],
    )


def reconstruct_confirmations(
    audit_events: Sequence[AuditEvent],
    *,
    finding_id: str | None = None,
) -> tuple[list[ValidationResult], list[ReportLimitation]]:
    """Return confirmations recorded in audit events plus reconstruction limits."""

    results: list[ValidationResult] = []
    limitations: list[ReportLimitation] = []
    seen: set[tuple[str, str, tuple[tuple[str, bool], ...], tuple[str, ...]]] = set()
    for event in audit_events:
        if event.event_type != "FINDING_CONFIRMED":
            continue
        payload = dict(event.payload)
        recorded_id = payload.get("finding_id")
        if finding_id is not None and recorded_id != finding_id:
            continue
        try:
            result = _parse_confirmation(event, payload)
        except (ValueError, ValidationError):
            label = recorded_id if isinstance(recorded_id, str) else "unidentified finding"
            limitations.append(
                ReportLimitation(
                    code="VALIDATION_RECONSTRUCTION_FAILED",
                    message=(
                        f"Audit event {event.event_id} records FINDING_CONFIRMED for "
                        f"{label} without reconstructable validator checks."
                    ),
                )
            )
            continue
        if finding_id is not None and result.candidate_id != finding_id:
            continue
        key = (
            result.candidate_id,
            result.validator,
            tuple(sorted(result.checks.items())),
            tuple(result.evidence_refs),
        )
        if key in seen:
            continue
        seen.add(key)
        results.append(result)
    return results, limitations


def payload_mentions(payload: dict[str, JsonValue], identifiers: set[str]) -> bool:
    """True when any string value inside a JSON payload names an identifier."""

    stack: list[JsonValue] = [payload]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if value in identifiers:
                return True
        elif isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return False
