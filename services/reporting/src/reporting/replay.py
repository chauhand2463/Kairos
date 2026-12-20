"""Finding replay reconstruction from stored records only.

The replay never claims an agent, model, marker or reason that was not
recorded. Missing provenance is stated in ``limitations``; confidence is
represented by the finding status, recorded validation checks and evidence.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

from contracts.assessment import Assessment
from contracts.audit import AuditEvent
from contracts.enums import AgentRole, ConfidenceStatus
from contracts.evidence import Evidence
from contracts.finding import Finding, Hypothesis, ValidationResult
from contracts.reporting import (
    FindingReplay,
    ReplayEvidence,
    ReplaySupportingFile,
    ReportLimitation,
)
from contracts.task import Task
from reporting.hashing import sha256_hex, verify_integrity
from reporting.redaction import safe_preview
from reporting.sanitize import (
    sanitize_audit_event,
    sanitize_evidence,
    sanitize_finding,
    sanitize_hypothesis,
    sanitize_limitation,
    sanitize_task,
    sanitize_validation,
)
from reporting.validations import payload_mentions, reconstruct_confirmations


def _deduplicate(limitations: Sequence[ReportLimitation]) -> list[ReportLimitation]:
    seen: set[tuple[str, str | None, str]] = set()
    unique: list[ReportLimitation] = []
    for limitation in limitations:
        key = (limitation.code, limitation.task_id, limitation.message)
        if key in seen:
            continue
        seen.add(key)
        unique.append(limitation)
    return sorted(unique, key=lambda item: (item.code, item.task_id or "", item.message))


def _split_skill_ref(value: str) -> tuple[str, str] | None:
    if "@" not in value:
        return None
    skill_id, _, version = value.rpartition("@")
    if not skill_id or not version:
        return None
    return skill_id, version


def build_finding_replay(
    *,
    finding: Finding,
    assessment: Assessment,
    generated_at: datetime,
    tasks: Sequence[Task],
    hypotheses: Sequence[Hypothesis],
    evidence: Sequence[Evidence],
    audit_events: Sequence[AuditEvent],
    objects: Mapping[str, bytes | None],
    audit_chain_valid: bool = True,
    extra_limitations: Sequence[ReportLimitation] = (),
    validations: Sequence[ValidationResult] = (),
    agent_role: AgentRole | None = None,
    model_profile: str | None = None,
    model_id: str | None = None,
    agent_provenance_recorded: bool = False,
    model_provenance_recorded: bool = False,
) -> FindingReplay:
    """Reconstruct one finding replay from records the platform already stored.

    Persisted validation rows and agent/model provenance take precedence; the
    audit-event reconstruction and the missing-provenance limitations are only
    used when the caller has no persisted record for this finding.
    """

    finding = sanitize_finding(finding)
    tasks = sorted(
        (sanitize_task(task) for task in tasks),
        key=lambda item: (item.created_at, item.task_id),
    )
    hypotheses = sorted(
        (sanitize_hypothesis(item) for item in hypotheses),
        key=lambda item: (item.created_at, item.hypothesis_id),
    )
    evidence_records = sorted(
        (sanitize_evidence(item) for item in evidence),
        key=lambda item: (item.observed_at, item.evidence_id),
    )
    evidence_by_id = {item.evidence_id: item for item in evidence_records}
    audit_events = [sanitize_audit_event(event) for event in audit_events]

    persisted = [
        sanitize_validation(item) for item in validations if item.candidate_id == finding.finding_id
    ]
    validation_limitations: list[ReportLimitation] = []
    if persisted:
        effective = persisted
    else:
        reconstructed, validation_limitations = reconstruct_confirmations(
            audit_events,
            finding_id=finding.finding_id,
        )
        effective = reconstructed
    validations = sorted(
        (sanitize_validation(item) for item in effective),
        key=lambda item: (item.candidate_id, item.validator),
    )

    refs: list[str] = list(dict.fromkeys(finding.proof.evidence_refs))
    for validation in validations:
        for ref in validation.evidence_refs:
            if ref not in refs:
                refs.append(ref)

    limitations: list[ReportLimitation] = [
        sanitize_limitation(item) for item in validation_limitations
    ]
    limitations.extend(sanitize_limitation(item) for item in extra_limitations)
    exchanges: list[ReplayEvidence] = []
    supporting: dict[tuple[str, str], ReplaySupportingFile] = {}
    deciding_ref: str | None = None

    for ref in refs:
        record = evidence_by_id.get(ref)
        if record is None:
            limitations.append(
                ReportLimitation(
                    code="EVIDENCE_NOT_RECORDED",
                    message=(
                        f"Finding {finding.finding_id} references evidence {ref}, but no "
                        "stored evidence record was available for replay."
                    ),
                )
            )
            continue

        request_ref = record.artifacts.request_ref
        response_ref = record.artifacts.response_ref
        redacted_ref = record.redacted_ref
        request_bytes = objects.get(request_ref)
        response_bytes = objects.get(response_ref) if response_ref is not None else None
        redacted_bytes = objects.get(redacted_ref) if redacted_ref is not None else None
        integrity_verified = verify_integrity(record.integrity, request_bytes, response_bytes)

        for kind, object_ref, data in (
            ("REQUEST", request_ref, request_bytes),
            ("RESPONSE", response_ref, response_bytes),
            ("REDACTED", redacted_ref, redacted_bytes),
        ):
            if object_ref is None:
                continue
            key = (kind, object_ref)
            if key in supporting:
                continue
            if data is None:
                limitations.append(
                    ReportLimitation(
                        code="SUPPORTING_FILE_MISSING",
                        message=(
                            f"Supporting file {object_ref} for evidence {ref} is not stored "
                            "in the object store."
                        ),
                    )
                )
                supporting[key] = ReplaySupportingFile(
                    kind=kind,
                    object_ref=object_ref,
                    sha256=None,
                    size_bytes=None,
                )
            else:
                supporting[key] = ReplaySupportingFile(
                    kind=kind,
                    object_ref=object_ref,
                    sha256=sha256_hex(data),
                    size_bytes=len(data),
                )

        if not integrity_verified:
            limitations.append(
                ReportLimitation(
                    code="EVIDENCE_INTEGRITY_FAILED",
                    message=(
                        f"Evidence {ref} did not re-verify against its stored SHA-256 hashes."
                    ),
                )
            )
        if request_bytes is None:
            limitations.append(
                ReportLimitation(
                    code="EVIDENCE_OBJECT_MISSING",
                    message=f"Request object {request_ref} for evidence {ref} is unavailable.",
                )
            )
        if response_ref is not None and response_bytes is None:
            limitations.append(
                ReportLimitation(
                    code="EVIDENCE_OBJECT_MISSING",
                    message=f"Response object {response_ref} for evidence {ref} is unavailable.",
                )
            )

        is_deciding = (
            deciding_ref is None
            and ref == finding.proof.evidence_refs[0]
            and response_ref is not None
            and response_bytes is not None
            and integrity_verified
        )
        if is_deciding:
            deciding_ref = ref

        exchanges.append(
            ReplayEvidence(
                evidence=record,
                integrity_verified=integrity_verified,
                deciding_response=is_deciding,
                request_preview=safe_preview(
                    redacted_bytes if redacted_bytes is not None else request_bytes
                )
                or "",
                response_preview=safe_preview(response_bytes),
            )
        )

    task: Task | None = None
    for ref in finding.proof.evidence_refs:
        record = evidence_by_id.get(ref)
        if record is None:
            continue
        task = next((item for item in tasks if item.task_id == record.task_id), None)
        if task is not None:
            break
    if task is None:
        limitations.append(
            ReportLimitation(
                code="TASK_NOT_RECORDED",
                message=(
                    f"No task record could be linked to the evidence for finding "
                    f"{finding.finding_id}."
                ),
            )
        )

    referenced = set(refs)
    hypothesis_candidates = [
        item
        for item in hypotheses
        if (task is not None and item.task_id == task.task_id)
        or referenced.intersection(item.evidence_refs)
    ]
    hypothesis: Hypothesis | None = hypothesis_candidates[0] if hypothesis_candidates else None
    if hypothesis is None:
        limitations.append(
            ReportLimitation(
                code="HYPOTHESIS_NOT_RECORDED",
                message=(
                    f"No hypothesis record is linked to the evidence for finding "
                    f"{finding.finding_id}."
                ),
            )
        )

    skill_ref = task.skill_ref if task is not None else None
    if skill_ref is None and hypothesis is not None:
        skill_ref = hypothesis.skill_ref
    skill_id: str | None = None
    skill_version: str | None = None
    if skill_ref is not None:
        split = _split_skill_ref(skill_ref)
        if split is not None:
            skill_id, skill_version = split
    if skill_id is None or skill_version is None:
        for ref in finding.proof.evidence_refs:
            record = evidence_by_id.get(ref)
            if record is not None and record.context.skill_id is not None:
                skill_id = record.context.skill_id
                skill_version = record.context.skill_version
                break
    if skill_ref is None and skill_id is not None and skill_version is not None:
        skill_ref = f"{skill_id}@{skill_version}"
    if skill_ref is None:
        limitations.append(
            ReportLimitation(
                code="SKILL_PROVENANCE_NOT_RECORDED",
                message=(
                    f"No skill reference or version was recorded for finding {finding.finding_id}."
                ),
            )
        )

    identifiers = {finding.finding_id}
    if task is not None:
        identifiers.add(task.task_id)
    if hypothesis is not None:
        identifiers.add(hypothesis.hypothesis_id)
    identifiers.update(refs)
    relevant_events = [
        event
        for event in audit_events
        if event.assessment_id == assessment.assessment_id
        and payload_mentions(dict(event.payload), identifiers)
    ]
    relevant_events.sort(key=lambda item: (item.timestamp, item.event_id))
    if not relevant_events:
        limitations.append(
            ReportLimitation(
                code="NO_RELEVANT_AUDIT_EVENTS",
                message=(f"No audit events mentioning finding {finding.finding_id} were recorded."),
            )
        )

    if not audit_chain_valid:
        limitations.append(
            ReportLimitation(
                code="AUDIT_CHAIN_INVALID",
                message=(
                    "The audit hash chain failed verification, so replay provenance is not "
                    "trustworthy."
                ),
            )
        )
    if finding.confidence.status is not ConfidenceStatus.CONFIRMED:
        limitations.append(
            ReportLimitation(
                code="FINDING_NOT_CONFIRMED",
                message=(
                    f"Finding {finding.finding_id} has confidence status "
                    f"{finding.confidence.status.value}, not CONFIRMED."
                ),
            )
        )
    if validations and not persisted:
        limitations.append(
            ReportLimitation(
                code="VALIDATION_RECORD_RECONSTRUCTED",
                message=(
                    "Validation results were reconstructed from append-only audit events; "
                    "full marker and reason detail was not persisted."
                ),
            )
        )
    if not agent_provenance_recorded:
        limitations.append(
            ReportLimitation(
                code="AGENT_PROVENANCE_NOT_RECORDED",
                message=(
                    "No persisted agent run could be attributed to this finding; the replay "
                    "cannot name the agent role that produced it."
                ),
            )
        )
    if not model_provenance_recorded:
        limitations.append(
            ReportLimitation(
                code="MODEL_PROVENANCE_NOT_RECORDED",
                message=(
                    "No persisted model call could be attributed to this finding; the replay "
                    "cannot name a model profile or model id."
                ),
            )
        )

    return FindingReplay(
        finding=finding,
        assessment_id=assessment.assessment_id,
        generated_at=generated_at,
        assessment_state=assessment.state,
        skill_ref=skill_ref,
        skill_id=skill_id,
        skill_version=skill_version,
        agent_role=agent_role if agent_provenance_recorded else None,
        model_profile=model_profile if model_provenance_recorded else None,
        model_id=model_id if model_provenance_recorded else None,
        task=task,
        hypothesis=hypothesis,
        exchanges=exchanges,
        validations=validations,
        supporting_files=[supporting[key] for key in sorted(supporting)],
        audit_events=relevant_events,
        limitations=_deduplicate(limitations),
    )
