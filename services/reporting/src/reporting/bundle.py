"""Canonical report-bundle assembly from stored records.

The builder is deterministic and pure: it receives records that were already
persisted by the platform, sanitizes them, derives completeness from their
actual state, and never invents a result the records do not support.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from contracts.assessment import Assessment, EngagementRules, ScopeEntry
from contracts.audit import AuditEvent
from contracts.enums import ConfidenceStatus
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Finding, Hypothesis, ValidationResult
from contracts.inventory import InventorySnapshot
from contracts.reporting import ReportBundle, ReportLimitation
from contracts.task import Task
from reporting.completeness import assess_completeness, untested_areas
from reporting.reproduction import reproduction_steps
from reporting.sanitize import (
    sanitize_assessment,
    sanitize_audit_event,
    sanitize_evidence,
    sanitize_execution,
    sanitize_finding,
    sanitize_hypothesis,
    sanitize_inventory,
    sanitize_limitation,
    sanitize_rules,
    sanitize_scope_entry,
    sanitize_task,
    sanitize_validation,
)
from reporting.validations import reconstruct_confirmations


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


def build_report_bundle(
    *,
    report_id: str,
    generated_at: datetime,
    assessment: Assessment,
    rules: EngagementRules,
    scope_entries: Sequence[ScopeEntry],
    inventory: InventorySnapshot,
    tasks: Sequence[Task],
    executions: Sequence[ExecutionResult],
    evidence: Sequence[Evidence],
    hypotheses: Sequence[Hypothesis],
    findings: Sequence[Finding],
    validations: Sequence[ValidationResult],
    audit_events: Sequence[AuditEvent],
    audit_chain_valid: bool,
    extra_limitations: Sequence[ReportLimitation] = (),
) -> ReportBundle:
    """Build one sanitized, deterministic ``ReportBundle``."""

    assessment = sanitize_assessment(assessment)
    rules = sanitize_rules(rules)
    scope = sorted(
        (sanitize_scope_entry(entry) for entry in scope_entries),
        key=lambda item: (item.origin, item.path, item.scope_id),
    )
    inventory = sanitize_inventory(inventory)
    tasks = sorted(
        (sanitize_task(task) for task in tasks),
        key=lambda item: (item.created_at, item.task_id),
    )
    executions = sorted(
        (sanitize_execution(execution) for execution in executions),
        key=lambda item: (item.started_at, item.execution_id),
    )
    evidence = sorted(
        (sanitize_evidence(item) for item in evidence),
        key=lambda item: (item.observed_at, item.evidence_id),
    )
    hypotheses = sorted(
        (sanitize_hypothesis(item) for item in hypotheses),
        key=lambda item: (item.created_at, item.hypothesis_id),
    )
    findings = sorted(
        (sanitize_finding(item) for item in findings),
        key=lambda item: item.finding_id,
    )
    validations = sorted(
        (sanitize_validation(item) for item in validations),
        key=lambda item: (item.candidate_id, item.validator),
    )
    audit_events = [sanitize_audit_event(event) for event in audit_events]

    evidence_by_id = {item.evidence_id: item for item in evidence}
    validations_by_finding: dict[str, list[ValidationResult]] = {}
    for validation in validations:
        validations_by_finding.setdefault(validation.candidate_id, []).append(validation)

    findings_with_steps = [
        finding.model_copy(
            update={
                "proof": finding.proof.model_copy(
                    update={
                        "reproduction_steps": reproduction_steps(
                            finding,
                            evidence_by_id,
                            {
                                candidate_id: items[0]
                                for candidate_id, items in validations_by_finding.items()
                            },
                            executions=executions,
                        )
                    }
                )
            }
        )
        for finding in findings
    ]

    _, limitations = assess_completeness(
        assessment,
        tasks,
        evidence,
        audit_chain_valid=audit_chain_valid,
    )
    limitations.extend(sanitize_limitation(item) for item in extra_limitations)
    _, validation_limitations = reconstruct_confirmations(audit_events)
    limitations.extend(sanitize_limitation(item) for item in validation_limitations)

    for finding in findings:
        for ref in finding.proof.evidence_refs:
            if ref not in evidence_by_id:
                limitations.append(
                    ReportLimitation(
                        code="FINDING_EVIDENCE_NOT_STORED",
                        message=(
                            f"Finding {finding.finding_id} references evidence {ref}, but no "
                            "stored evidence record was available for this report."
                        ),
                    )
                )
        confirmed = finding.confidence.status is ConfidenceStatus.CONFIRMED
        has_validation = any(
            validation.candidate_id == finding.finding_id for validation in validations
        )
        if confirmed and not has_validation:
            limitations.append(
                ReportLimitation(
                    code="CONFIRMED_WITHOUT_VALIDATION",
                    message=(
                        f"Finding {finding.finding_id} is CONFIRMED but no recorded validation "
                        "result could be reconstructed for it."
                    ),
                )
            )

    limitations = _deduplicate(limitations)
    complete = not limitations
    areas = [sanitize_limitation(item) for item in untested_areas(rules, scope)]

    return ReportBundle(
        report_id=report_id,
        assessment_id=assessment.assessment_id,
        generated_at=generated_at,
        complete=complete,
        assessment=assessment,
        rules=rules,
        scope_entries=scope,
        inventory=inventory,
        tasks=tasks,
        executions=executions,
        evidence=evidence,
        hypotheses=hypotheses,
        findings=findings_with_steps,
        validations=validations,
        limitations=limitations,
        untested_areas=areas,
        audit_chain_valid=audit_chain_valid,
    )
