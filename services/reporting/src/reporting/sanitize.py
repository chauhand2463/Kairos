"""Sanitized copies of contracts before they are embedded in report output.

The stored records already hold references rather than credential values, but
observed URLs, objectives and model payloads are untrusted free text. Every
such string passes through the shared policy-engine redaction function before
it reaches JSON, Markdown, HTML, SARIF or a replay view.
"""

from __future__ import annotations

from contracts.assessment import Assessment, EngagementRules, ScopeEntry
from contracts.audit import AuditEvent
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Finding, Hypothesis, ValidationResult
from contracts.inventory import (
    InventoryForm,
    InventoryObject,
    InventoryParameter,
    InventoryRoute,
    InventorySnapshot,
)
from contracts.reporting import ReportLimitation
from contracts.task import Task
from reporting.redaction import safe_mapping, safe_optional_text, safe_string_list, safe_text


def sanitize_assessment(assessment: Assessment) -> Assessment:
    return assessment.model_copy(
        update={
            "name": safe_text(assessment.name),
            "terminal_reason": safe_optional_text(assessment.terminal_reason),
        }
    )


def sanitize_rules(rules: EngagementRules) -> EngagementRules:
    return rules.model_copy(update={"notes": safe_optional_text(rules.notes)})


def sanitize_scope_entry(entry: ScopeEntry) -> ScopeEntry:
    return entry.model_copy(update={"notes": safe_optional_text(entry.notes)})


def sanitize_task(task: Task) -> Task:
    return task.model_copy(
        update={
            "objective": safe_text(task.objective),
            "limitation": safe_optional_text(task.limitation),
        }
    )


def sanitize_execution(execution: ExecutionResult) -> ExecutionResult:
    return execution.model_copy(update={"metadata": safe_mapping(execution.metadata)})


def sanitize_evidence(evidence: Evidence) -> Evidence:
    return evidence.model_copy(
        update={
            "target": evidence.target.model_copy(update={"url": safe_text(evidence.target.url)})
        }
    )


def sanitize_hypothesis(hypothesis: Hypothesis) -> Hypothesis:
    return hypothesis.model_copy(update={"statement": safe_text(hypothesis.statement)})


def sanitize_finding(finding: Finding) -> Finding:
    return finding.model_copy(
        update={
            "title": safe_text(finding.title),
            "severity": finding.severity.model_copy(
                update={"rationale": safe_text(finding.severity.rationale)}
            ),
            "proof": finding.proof.model_copy(
                update={
                    "reproduction_steps": safe_string_list(finding.proof.reproduction_steps),
                }
            ),
            "remediation": finding.remediation.model_copy(
                update={"summary": safe_text(finding.remediation.summary)}
            ),
        }
    )


def sanitize_validation(validation: ValidationResult) -> ValidationResult:
    return validation.model_copy(
        update={
            "validator": safe_text(validation.validator),
            "markers_matched": safe_string_list(validation.markers_matched),
            "reasons": safe_string_list(validation.reasons),
        }
    )


def sanitize_audit_event(event: AuditEvent) -> AuditEvent:
    return event.model_copy(
        update={
            "actor": safe_text(event.actor),
            "action": safe_text(event.action),
            "decision": safe_optional_text(event.decision),
            "policy_version": safe_optional_text(event.policy_version),
            "payload": safe_mapping(event.payload),
        }
    )


def sanitize_limitation(limitation: ReportLimitation) -> ReportLimitation:
    return limitation.model_copy(update={"message": safe_text(limitation.message)})


def sanitize_inventory(inventory: InventorySnapshot) -> InventorySnapshot:
    routes = [
        InventoryRoute.model_validate(
            {
                **route.model_dump(mode="python"),
                "observed_url": safe_text(route.observed_url),
            }
        )
        for route in inventory.routes
    ]
    parameters = [
        InventoryParameter.model_validate(parameter.model_dump(mode="python"))
        for parameter in inventory.parameters
    ]
    forms = [
        InventoryForm.model_validate(
            {
                **form.model_dump(mode="python"),
                "action_url": safe_text(form.action_url),
            }
        )
        for form in inventory.forms
    ]
    objects = [
        InventoryObject.model_validate(
            {
                **obj.model_dump(mode="python"),
                "object_value": safe_text(obj.object_value),
            }
        )
        for obj in inventory.objects
    ]
    return InventorySnapshot(
        assessment_id=inventory.assessment_id,
        routes=routes,
        parameters=parameters,
        forms=forms,
        objects=objects,
    )
