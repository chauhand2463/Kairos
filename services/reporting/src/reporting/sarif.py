"""SARIF 2.1.0 export for validated and candidate findings.

SARIF is a developer-tooling view, not the authoritative report: completeness,
limitations and untested areas are carried in the run property bag so an
incomplete assessment can never be consumed as a clean SARIF result.
"""

from __future__ import annotations

from typing import Any

from contracts.enums import SeverityRating
from contracts.reporting import ReportBundle

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
TOOL_NAME = "Kairos AI Hacker"
TOOL_VERSION = "0.1.0"

_LEVELS = {
    SeverityRating.CRITICAL: "error",
    SeverityRating.HIGH: "error",
    SeverityRating.MEDIUM: "warning",
    SeverityRating.LOW: "note",
    SeverityRating.INFO: "note",
}


def _rule_id(finding_index: int) -> str:
    return f"KAIROS-{finding_index:04d}"


def build_sarif(bundle: ReportBundle) -> dict[str, Any]:
    """Return one deterministic SARIF 2.1.0 log for the report bundle."""

    findings = sorted(bundle.findings, key=lambda item: item.finding_id)
    rules: list[dict[str, Any]] = []
    rule_indexes: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for index, finding in enumerate(findings):
        rule_id = _rule_id(index)
        rule_indexes[finding.finding_id] = index
        rules.append(
            {
                "id": rule_id,
                "name": finding.classification.cwe,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.severity.rationale},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{finding.classification.cwe.removeprefix('CWE-')}.html",
                "properties": {
                    "cwe": finding.classification.cwe,
                    "owasp_category": finding.classification.owasp_category,
                    "confidence_status": finding.confidence.status.value,
                    "confidence_score": finding.confidence.score,
                    "severity": finding.severity.rating.value,
                    "cvss_version": finding.severity.cvss_version,
                    "cvss_score": finding.severity.score,
                },
            }
        )
        validations = [
            item.model_dump(mode="json")
            for item in bundle.validations
            if item.candidate_id == finding.finding_id
        ]
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": index,
                "level": _LEVELS[finding.severity.rating],
                "message": {
                    "text": (
                        f"{finding.title} ({finding.confidence.status.value}; "
                        f"{finding.severity.rating.value})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.affected.url},
                        }
                    }
                ],
                "partialFingerprints": {
                    "kairosFindingId/v1": finding.finding_id,
                },
                "properties": {
                    "assessment_id": finding.assessment_id,
                    "finding_id": finding.finding_id,
                    "cwe": finding.classification.cwe,
                    "owasp_category": finding.classification.owasp_category,
                    "confidence": finding.confidence.model_dump(mode="json"),
                    "severity": finding.severity.model_dump(mode="json"),
                    "affected": finding.affected.model_dump(mode="json"),
                    "evidence_refs": list(finding.proof.evidence_refs),
                    "reproduction_steps": list(finding.proof.reproduction_steps),
                    "remediation": finding.remediation.model_dump(mode="json"),
                    "validations": validations,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "semanticVersion": TOOL_VERSION,
                        "informationUri": "https://example.invalid/kairos",
                        "rules": rules,
                    }
                },
                "automationDetails": {
                    "id": f"kairos:{bundle.assessment_id}:{bundle.report_id}",
                },
                "results": results,
                "properties": {
                    "kairosReport": {
                        "report_id": bundle.report_id,
                        "assessment_id": bundle.assessment_id,
                        "generated_at": bundle.generated_at.isoformat(),
                        "complete": bundle.complete,
                        "assessment_state": bundle.assessment.state.value,
                        "scan_profile": bundle.rules.scan_profile.value,
                        "audit_chain_valid": bundle.audit_chain_valid,
                        "limitations": [
                            item.model_dump(mode="json") for item in bundle.limitations
                        ],
                        "untested_areas": [
                            item.model_dump(mode="json") for item in bundle.untested_areas
                        ],
                    }
                },
            }
        ],
    }
