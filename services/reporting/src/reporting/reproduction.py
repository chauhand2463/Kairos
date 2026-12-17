"""Reproduction steps reconstructed from recorded executions and evidence.

Steps are ordered from stored records only: the recorded authentication
profile, the captured request, the stored integrity hashes and the recorded
validation. No step is invented from model memory, and every generated string
passes through the shared redaction function before it reaches a report.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from contracts.enums import ConfidenceStatus, ExecutionStatus
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Finding, ValidationResult
from reporting.redaction import safe_text


def _execution_by_evidence(
    executions: Sequence[ExecutionResult],
) -> dict[str, ExecutionResult]:
    by_evidence: dict[str, ExecutionResult] = {}
    for execution in sorted(executions, key=lambda item: (item.started_at, item.execution_id)):
        if execution.status is not ExecutionStatus.SUCCEEDED:
            continue
        for ref in execution.evidence_refs:
            by_evidence.setdefault(ref, execution)
    return by_evidence


def reproduction_steps(
    finding: Finding,
    evidence_by_id: Mapping[str, Evidence],
    validations_by_finding: Mapping[str, ValidationResult],
    *,
    executions: Sequence[ExecutionResult] = (),
) -> list[str]:
    """Return redacted, deterministic reproduction steps for one finding."""

    steps: list[str] = []
    executions_by_evidence = _execution_by_evidence(executions)
    refs = list(dict.fromkeys(finding.proof.evidence_refs))
    for index, ref in enumerate(refs):
        evidence = evidence_by_id.get(ref)
        if evidence is None:
            steps.append(
                safe_text(
                    f"Recorded evidence {ref} is referenced by this finding but is not stored "
                    "in the report record set; that portion cannot be replayed."
                )
            )
            continue
        if index == 0 and evidence.context.auth_profile != "anonymous":
            steps.append(
                safe_text(
                    f"Authenticate using the recorded auth profile "
                    f"'{evidence.context.auth_profile}' and its stored session reference; "
                    "credential values are never reproduced in this report."
                )
            )
        execution = executions_by_evidence.get(ref)
        worker = execution.worker_id if execution is not None else "the isolated worker"
        steps.append(
            safe_text(
                f"Replay the recorded {evidence.target.method} request for "
                f"{evidence.target.url} captured by {worker} at "
                f"{evidence.observed_at.isoformat()} (evidence {ref})."
            )
        )
        expected_hash = evidence.integrity.response_hash or evidence.integrity.request_hash
        steps.append(
            safe_text(
                f"Compare the replayed response with stored SHA-256 {expected_hash}; a mismatch "
                "means the reproduction diverged from the recorded evidence."
            )
        )

    validation = validations_by_finding.get(finding.finding_id)
    if validation is not None:
        checks = ", ".join(
            f"{name}={'passed' if value else 'failed'}"
            for name, value in sorted(validation.checks.items())
        )
        steps.append(
            safe_text(
                f"Re-run independent validation '{validation.validator}'; recorded verdict "
                f"{validation.verdict.value} with checks: {checks}."
            )
        )
    elif finding.confidence.status is not ConfidenceStatus.CONFIRMED:
        steps.append(
            safe_text(
                "No independent validation is recorded; the finding status is "
                f"{finding.confidence.status.value} and must not be treated as CONFIRMED."
            )
        )
    return steps
