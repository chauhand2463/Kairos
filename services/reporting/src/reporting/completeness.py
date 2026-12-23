"""Deterministic completeness and limitation assessment for reports.

Nothing here contacts a target or trusts an agent. Completeness is derived
only from recorded lifecycle state, task outcomes, stored evidence and the
audit hash chain; an incomplete run can never lose its limitations.
"""

from __future__ import annotations

from collections.abc import Sequence

from contracts.assessment import Assessment, EngagementRules, ScopeEntry
from contracts.enums import AssessmentState, TaskStatus
from contracts.evidence import Evidence
from contracts.reporting import ReportLimitation
from contracts.task import Task

MAX_MESSAGE_CHARS = 1000
MAX_FIELD_CHARS = 400


def _short(value: str, limit: int = MAX_FIELD_CHARS) -> str:
    if len(value) <= limit:
        return value
    return f"{value[: limit - 3]}..."


def assess_completeness(
    assessment: Assessment,
    tasks: Sequence[Task],
    evidence: Sequence[Evidence],
    *,
    audit_chain_valid: bool,
) -> tuple[bool, list[ReportLimitation]]:
    """Return ``(complete, limitations)`` for one recorded assessment.

    ``complete`` is true only when the assessment reached ``COMPLETED``,
    recorded at least one task and all tasks succeeded, recorded at least one
    evidence artifact, and the audit hash chain verifies. Every other case
    produces at least one explicit limitation.
    """

    limitations: list[ReportLimitation] = []

    if assessment.state is not AssessmentState.COMPLETED:
        detail = ""
        if assessment.terminal_reason:
            detail = f"; terminal reason: {_short(assessment.terminal_reason)}"
        limitations.append(
            ReportLimitation(
                code="ASSESSMENT_NOT_COMPLETED",
                message=(f"Assessment state is {assessment.state.value}, not COMPLETED{detail}."),
            )
        )

    if not tasks:
        limitations.append(
            ReportLimitation(
                code="NO_TASKS_RECORDED",
                message="No execution tasks were recorded for this assessment.",
            )
        )
    for task in sorted(tasks, key=lambda item: (item.created_at, item.task_id)):
        if task.status is TaskStatus.SUCCEEDED:
            continue
        if task.status is TaskStatus.FAILED:
            code = "TASK_FAILED"
        elif task.status is TaskStatus.BLOCKED:
            code = "TASK_BLOCKED"
        elif task.status is TaskStatus.CANCELLED:
            code = "TASK_CANCELLED"
        else:
            code = "TASK_UNFINISHED"
        error = f" ({task.error_code.value})" if task.error_code is not None else ""
        unknown = f" {_short(task.limitation)}" if task.limitation else ""
        limitations.append(
            ReportLimitation(
                code=code,
                task_id=task.task_id,
                message=(
                    f"Task {task.task_id} is {task.status.value}{error} and did not "
                    f"complete successfully.{unknown}"
                ),
            )
        )

    if not evidence:
        limitations.append(
            ReportLimitation(
                code="NO_EVIDENCE_RECORDED",
                message=(
                    "No evidence artifacts were recorded; findings and coverage cannot be "
                    "considered complete."
                ),
            )
        )

    if not audit_chain_valid:
        limitations.append(
            ReportLimitation(
                code="AUDIT_CHAIN_INVALID",
                message=(
                    "The audit hash chain failed verification, so report provenance is "
                    "not trustworthy."
                ),
            )
        )

    return not limitations, limitations


def untested_areas(
    rules: EngagementRules,
    scope_entries: Sequence[ScopeEntry] = (),
) -> list[ReportLimitation]:
    """Describe bounded coverage and exclusions without calling it a failure."""

    areas: list[ReportLimitation] = []
    seen_paths: set[str] = set()
    for path in rules.target.excluded_paths:
        if path in seen_paths:
            continue
        seen_paths.add(path)
        areas.append(
            ReportLimitation(
                code="EXCLUDED_PATH",
                message=f"Path {_short(path)} is excluded by the engagement rules.",
            )
        )
    for entry in scope_entries:
        if not entry.excluded or entry.path in seen_paths:
            continue
        seen_paths.add(entry.path)
        areas.append(
            ReportLimitation(
                code="EXCLUDED_PATH",
                message=f"Path {_short(entry.path)} is excluded from the engagement scope.",
            )
        )

    profile = rules.scan_profile.value
    profile_messages: dict[str, str] = {
        "PASSIVE": (
            "Only passive observation was authorized; active probes and deeper scan "
            "profiles were not exercised."
        ),
        "ACTIVE": (
            "The ACTIVE scan profile was authorized; DEEP and WEAPONIZED techniques "
            "were not exercised."
        ),
        "DEEP": ("The DEEP scan profile was authorized; WEAPONIZED techniques were not exercised."),
        "WEAPONIZED": (
            "The WEAPONIZED scan profile never includes destructive testing, persistence, "
            "denial of service or data exfiltration; those were not exercised."
        ),
    }
    areas.append(
        ReportLimitation(
            code="SCAN_PROFILE_BOUNDARY",
            message=profile_messages.get(
                profile,
                f"Coverage was bounded to the {profile} scan profile.",
            ),
        )
    )

    if any("*" in origin for origin in rules.target.origins):
        areas.append(
            ReportLimitation(
                code="WILDCARD_ORIGINS_NOT_ENUMERATED",
                message=(
                    "Wildcard origins were authorized; this report covers only hosts "
                    "actually reached by recorded evidence."
                ),
            )
        )
    if set(rules.permitted_profiles) == {"anonymous"}:
        areas.append(
            ReportLimitation(
                code="NO_AUTHENTICATED_PROFILES",
                message=(
                    "No authenticated profile was permitted; authenticated-only areas "
                    "were not exercised."
                ),
            )
        )
    return areas
