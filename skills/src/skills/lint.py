"""Deterministic skill-manifest lint.

Schema validation is necessary but not sufficient: lint also enforces
provenance, signature state, honest risk levels and the closed step
language. No shell strings, no arbitrary code, no free-form URLs.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from contracts.enums import RISK_RANK, SkillStatus, StepOp, max_risk
from contracts.skill import SkillManifest, step_risk

FORBIDDEN_STEP_KEYS = frozenset({"command", "cmd", "shell", "script", "exec", "execute", "argv"})
FORBIDDEN_PARAMETER_KEYS = frozenset(
    {"command", "cmd", "shell", "script", "exec", "execute", "argv", "args"}
)
SHELL_OP_MARKERS = ("shell", "exec", "command", "bash", "powershell", "script", "subprocess")


class LintCode(StrEnum):
    SCHEMA_INVALID = "SCHEMA_INVALID"
    MISSING_PROVENANCE = "MISSING_PROVENANCE"
    SHELL_STRING_STEP = "SHELL_STRING_STEP"
    RISK_MISMATCH = "RISK_MISMATCH"
    MISSING_SIGNATURE = "MISSING_SIGNATURE"
    INVALID_SEMVER = "INVALID_SEMVER"
    INVALID_STEP_OP = "INVALID_STEP_OP"
    UNSAFE_PARAMETER = "UNSAFE_PARAMETER"


@dataclass(frozen=True, slots=True)
class LintIssue:
    code: LintCode
    message: str


def _step_list(data: dict[str, Any]) -> list[Any]:
    workflow = data.get("workflow")
    if not isinstance(workflow, dict):
        return []
    steps = workflow.get("steps")
    return steps if isinstance(steps, list) else []


def _is_shell_op(value: object) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.lower()
    return any(marker in lowered for marker in SHELL_OP_MARKERS)


def _raw_step_issues(data: dict[str, Any]) -> list[LintIssue]:
    issues: list[LintIssue] = []
    valid_ops = {op.value for op in StepOp}
    for index, step in enumerate(_step_list(data)):
        if isinstance(step, str):
            issues.append(
                LintIssue(
                    LintCode.SHELL_STRING_STEP,
                    f"step {index} is a free-form string; only typed step objects are allowed",
                )
            )
            continue
        if not isinstance(step, dict):
            continue
        forbidden = FORBIDDEN_STEP_KEYS & {str(key).lower() for key in step}
        if forbidden:
            issues.append(
                LintIssue(
                    LintCode.SHELL_STRING_STEP,
                    f"step {index} uses forbidden shell keys: {sorted(forbidden)}",
                )
            )
        op = step.get("op")
        if isinstance(op, str) and op not in valid_ops:
            code = LintCode.SHELL_STRING_STEP if _is_shell_op(op) else LintCode.INVALID_STEP_OP
            issues.append(LintIssue(code, f"step {index} has unsupported op {op!r}"))
        parameters = step.get("parameters")
        if isinstance(parameters, dict):
            unsafe = FORBIDDEN_PARAMETER_KEYS & {str(key).lower() for key in parameters}
            if unsafe:
                issues.append(
                    LintIssue(
                        LintCode.SHELL_STRING_STEP,
                        f"step {index} passes forbidden shell parameters: {sorted(unsafe)}",
                    )
                )
    return issues


def _validation_issues(exc: ValidationError) -> list[LintIssue]:
    issues: list[LintIssue] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"])
        if "provenance" in location and error["type"] == "missing":
            issues.append(
                LintIssue(LintCode.MISSING_PROVENANCE, f"{location}: provenance is required")
            )
        elif location == "metadata.version":
            issues.append(LintIssue(LintCode.INVALID_SEMVER, f"{location}: {error['msg']}"))
        elif "steps" in location and ("op" in location or error["type"] == "model_type"):
            issues.append(
                LintIssue(
                    LintCode.SHELL_STRING_STEP
                    if error["type"] == "model_type"
                    else LintCode.INVALID_STEP_OP,
                    f"{location}: {error['msg']}",
                )
            )
        else:
            issues.append(LintIssue(LintCode.SCHEMA_INVALID, f"{location}: {error['msg']}"))
    return issues


def _dedupe(issues: list[LintIssue]) -> list[LintIssue]:
    seen: set[tuple[LintCode, str]] = set()
    unique: list[LintIssue] = []
    for issue in issues:
        key = (issue.code, issue.message)
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return unique


def lint_manifest_data(
    data: object, *, require_signature_for_approved: bool = True
) -> list[LintIssue]:
    """Return every lint issue; an empty list means the manifest is publishable."""

    if not isinstance(data, dict):
        return [LintIssue(LintCode.SCHEMA_INVALID, "manifest must be a mapping")]

    issues = _raw_step_issues(data)
    try:
        manifest = SkillManifest.model_validate(data)
    except ValidationError as exc:
        issues.extend(_validation_issues(exc))
        return _dedupe(issues)

    if (
        manifest.metadata.status is SkillStatus.APPROVED
        and require_signature_for_approved
        and manifest.signature is None
    ):
        issues.append(
            LintIssue(
                LintCode.MISSING_SIGNATURE,
                "APPROVED skills must carry a package signature",
            )
        )

    derived_risk = max_risk(step_risk(step.op) for step in manifest.workflow.steps)
    if RISK_RANK[derived_risk] > RISK_RANK[manifest.risk.level]:
        issues.append(
            LintIssue(
                LintCode.RISK_MISMATCH,
                f"declared risk {manifest.risk.level.value} is lower than step risk "
                f"{derived_risk.value}",
            )
        )
    return _dedupe(issues)


def load_manifest(path: Path) -> object:
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def lint_manifest_file(
    path: Path, *, require_signature_for_approved: bool = True
) -> list[LintIssue]:
    try:
        data = load_manifest(path)
    except yaml.YAMLError as exc:
        return [LintIssue(LintCode.SCHEMA_INVALID, f"invalid YAML: {exc}")]
    return lint_manifest_data(data, require_signature_for_approved=require_signature_for_approved)
