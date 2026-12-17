"""Report artifact, report bundle and finding-replay contracts.

A report is a deterministic snapshot of stored records. It never asserts a
result that the records do not support: an incomplete assessment can never
validate as a complete report, and a finding replay lists the checks that
were actually recorded for it rather than a single confidence number.
"""

from __future__ import annotations

from datetime import datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.assessment import Assessment, EngagementRules, ScopeEntry
from contracts.audit import AuditEvent
from contracts.base import ContractModel
from contracts.enums import AgentRole, AssessmentState, ReportFormat
from contracts.evidence import OBJECT_REF_PATTERN, SHA256_PATTERN, Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Finding, Hypothesis, ValidationResult
from contracts.inventory import InventorySnapshot
from contracts.task import Task
from contracts.validation import (
    require_aware_datetime,
    validate_id,
    validate_semver,
    validate_skill_ref,
)

LIMITATION_CODE_PATTERN = r"^[A-Z][A-Z0-9_]{1,63}$"
SUPPORTING_FILE_KIND_PATTERN = r"^[A-Z][A-Z0-9_]{1,31}$"
PREVIEW_MAX_CHARS = 4000


class ReportArtifact(ContractModel):
    """One immutable report artifact persisted in the object store."""

    report_id: str
    assessment_id: str
    format: ReportFormat
    object_ref: str = Field(pattern=OBJECT_REF_PATTERN)
    sha256: str = Field(pattern=SHA256_PATTERN)
    version: int = Field(ge=1)
    created_at: datetime

    @field_validator("report_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class ReportLimitation(ContractModel):
    """One explicit reason a report is not clean or an area is untested."""

    code: str = Field(pattern=LIMITATION_CODE_PATTERN)
    message: str = Field(min_length=1, max_length=1000)
    task_id: str | None = None

    @field_validator("task_id")
    @classmethod
    def _validate_task_id(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)


class ReportBundle(ContractModel):
    """Canonical machine-readable report snapshot.

    ``complete`` is true only for a ``COMPLETED`` assessment with a valid
    audit chain and no limitations. An incomplete bundle must carry at least
    one limitation so an incomplete run can never render as clean.
    """

    report_id: str
    assessment_id: str
    generated_at: datetime
    complete: bool
    assessment: Assessment
    rules: EngagementRules
    scope_entries: list[ScopeEntry] = Field(default_factory=list)
    inventory: InventorySnapshot
    tasks: list[Task] = Field(default_factory=list)
    executions: list[ExecutionResult] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    validations: list[ValidationResult] = Field(default_factory=list)
    limitations: list[ReportLimitation] = Field(default_factory=list)
    untested_areas: list[ReportLimitation] = Field(default_factory=list)
    audit_chain_valid: bool

    @field_validator("report_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("generated_at")
    @classmethod
    def _validate_generated_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if self.assessment.assessment_id != self.assessment_id:
            raise ValueError("report assessment_id must match the embedded assessment")
        if self.inventory.assessment_id != self.assessment_id:
            raise ValueError("report inventory must belong to the same assessment")
        if self.complete:
            if self.assessment.state is not AssessmentState.COMPLETED:
                raise ValueError("a complete report requires a COMPLETED assessment")
            if not self.audit_chain_valid:
                raise ValueError("a complete report requires a valid audit chain")
            if self.limitations:
                raise ValueError("a complete report cannot carry limitations")
        elif not self.limitations:
            raise ValueError("an incomplete report must state at least one limitation")
        return self


class ReplayEvidence(ContractModel):
    """One evidence artifact pair as reconstructed for a finding replay."""

    evidence: Evidence
    integrity_verified: bool
    deciding_response: bool = False
    request_preview: str = Field(default="", max_length=PREVIEW_MAX_CHARS)
    response_preview: str | None = Field(default=None, max_length=PREVIEW_MAX_CHARS)


class ReplaySupportingFile(ContractModel):
    """A stored object referenced by a finding replay."""

    kind: str = Field(pattern=SUPPORTING_FILE_KIND_PATTERN)
    object_ref: str = Field(pattern=OBJECT_REF_PATTERN)
    sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)
    size_bytes: int | None = Field(default=None, ge=0)


class FindingReplay(ContractModel):
    """Audit and reproduction view reconstructed from stored records.

    Missing provenance is stated in ``limitations`` instead of being invented;
    confidence is represented by the finding's status, checks and evidence.
    """

    finding: Finding
    assessment_id: str
    generated_at: datetime
    assessment_state: AssessmentState
    skill_ref: str | None = None
    skill_id: str | None = None
    skill_version: str | None = None
    agent_role: AgentRole | None = None
    model_profile: str | None = Field(default=None, max_length=100)
    model_id: str | None = Field(default=None, max_length=200)
    task: Task | None = None
    hypothesis: Hypothesis | None = None
    exchanges: list[ReplayEvidence] = Field(default_factory=list)
    validations: list[ValidationResult] = Field(default_factory=list)
    supporting_files: list[ReplaySupportingFile] = Field(default_factory=list)
    audit_events: list[AuditEvent] = Field(default_factory=list)
    limitations: list[ReportLimitation] = Field(default_factory=list)

    @field_validator("assessment_id")
    @classmethod
    def _validate_assessment_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("generated_at")
    @classmethod
    def _validate_generated_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @field_validator("skill_ref")
    @classmethod
    def _validate_skill_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_skill_ref(value)

    @field_validator("skill_id")
    @classmethod
    def _validate_skill_id(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("skill_version")
    @classmethod
    def _validate_skill_version(cls, value: str | None) -> str | None:
        return None if value is None else validate_semver(value)

    @model_validator(mode="after")
    def _check_identity(self) -> Self:
        if self.finding.assessment_id != self.assessment_id:
            raise ValueError("replay finding must belong to the replay assessment")
        return self
