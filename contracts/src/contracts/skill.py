"""Skill package manifest v1.

Skills are typed contracts, not prose. The executable step language is
closed: no shell strings, no arbitrary code, no raw sockets, no free-form
URLs. Targets are inventory references and typed parameters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import (
    STEP_OP_RISK,
    ApplicationType,
    RiskLevel,
    SkillCategory,
    SkillStatus,
    SourceType,
    StepOp,
    VerificationLevel,
)
from contracts.validation import (
    require_aware_datetime,
    validate_id,
    validate_semver,
    validate_token,
)

SKILL_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]*$"


def step_risk(op: StepOp) -> RiskLevel:
    """Return the fixed side-effect risk class of a skill step operation."""

    return STEP_OP_RISK[op]


class SkillMetadata(ContractModel):
    skill_id: str = Field(pattern=SKILL_ID_PATTERN, max_length=150)
    name: str = Field(min_length=1, max_length=200)
    version: str
    category: SkillCategory
    status: SkillStatus
    author: str = Field(min_length=1, max_length=200)

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        return validate_semver(value)


class TargetMatch(ContractModel):
    application_types: list[ApplicationType] = Field(min_length=1)
    required_features: list[str] = Field(default_factory=list)

    @field_validator("required_features")
    @classmethod
    def _validate_features(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class SkillAccounts(ContractModel):
    minimum: int = Field(default=0, ge=0, le=10)
    roles: list[str] = Field(default_factory=list)

    @field_validator("roles")
    @classmethod
    def _validate_roles(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class SkillRequirements(ContractModel):
    tools: list[str] = Field(min_length=1)
    capabilities: list[str] = Field(default_factory=list)
    accounts: SkillAccounts = Field(default_factory=SkillAccounts)

    @field_validator("tools", "capabilities")
    @classmethod
    def _validate_tokens(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class SkillRisk(ContractModel):
    level: RiskLevel
    active_testing: bool
    destructive_actions: bool = False
    approval_required: bool = False

    @model_validator(mode="after")
    def _check_approval(self) -> Self:
        if self.level is RiskLevel.STATE_CHANGING and not self.approval_required:
            raise ValueError("STATE_CHANGING skills require approval_required=true")
        if self.destructive_actions and not self.approval_required:
            raise ValueError("destructive skills require approval_required=true")
        return self


class SkillStep(ContractModel):
    step_id: str = Field(pattern=r"^[a-z][a-z0-9_]*$", max_length=100)
    op: StepOp
    parameters: dict[str, str | int | bool] = Field(default_factory=dict)

    @field_validator("parameters")
    @classmethod
    def _validate_parameters(
        cls, values: dict[str, str | int | bool]
    ) -> dict[str, str | int | bool]:
        cleaned: dict[str, str | int | bool] = {}
        for key, value in values.items():
            validate_token(key)
            if isinstance(value, str) and not value.strip():
                raise ValueError(f"step parameter {key!r} must not be empty")
            cleaned[key] = value
        return cleaned


class SkillWorkflow(ContractModel):
    procedure: str = Field(min_length=1, max_length=500)
    max_iterations: int = Field(default=8, ge=1, le=50)
    max_runtime_seconds: int = Field(default=300, ge=1, le=3600)
    steps: list[SkillStep] = Field(min_length=1)


class SkillValidation(ContractModel):
    required_evidence: list[str] = Field(min_length=1)
    negative_controls_required: bool = True
    repeat_required: bool = True
    confirmation_rule: str = Field(min_length=1, max_length=2000)

    @field_validator("required_evidence")
    @classmethod
    def _validate_evidence(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class SkillQuality(ContractModel):
    verification_level: VerificationLevel
    reliability_score: float | None = Field(default=None, ge=0, le=1)
    lab_run_ids: list[str] = Field(default_factory=list)
    regression_run_ids: list[str] = Field(default_factory=list)
    target_verification_ids: list[str] = Field(default_factory=list)

    @field_validator("lab_run_ids", "regression_run_ids", "target_verification_ids")
    @classmethod
    def _validate_artifact_ids(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @model_validator(mode="after")
    def _check_verification_artifacts(self) -> Self:
        if self.verification_level is VerificationLevel.LAB_VERIFIED and not self.lab_run_ids:
            raise ValueError("lab_verified requires at least one lab_run_id")
        if self.verification_level is VerificationLevel.REGRESSION_VERIFIED and (
            not self.lab_run_ids or not self.regression_run_ids
        ):
            raise ValueError("regression_verified requires lab_run_ids and regression_run_ids")
        if (
            self.verification_level is VerificationLevel.TARGET_VERIFIED
            and not self.target_verification_ids
        ):
            raise ValueError("target_verified requires target_verification_ids")
        return self


class SkillCompatibility(ContractModel):
    minimum_framework_version: str = "0.1.0"

    @field_validator("minimum_framework_version")
    @classmethod
    def _validate_minimum_framework_version(cls, value: str) -> str:
        return validate_semver(value)


class SourceRef(ContractModel):
    source_id: str
    source_type: SourceType
    uri: str = Field(min_length=1, max_length=2000)
    license_spdx: str = Field(min_length=1, max_length=100)
    trust_tier: int = Field(ge=1, le=5)
    retrieved_at: datetime | None = None
    claim_ids: list[str] = Field(default_factory=list)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("claim_ids")
    @classmethod
    def _validate_claim_ids(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @field_validator("retrieved_at")
    @classmethod
    def _validate_retrieved_at(cls, value: datetime | None) -> datetime | None:
        return None if value is None else require_aware_datetime(value)


class SkillProvenance(ContractModel):
    contributor_team: str = Field(min_length=1, max_length=200)
    original_sources: list[SourceRef] = Field(min_length=1)
    notes: str | None = Field(default=None, max_length=2000)


class SkillSignature(ContractModel):
    algorithm: Literal["ed25519"] = "ed25519"
    key_id: str = Field(min_length=1, max_length=200)
    value: str = Field(min_length=32, max_length=2048)


class SkillManifest(ContractModel):
    metadata: SkillMetadata
    target_match: TargetMatch
    requirements: SkillRequirements
    risk: SkillRisk
    workflow: SkillWorkflow
    validation: SkillValidation
    quality: SkillQuality
    compatibility: SkillCompatibility = Field(default_factory=SkillCompatibility)
    provenance: SkillProvenance
    signature: SkillSignature | None = None

    @property
    def ref(self) -> str:
        return f"{self.metadata.skill_id}@{self.metadata.version}"
