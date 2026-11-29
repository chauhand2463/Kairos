"""Evidence record contract. Evidence exists independently of any agent."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import EvidenceType
from contracts.validation import (
    require_aware_datetime,
    validate_http_method,
    validate_http_url,
    validate_id,
    validate_semver,
)

OBJECT_REF_PATTERN = r"^object://[A-Za-z0-9][A-Za-z0-9._/-]*$"
SHA256_PATTERN = r"^[0-9a-f]{64}$"


class EvidenceTarget(ContractModel):
    url: str
    method: str = "GET"

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        return validate_http_url(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)


class EvidenceContext(ContractModel):
    auth_profile: str
    skill_id: str | None = None
    skill_version: str | None = None

    @field_validator("auth_profile")
    @classmethod
    def _validate_profile(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("skill_version")
    @classmethod
    def _validate_skill_version(cls, value: str | None) -> str | None:
        return None if value is None else validate_semver(value)

    @model_validator(mode="after")
    def _check_skill_pair(self) -> Self:
        if (self.skill_id is None) != (self.skill_version is None):
            raise ValueError("skill_id and skill_version must be provided together")
        return self


class EvidenceArtifacts(ContractModel):
    request_ref: str = Field(pattern=OBJECT_REF_PATTERN)
    response_ref: str | None = Field(default=None, pattern=OBJECT_REF_PATTERN)


class EvidenceIntegrity(ContractModel):
    algorithm: Literal["sha256"] = "sha256"
    request_hash: str = Field(pattern=SHA256_PATTERN)
    response_hash: str | None = Field(default=None, pattern=SHA256_PATTERN)


class Evidence(ContractModel):
    evidence_id: str
    assessment_id: str
    task_id: str
    type: EvidenceType
    target: EvidenceTarget
    context: EvidenceContext
    artifacts: EvidenceArtifacts
    integrity: EvidenceIntegrity
    observed_at: datetime
    redacted_ref: str | None = Field(default=None, pattern=OBJECT_REF_PATTERN)

    @field_validator("evidence_id", "assessment_id", "task_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("observed_at")
    @classmethod
    def _validate_observed_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)
