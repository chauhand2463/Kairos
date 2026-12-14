"""Hypothesis, finding and validation-result contracts.

A finding is never Confirmed on an agent's say-so: the contract itself
refuses a Confirmed finding without verified proof and evidence.
"""

from __future__ import annotations

from datetime import datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import ConfidenceStatus, SeverityRating
from contracts.validation import (
    require_aware_datetime,
    validate_http_method,
    validate_http_url,
    validate_id,
    validate_parameter_name,
    validate_skill_ref,
    validate_token,
)


class Hypothesis(ContractModel):
    hypothesis_id: str
    assessment_id: str
    task_id: str
    statement: str = Field(min_length=1, max_length=2000)
    status: ConfidenceStatus = ConfidenceStatus.SUSPECTED
    evidence_refs: list[str] = Field(default_factory=list)
    skill_ref: str | None = None
    created_at: datetime

    @field_validator("hypothesis_id", "assessment_id", "task_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @field_validator("skill_ref")
    @classmethod
    def _validate_skill_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_skill_ref(value)

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_confirmed(self) -> Self:
        if self.status is ConfidenceStatus.CONFIRMED and not self.evidence_refs:
            raise ValueError("a CONFIRMED hypothesis requires evidence references")
        return self


class FindingClassification(ContractModel):
    cwe: str = Field(pattern=r"^CWE-[1-9]\d{0,5}$")
    owasp_category: str = Field(min_length=1, max_length=200)


class FindingSeverity(ContractModel):
    rating: SeverityRating
    cvss_version: str | None = Field(default=None, max_length=20)
    score: float | None = Field(default=None, ge=0, le=10)
    rationale: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _check_score(self) -> Self:
        if self.score is not None and self.cvss_version is None:
            raise ValueError("a CVSS score requires an explicit cvss_version")
        return self


class FindingConfidence(ContractModel):
    status: ConfidenceStatus
    score: float | None = Field(default=None, ge=0, le=100)


class FindingAffected(ContractModel):
    url: str
    method: str = "GET"
    parameter: str | None = Field(default=None, max_length=200)

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        return validate_http_url(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)


class FindingProof(ContractModel):
    evidence_refs: list[str] = Field(min_length=1)
    reproduction_steps: list[str] = Field(default_factory=list)
    verified: bool = False

    @field_validator("evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]


class FindingRemediation(ContractModel):
    summary: str = Field(min_length=1, max_length=4000)


class Finding(ContractModel):
    finding_id: str
    assessment_id: str
    title: str = Field(min_length=1, max_length=300)
    classification: FindingClassification
    severity: FindingSeverity
    confidence: FindingConfidence
    affected: FindingAffected
    proof: FindingProof
    remediation: FindingRemediation

    @field_validator("finding_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @model_validator(mode="after")
    def _check_confirmation(self) -> Self:
        if self.confidence.status is ConfidenceStatus.CONFIRMED:
            if not self.proof.verified:
                raise ValueError("a CONFIRMED finding requires independently verified proof")
            if not self.proof.evidence_refs:
                raise ValueError("a CONFIRMED finding requires evidence references")
        return self


class DifferentialControl(ContractModel):
    """A paired test/control request that can independently confirm a signal.

    Both references must resolve to integrity-verified HTTP evidence from the
    same assessment. The marker is the exact observation that made the test
    probable; a validator requires it in the test artifact and its absence in
    the control artifact before returning ``CONFIRMED``.
    """

    candidate_id: str
    assessment_id: str
    check_id: str
    test_evidence_ref: str
    control_evidence_ref: str
    marker: str = Field(min_length=1, max_length=500)
    parameter: str | None = Field(default=None, max_length=200)

    @field_validator("candidate_id", "assessment_id", "test_evidence_ref", "control_evidence_ref")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("check_id")
    @classmethod
    def _validate_check_id(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("parameter")
    @classmethod
    def _validate_parameter(cls, value: str | None) -> str | None:
        return None if value is None else validate_parameter_name(value)


class ValidationResult(ContractModel):
    candidate_id: str
    validator: str = Field(min_length=1, max_length=200)
    checks: dict[str, bool] = Field(min_length=1)
    markers_matched: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    verdict: ConfidenceStatus
    reasons: list[str] = Field(default_factory=list)

    @field_validator("candidate_id")
    @classmethod
    def _validate_candidate_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @model_validator(mode="after")
    def _check_verdict(self) -> Self:
        if self.verdict is ConfidenceStatus.CONFIRMED and not self.evidence_refs:
            raise ValueError("a CONFIRMED validation requires evidence references")
        return self
