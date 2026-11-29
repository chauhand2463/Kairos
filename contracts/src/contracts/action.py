"""Action-intent boundary: what an agent proposes, never what a worker may do."""

from __future__ import annotations

from pydantic import Field, field_validator

from contracts.base import ContractModel
from contracts.enums import ActionType, RiskLevel
from contracts.validation import (
    validate_evidence_requirement,
    validate_explicit_origin,
    validate_http_method,
    validate_id,
    validate_path,
    validate_skill_ref,
)


class Target(ContractModel):
    origin: str = Field(description="Explicit scheme://host:port")
    path: str = "/"
    method: str = "GET"

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return validate_explicit_origin(value)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_path(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)


class ActionIntent(ContractModel):
    action_id: str
    assessment_id: str
    task_id: str
    action_type: ActionType
    target: Target
    auth_profile: str
    skill_ref: str | None = None
    risk_level: RiskLevel
    purpose: str = Field(min_length=1, max_length=300)
    expected_evidence: list[str] = Field(min_length=1)
    max_attempts: int = Field(default=1, ge=1, le=5)
    timeout_seconds: int = Field(default=15, ge=1, le=120)
    scope_reference: str | None = None

    @field_validator("action_id", "assessment_id", "task_id", "auth_profile")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("skill_ref")
    @classmethod
    def _validate_skill_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_skill_ref(value)

    @field_validator("scope_reference")
    @classmethod
    def _validate_scope_reference(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("expected_evidence")
    @classmethod
    def _validate_expected_evidence(cls, values: list[str]) -> list[str]:
        return [validate_evidence_requirement(value) for value in values]
