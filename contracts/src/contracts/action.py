"""Action-intent boundary: what an agent proposes, never what a worker may do."""

from __future__ import annotations

from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import ActionType, RiskLevel
from contracts.validation import (
    validate_evidence_requirement,
    validate_explicit_origin,
    validate_header_name,
    validate_http_method,
    validate_id,
    validate_parameter_name,
    validate_path,
    validate_secret_ref,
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
    body_secret_refs: dict[str, str] = Field(default_factory=dict)
    # Non-secret literal body values authored by the deterministic planner
    # (e.g. injection canaries for observed form fields). Never credential
    # values: those travel only through ``body_secret_refs``.
    body_values: dict[str, str] = Field(default_factory=dict)
    body_content_type: str = "application/json"
    header_secret_refs: dict[str, str] = Field(default_factory=dict)
    header_templates: dict[str, str] = Field(default_factory=dict)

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

    @field_validator("body_secret_refs")
    @classmethod
    def _validate_body_refs(cls, values: dict[str, str]) -> dict[str, str]:
        return {
            validate_parameter_name(name): validate_secret_ref(ref) for name, ref in values.items()
        }

    @field_validator("body_values")
    @classmethod
    def _validate_body_values(cls, values: dict[str, str]) -> dict[str, str]:
        return {validate_parameter_name(name): value for name, value in values.items()}

    @field_validator("body_content_type")
    @classmethod
    def _validate_body_content_type(cls, value: str) -> str:
        allowed = ("application/json", "application/x-www-form-urlencoded")
        if value not in allowed:
            raise ValueError(f"body_content_type must be one of {allowed}")
        return value

    @field_validator("header_secret_refs", "header_templates")
    @classmethod
    def _validate_header_maps(cls, values: dict[str, str]) -> dict[str, str]:
        return {validate_header_name(name): value for name, value in values.items()}

    @model_validator(mode="after")
    def _check_secret_maps(self) -> Self:
        unknown_templates = set(self.header_templates) - set(self.header_secret_refs)
        if unknown_templates:
            raise ValueError("header_templates must only name headers with secret references")
        for template in self.header_templates.values():
            if "{value}" not in template:
                raise ValueError("header templates must contain a '{value}' placeholder")
            if "\r" in template or "\n" in template:
                raise ValueError("header templates must not contain line breaks")
        if self.body_values and self.body_secret_refs:
            raise ValueError(
                "an intent carries either literal body values or credential references, never both"
            )
        return self
