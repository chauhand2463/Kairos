"""Deterministic policy-decision contract."""

from __future__ import annotations

from datetime import datetime

from pydantic import Field, field_validator

from contracts.base import ContractModel
from contracts.enums import Decision
from contracts.validation import require_aware_datetime, validate_id


class PolicyDecision(ContractModel):
    decision_id: str
    intent_id: str
    assessment_id: str
    decision: Decision
    reasons: list[str] = Field(min_length=1)
    policy_version: str = Field(min_length=1, max_length=100)
    decided_at: datetime

    @field_validator("decision_id", "intent_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("reasons")
    @classmethod
    def _validate_reasons(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values]
        if any(not value for value in cleaned):
            raise ValueError("policy reasons must be non-empty")
        return cleaned

    @field_validator("decided_at")
    @classmethod
    def _validate_decided_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)
