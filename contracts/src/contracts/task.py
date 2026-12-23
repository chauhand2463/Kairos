"""Task envelope contract."""

from __future__ import annotations

from datetime import datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import ErrorCode, EvidenceType, RiskLevel, TaskStatus
from contracts.validation import require_aware_datetime, validate_id, validate_skill_ref


class Task(ContractModel):
    task_id: str
    assessment_id: str
    status: TaskStatus
    objective: str = Field(min_length=1, max_length=2000)
    skill_ref: str | None = None
    auth_profile_id: str
    risk_level: RiskLevel
    dependencies: list[str] = Field(default_factory=list)
    max_iterations: int = Field(default=8, ge=1, le=50)
    max_runtime_seconds: int = Field(default=300, ge=1, le=3600)
    expected_evidence: list[EvidenceType] = Field(min_length=1)
    error_code: ErrorCode | None = None
    # What this task leaves unknown, in words. A SUCCEEDED task leaves nothing.
    limitation: str | None = Field(default=None, min_length=1, max_length=1000)
    created_at: datetime
    updated_at: datetime

    @field_validator("task_id", "assessment_id", "auth_profile_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("dependencies")
    @classmethod
    def _validate_dependencies(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @field_validator("skill_ref")
    @classmethod
    def _validate_skill_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_skill_ref(value)

    @field_validator("created_at", "updated_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_status(self) -> Self:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not precede created_at")
        if self.status in (TaskStatus.FAILED, TaskStatus.BLOCKED):
            if self.error_code is None:
                raise ValueError("FAILED and BLOCKED tasks require an error_code")
        elif self.error_code is not None:
            raise ValueError("error_code is only valid for FAILED or BLOCKED tasks")
        if self.status is TaskStatus.SUCCEEDED and self.limitation is not None:
            raise ValueError("a SUCCEEDED task must not carry a limitation")
        return self
