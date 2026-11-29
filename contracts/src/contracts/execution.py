"""Execution result contract: what an isolated worker actually did."""

from __future__ import annotations

from datetime import datetime
from typing import Self

from pydantic import Field, JsonValue, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import ErrorCode, ExecutionStatus
from contracts.validation import require_aware_datetime, validate_id

OBJECT_REF_PATTERN = r"^object://[A-Za-z0-9][A-Za-z0-9._/-]*$"


class ExecutionResult(ContractModel):
    execution_id: str
    action_id: str
    assessment_id: str
    task_id: str
    status: ExecutionStatus
    error_code: ErrorCode | None = None
    started_at: datetime
    finished_at: datetime
    http_status: int | None = Field(default=None, ge=100, le=599)
    request_ref: str | None = Field(default=None, pattern=OBJECT_REF_PATTERN)
    response_ref: str | None = Field(default=None, pattern=OBJECT_REF_PATTERN)
    evidence_refs: list[str] = Field(default_factory=list)
    worker_id: str
    metadata: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("execution_id", "action_id", "assessment_id", "task_id", "worker_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @field_validator("started_at", "finished_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        if self.status is ExecutionStatus.SUCCEEDED:
            if self.error_code is not None:
                raise ValueError("successful executions must not carry an error_code")
        elif (
            self.status in (ExecutionStatus.FAILED, ExecutionStatus.BLOCKED)
            and self.error_code is None
        ):
            raise ValueError("failed or blocked executions require an error_code")
        return self
