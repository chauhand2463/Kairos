"""Append-only audit event contract with hash-chain fields."""

from __future__ import annotations

from datetime import datetime

from pydantic import Field, JsonValue, field_validator

from contracts.base import ContractModel
from contracts.validation import require_aware_datetime, validate_id

GENESIS_HASH = "0" * 64
SHA256_PATTERN = r"^[0-9a-f]{64}$"
EVENT_TYPE_PATTERN = r"^[A-Z][A-Z0-9_]*$"


class AuditEvent(ContractModel):
    event_id: str
    assessment_id: str | None = None
    event_type: str = Field(pattern=EVENT_TYPE_PATTERN, max_length=100)
    actor: str = Field(min_length=1, max_length=200)
    action: str = Field(min_length=1, max_length=200)
    decision: str | None = Field(default=None, max_length=100)
    policy_version: str | None = Field(default=None, max_length=100)
    payload: dict[str, JsonValue] = Field(default_factory=dict)
    timestamp: datetime
    prev_hash: str = Field(default=GENESIS_HASH, pattern=SHA256_PATTERN)
    hash: str = Field(pattern=SHA256_PATTERN)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("assessment_id")
    @classmethod
    def _validate_assessment_id(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)
