"""Proxy traffic records for Burp Suite-style HTTP history.

Every exchange that passes through the egress proxy is recorded here so
operators can inspect request and response details just like a real proxy.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import Decision
from contracts.validation import validate_id


class ProxyExchange(ContractModel):
    """One captured request/response exchange through the egress proxy."""

    exchange_id: str
    assessment_id: str
    action_id: str | None = None
    method: str
    url: str
    status_code: int | None = None
    response_time_ms: int | None = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body_b64: str | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_b64: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    decision: Decision = Decision.ALLOW
    error_code: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("exchange_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("action_id")
    @classmethod
    def _validate_action_id(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)


class ProxyTrafficList(ContractModel):
    """Paginated list of captured proxy exchanges."""

    items: list[ProxyExchange] = Field(default_factory=list)
    total: int = Field(ge=0)
    limit: int = Field(ge=1, default=100)
    offset: int = Field(ge=0, default=0)

    @model_validator(mode="after")
    def _check_limit_offset(self) -> Self:
        if self.limit < 1:
            raise ValueError("limit must be >= 1")
        if self.offset < 0:
            raise ValueError("offset must be >= 0")
        return self


__all__ = ["ProxyExchange", "ProxyTrafficList"]
