"""Contracts between the tool gateway and the control plane (ADR 016).

The gateway is a separate Rust service. It asks one question per DNS lookup or
web request and enforces the answer; it never evaluates engagement rules. The
grant token travels in a header and is never part of these bodies.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import Decision, GatewayOutcome, ToolCapability
from contracts.evidence import SHA256_PATTERN
from contracts.validation import require_aware_datetime, validate_id


class GatewaySession(ContractModel):
    """What a valid grant lets the gateway open for one tool run."""

    grant_id: str
    assessment_id: str
    tool_id: str
    capability: ToolCapability
    max_concurrent_requests: int = Field(ge=1, le=100)
    expires_at: datetime

    @field_validator("grant_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("expires_at")
    @classmethod
    def _validate_expires_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class GatewayDnsQuery(ContractModel):
    name: str = Field(min_length=1, max_length=253)
    record_type: str = Field(pattern=r"^[A-Z0-9]{1,16}$")


class GatewayWebRequest(ContractModel):
    """One proposed request.

    The gateway asks twice. Without ``resolved_ips`` it asks whether it may look
    the host up, so a forbidden name never reaches a resolver. With them it asks
    whether it may connect; only that answer reserves a request.
    """

    method: str = Field(pattern=r"^[A-Z]{1,16}$")
    scheme: Literal["http", "https"]
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    # Path only: a query string may carry secrets and never decides scope.
    path: str = Field(min_length=1, max_length=8000, pattern=r"^/[^?#]*$")
    resolved_ips: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("resolved_ips")
    @classmethod
    def _validate_ips(cls, values: list[str]) -> list[str]:
        return [str(ipaddress.ip_address(value)) for value in values]


class GatewayQuestion(ContractModel):
    """Exactly one proposed lookup or web request."""

    dns: GatewayDnsQuery | None = None
    web: GatewayWebRequest | None = None

    @model_validator(mode="after")
    def _check_exactly_one(self) -> Self:
        if (self.dns is None) == (self.web is None):
            raise ValueError("a gateway question must contain exactly one of dns or web")
        return self


class GatewayVerdict(ContractModel):
    """The policy answer. ``wait_ms`` is the reserved rate-limit slot."""

    decision_id: str
    decision: Decision
    reasons: list[str] = Field(min_length=1)
    wait_ms: int = Field(default=0, ge=0)

    @field_validator("decision_id")
    @classmethod
    def _validate_decision_id(cls, value: str) -> str:
        return validate_id(value)


class GatewayResult(ContractModel):
    """What happened after an allowed request. Only COMPLETED is a full answer."""

    decision_id: str
    outcome: GatewayOutcome
    http_status: int | None = Field(default=None, ge=100, le=599)
    bytes_received: int = Field(default=0, ge=0)
    connected_ip: str | None = None
    tls_certificate_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)
    duration_ms: int = Field(ge=0)
    detail: str | None = Field(default=None, min_length=1, max_length=500)

    @field_validator("decision_id")
    @classmethod
    def _validate_decision_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("connected_ip")
    @classmethod
    def _validate_connected_ip(cls, value: str | None) -> str | None:
        return None if value is None else str(ipaddress.ip_address(value))

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        if self.outcome is not GatewayOutcome.COMPLETED and self.detail is None:
            raise ValueError("an incomplete result must say what went wrong")
        return self
