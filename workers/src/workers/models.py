"""Wire models for the isolated worker and egress proxy control plane."""

from __future__ import annotations

from typing import Any, Self

from pydantic import Field, field_validator, model_validator

from contracts.assessment import AuthProfile
from contracts.base import ContractModel
from contracts.policy import PolicyDecision
from contracts.validation import validate_explicit_origin, validate_id


class PreflightRequest(ContractModel):
    assessment_id: str
    origin: str
    # Short-lived proxy token minted by the runner for this exact destination.
    # None keeps the legacy worker-side signing path.
    proxy_token: str | None = None

    @field_validator("assessment_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return validate_explicit_origin(value)


class ForwardRequest(ContractModel):
    assessment_id: str
    intent: dict[str, Any]
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str | None = None

    @field_validator("assessment_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @model_validator(mode="after")
    def _check_body(self) -> Self:
        if self.body_b64 is not None:
            import base64
            import binascii

            try:
                base64.b64decode(self.body_b64, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ValueError("body_b64 must be valid base64") from exc
        return self


class ExecuteRequest(ContractModel):
    intent: dict[str, Any]
    # Runner-minted proxy token for the intent's destination (see PreflightRequest).
    proxy_token: str | None = None


class AuthenticateRequest(ContractModel):
    assessment_id: str
    profile: AuthProfile
    # Runner-minted proxy token for the login URL's origin.
    proxy_token: str | None = None

    @field_validator("assessment_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @model_validator(mode="after")
    def _check_assessment(self) -> Self:
        if self.profile.assessment_id != self.assessment_id:
            raise ValueError("profile assessment_id does not match the request")
        return self


class ForwardResponse(ContractModel):
    decision: PolicyDecision
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str | None = None
    request_b64: str
    response_b64: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    redirect_chain: list[str] = Field(default_factory=list)
    error_code: str | None = None
