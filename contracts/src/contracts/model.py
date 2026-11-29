"""Provider-agnostic model gateway contracts.

Provider-specific details (pricing, provider rate limits, raw response
bodies) belong in ``metadata``, never in core fields.
"""

from __future__ import annotations

from typing import Self

from pydantic import Field, JsonValue, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import AgentRole, ModelOutcome
from contracts.validation import validate_id, validate_token


class ModelRequest(ContractModel):
    request_id: str
    assessment_id: str
    task_id: str
    agent_role: AgentRole
    prompt_id: str
    prompt_version: str = Field(min_length=1, max_length=50)
    capability_requirements: list[str] = Field(min_length=1)
    system_context_ref: str | None = Field(default=None, max_length=500)
    untrusted_context_refs: list[str] = Field(default_factory=list)
    response_schema_name: str = Field(min_length=1, max_length=200)
    max_output_tokens: int = Field(default=4096, ge=1, le=200_000)
    metadata: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("request_id", "assessment_id", "task_id", "prompt_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("capability_requirements")
    @classmethod
    def _validate_capabilities(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]

    @field_validator("untrusted_context_refs")
    @classmethod
    def _validate_context_refs(cls, values: list[str]) -> list[str]:
        if any(not value.strip() for value in values):
            raise ValueError("context references must be non-empty")
        return values


class ModelResponse(ContractModel):
    response_id: str
    request_id: str
    model_profile: str = Field(min_length=1, max_length=100)
    model_id: str = Field(min_length=1, max_length=200)
    content: str = ""
    structured_output: dict[str, JsonValue] | None = None
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    latency_ms: int = Field(ge=0)
    finish_reason: str = Field(min_length=1, max_length=100)
    outcome: ModelOutcome
    metadata: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("response_id", "request_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        if (
            self.outcome is ModelOutcome.SUCCESS
            and not self.content.strip()
            and self.structured_output is None
        ):
            raise ValueError("a SUCCESS response requires content or structured output")
        return self
