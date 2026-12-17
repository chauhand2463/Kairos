"""Evidence-backed attack-surface inventory contracts.

These models were extracted from ``contracts.api_models`` so reporting contracts
can embed the inventory without importing API DTOs (which would create a cycle).
They are unchanged in shape: additive move only.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import Field, field_validator

from contracts.base import ContractModel
from contracts.enums import ParameterLocation, ParameterType
from contracts.validation import (
    require_aware_datetime,
    validate_absolute_http_url,
    validate_http_method,
    validate_id,
    validate_parameter_name,
    validate_path,
    validate_token,
)


class InventoryRoute(ContractModel):
    """A normalized route derived only from verified response artifacts."""

    method: str
    path_template: str
    observed_url: str = Field(min_length=1, max_length=2000)
    evidence_ref: str | None = None
    first_seen_at: datetime

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("path_template")
    @classmethod
    def _validate_template(cls, value: str) -> str:
        return validate_path(value)

    @field_validator("observed_url")
    @classmethod
    def _validate_observed_url(cls, value: str) -> str:
        return validate_absolute_http_url(value)

    @field_validator("evidence_ref")
    @classmethod
    def _validate_evidence_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("first_seen_at")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class InventoryParameter(ContractModel):
    """A route parameter observed in evidence, never generated from a guess."""

    route_method: str
    route_path_template: str
    name: str = Field(min_length=1, max_length=200)
    location: ParameterLocation
    observed_type: ParameterType
    source: str
    owning_profile: str
    evidence_ref: str | None = None
    first_seen_at: datetime

    @field_validator("route_method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("route_path_template")
    @classmethod
    def _validate_template(cls, value: str) -> str:
        return validate_path(value)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return validate_parameter_name(value)

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("owning_profile")
    @classmethod
    def _validate_profile(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("evidence_ref")
    @classmethod
    def _validate_evidence_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("first_seen_at")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class InventoryForm(ContractModel):
    """An HTML form observed in verified response bytes."""

    method: str
    action_url: str = Field(min_length=1, max_length=2000)
    path_template: str
    field_names: list[str] = Field(default_factory=list, max_length=64)
    owning_profile: str
    evidence_ref: str | None = None
    first_seen_at: datetime

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("action_url")
    @classmethod
    def _validate_action_url(cls, value: str) -> str:
        return validate_absolute_http_url(value)

    @field_validator("path_template")
    @classmethod
    def _validate_template(cls, value: str) -> str:
        return validate_path(value)

    @field_validator("field_names")
    @classmethod
    def _validate_field_names(cls, values: list[str]) -> list[str]:
        return [validate_parameter_name(value) for value in values]

    @field_validator("owning_profile")
    @classmethod
    def _validate_profile(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("evidence_ref")
    @classmethod
    def _validate_evidence_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("first_seen_at")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class InventoryObject(ContractModel):
    """An object identifier first observed by a specific role or profile."""

    object_type: str
    object_value: str = Field(min_length=1, max_length=1000)
    owning_profile: str
    evidence_ref: str | None = None
    created_at: datetime

    @field_validator("object_type")
    @classmethod
    def _validate_type(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("owning_profile")
    @classmethod
    def _validate_profile(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("evidence_ref")
    @classmethod
    def _validate_evidence_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("created_at")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class InventorySnapshot(ContractModel):
    """Typed read-only view of the evidence-backed discovery inventory."""

    assessment_id: str
    routes: list[InventoryRoute] = Field(default_factory=list)
    parameters: list[InventoryParameter] = Field(default_factory=list)
    forms: list[InventoryForm] = Field(default_factory=list)
    objects: list[InventoryObject] = Field(default_factory=list)

    @field_validator("assessment_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)
