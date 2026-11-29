"""Shared base model for every cross-boundary AI Hacker contract."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

CURRENT_SCHEMA_VERSION = "1.0"


class ContractModel(BaseModel):
    """Immutable, strict base for wire contracts.

    Every contract is frozen: state transitions produce a new instance.
    Unknown fields are rejected so a producer cannot smuggle data past a
    consumer that has not agreed to it.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        populate_by_name=True,
        str_strip_whitespace=True,
        validate_default=True,
        json_schema_extra={"x-schema-version": CURRENT_SCHEMA_VERSION},
    )

    schema_version: str = Field(
        default=CURRENT_SCHEMA_VERSION,
        pattern=r"^\d+\.\d+$",
        description="Contract schema version. Bump on any incompatible change.",
    )
