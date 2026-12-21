"""Contracts between the control plane and the tool runner (ADR 017).

The runner is a separate Rust service. A job names an approved tool and typed
inputs; the command line is built by the runner and is never part of a contract.
The grant token travels in a header and is never part of these bodies.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.asm import IMAGE_DIGEST_PATTERN
from contracts.base import ContractModel
from contracts.enums import RunnerOutcome
from contracts.evidence import SHA256_PATTERN
from contracts.validation import (
    require_aware_datetime,
    validate_id,
    validate_semver,
    validate_token,
)

MAX_TOOL_INPUTS = 1000
MAX_TOOL_OUTPUT_BYTES = 8_000_000
MAX_TOOL_SECONDS = 3000


class ToolJob(ContractModel):
    """One approved tool run, ready to start."""

    tool_run_id: str
    tool_id: str
    # Hostnames or origins, already checked against the engagement.
    inputs: list[str] = Field(min_length=1, max_length=MAX_TOOL_INPUTS)
    requests_per_second: int = Field(ge=1, le=1000)
    concurrency: int = Field(ge=1, le=100)
    timeout_seconds: int = Field(ge=1, le=MAX_TOOL_SECONDS)
    max_output_bytes: int = Field(ge=1, le=MAX_TOOL_OUTPUT_BYTES)

    @field_validator("tool_run_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("tool_id")
    @classmethod
    def _validate_tool_id(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("inputs")
    @classmethod
    def _validate_inputs(cls, values: list[str]) -> list[str]:
        for value in values:
            # One input per line: a line break would smuggle in a second one.
            if not 1 <= len(value) <= 2000 or value.startswith("-") or not value.isascii():
                raise ValueError("tool inputs must be short ASCII text without a leading dash")
            if any(not 0x20 < ord(character) < 0x7F for character in value):
                raise ValueError("tool inputs must not contain spaces or control characters")
        return values


class GatewayReport(ContractModel):
    """The gateway's closing count for one session."""

    grant_id: str
    complete: bool
    completed: int = Field(ge=0)
    denied: int = Field(ge=0)
    unresolved: int = Field(ge=0)
    failed: int = Field(ge=0)
    truncated: int = Field(ge=0)
    unrecorded: int = Field(ge=0)

    @field_validator("grant_id")
    @classmethod
    def _validate_grant_id(cls, value: str) -> str:
        return validate_id(value)

    @model_validator(mode="after")
    def _check_complete(self) -> Self:
        if self.complete and self.denied + self.failed + self.truncated + self.unrecorded:
            raise ValueError("a session with denied or lost traffic is not complete")
        return self


class ToolJobResult(ContractModel):
    """What the runner saw. The control plane decides what it means."""

    tool_run_id: str
    tool_version: str
    image_digest: str = Field(pattern=IMAGE_DIGEST_PATTERN)
    outcome: RunnerOutcome
    exit_code: int | None = None
    started_at: datetime
    finished_at: datetime
    output_base64: str = Field(default="", max_length=(MAX_TOOL_OUTPUT_BYTES + 2) // 3 * 4)
    output_sha256: str = Field(pattern=SHA256_PATTERN)
    # None when the session could not be closed: its traffic is then unknown.
    gateway_report: GatewayReport | None = None
    detail: str | None = Field(default=None, min_length=1, max_length=500)

    @field_validator("tool_run_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("tool_version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        return validate_semver(value)

    @field_validator("started_at", "finished_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        if self.outcome is not RunnerOutcome.EXITED and self.detail is None:
            raise ValueError("a run that did not exit by itself must say what went wrong")
        if self.outcome is RunnerOutcome.NOT_STARTED and (
            self.exit_code is not None or self.output_base64
        ):
            raise ValueError("a tool that never started has no exit code or output")
        return self

    def output(self) -> bytes:
        try:
            return base64.b64decode(self.output_base64, validate=True)
        except binascii.Error as exc:
            raise ValueError("output_base64 is not valid base64") from exc
