"""Tool-registry contracts.

A tool integration is declarative: capabilities, a non-shell install check, an
adapter key and an output format. No contract field can carry a shell command,
a credential or a target URL, so a registry entry can never become an execution
policy bypass.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import Field, JsonValue, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import RiskLevel, SeverityRating
from contracts.validation import (
    SEMVER_PATTERN,
    validate_http_method,
    validate_http_url,
    validate_id,
    validate_token,
)


class ToolKind(StrEnum):
    HTTP_ANALYZER = "HTTP_ANALYZER"
    WEB_SCANNER = "WEB_SCANNER"
    BROWSER = "BROWSER"
    API_SCANNER = "API_SCANNER"
    DNS = "DNS"
    TLS = "TLS"
    OTHER = "OTHER"


class ToolInstallCheck(ContractModel):
    """A process-free availability probe: look for these executables on PATH."""

    executables: list[str] = Field(default_factory=list)
    version_args: list[str] = Field(default_factory=list)
    expected_exit_codes: list[int] = Field(default_factory=lambda: [0])

    @field_validator("executables")
    @classmethod
    def _validate_executables(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values]
        if any(not value or "/" in value or "\\" in value for value in cleaned):
            raise ValueError("executables must be bare names resolved on PATH")
        return cleaned

    @field_validator("version_args")
    @classmethod
    def _validate_args(cls, values: list[str]) -> list[str]:
        if any(not value or "\x00" in value for value in values):
            raise ValueError("version arguments must be non-empty and NUL-free")
        return values


class ToolManifest(ContractModel):
    """A registered tool, its capabilities and its normalized output format."""

    tool_id: str
    name: str = Field(min_length=1, max_length=200)
    version: str
    kind: ToolKind
    capabilities: list[str] = Field(min_length=1)
    risk_level: RiskLevel = RiskLevel.CONTROLLED
    adapter: str
    output_format: str
    install_check: ToolInstallCheck = Field(default_factory=ToolInstallCheck)
    requires_network: bool = True
    max_concurrency: int = Field(default=1, ge=1, le=64)
    timeout_seconds: int = Field(default=300, ge=1, le=86_400)
    enabled_by_default: bool = False
    metadata: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("tool_id", "adapter", "output_format")
    @classmethod
    def _validate_tokens(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if SEMVER_PATTERN.match(value) is None:
            raise ValueError("tool version must be semver")
        return value

    @field_validator("capabilities")
    @classmethod
    def _validate_capabilities(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]

    @model_validator(mode="after")
    def _check_non_destructive(self) -> Self:
        # Tool integrations must stay at or below controlled testing. A tool
        # that can change state needs an intent, not a registry default.
        if self.risk_level is RiskLevel.STATE_CHANGING:
            raise ValueError("tool integrations may not default to STATE_CHANGING risk")
        return self


class ToolAvailability(ContractModel):
    tool_id: str
    installed: bool
    enabled: bool
    executable: str | None = None
    reason: str = ""

    @field_validator("tool_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)


class ToolIssue(ContractModel):
    """One normalized observation produced by any tool adapter.

    ``severity`` and ``confidence`` come from the tool's own report; the
    platform still requires evidence and validation before a finding advances
    to CONFIRMED. ``confidence`` therefore never defaults to CONFIRMED.
    """

    tool_id: str
    check_id: str
    title: str = Field(min_length=1, max_length=300)
    severity: SeverityRating
    confidence: str = "PROBABLE"
    url: str
    method: str = "GET"
    parameter: str | None = Field(default=None, max_length=200)
    cwe: str | None = None
    description: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)
    evidence_excerpt: str = Field(default="", max_length=2000)

    @field_validator("tool_id", "check_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        return validate_http_url(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("cwe")
    @classmethod
    def _validate_cwe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value.startswith("CWE-"):
            value = value[4:]
        if not value.isdigit() or int(value) <= 0:
            raise ValueError("cwe must be a positive CWE identifier")
        return f"CWE-{int(value)}"

    @field_validator("confidence")
    @classmethod
    def _validate_confidence(cls, value: str) -> str:
        allowed = {"CONFIRMED", "PROBABLE", "SUSPECTED", "INCONCLUSIVE"}
        if value.upper() not in allowed:
            raise ValueError("unknown confidence status")
        if value.upper() == "CONFIRMED":
            raise ValueError("a tool report can never be CONFIRMED without validation")
        return value.upper()
