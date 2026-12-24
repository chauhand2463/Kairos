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

from contracts.asm import IMAGE_DIGEST_PATTERN, canonical_asset_key
from contracts.base import ContractModel
from contracts.enums import AssetKind, RunnerOutcome
from contracts.evidence import SHA256_PATTERN
from contracts.validation import (
    require_aware_datetime,
    validate_http_method,
    validate_id,
    validate_path,
    validate_semver,
    validate_token,
    validate_url_path,
)

MAX_TOOL_INPUTS = 1000
MAX_TOOL_OUTPUT_BYTES = 8_000_000
MAX_TOOL_SECONDS = 3000
MAX_TOOL_RECORDS = 20_000
MAX_CRAWL_PAGES = 5000


class CrawlLimits(ContractModel):
    """Where a crawler may go on the job's origin, and how far (ADR 020)."""

    allowed_paths: list[str] = Field(min_length=1)
    excluded_paths: list[str] = Field(default_factory=list)
    max_depth: int = Field(ge=1, le=20)
    max_pages: int = Field(ge=1, le=MAX_CRAWL_PAGES)

    @field_validator("allowed_paths", "excluded_paths")
    @classmethod
    def _validate_paths(cls, values: list[str]) -> list[str]:
        return [validate_path(value) for value in values]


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
    # Domains below which dnsx also asks for random names (ADR 019). A zone that
    # answers for a name nobody created answers for every name.
    wildcard_zones: list[str] = Field(default_factory=list, max_length=MAX_TOOL_INPUTS)
    # Only for a crawler, which then gets exactly one origin.
    crawl: CrawlLimits | None = None

    @field_validator("wildcard_zones")
    @classmethod
    def _validate_zones(cls, values: list[str]) -> list[str]:
        zones = [canonical_asset_key(AssetKind.HOSTNAME, value) for value in values]
        if len(set(zones)) != len(zones):
            raise ValueError("wildcard_zones must not repeat a zone")
        return zones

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

    @model_validator(mode="after")
    def _check_crawl(self) -> Self:
        if self.crawl is not None and len(self.inputs) != 1:
            raise ValueError("a crawl starts from exactly one origin")
        return self


def _plain(value: str | None) -> str | None:
    """Text from a target. PostgreSQL cannot store NUL, and no control character
    belongs in a title or header value."""

    if value is not None and any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value):
        raise ValueError("text must not contain control characters")
    return value


class FoundHost(ContractModel):
    """A passive source knows this name. That does not prove that it exists."""

    host: str
    sources: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        return canonical_asset_key(AssetKind.HOSTNAME, value)

    @field_validator("sources")
    @classmethod
    def _validate_sources(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class DnsAnswer(ContractModel):
    """What DNS said about one name.

    ``status`` belongs to the tool's last query only, so a name with addresses
    can still carry a failure. ``aliases`` is the CNAME chain, nearest first.
    """

    host: str
    status: str = Field(pattern=r"^[A-Z0-9]{1,20}$")
    ttl: int | None = Field(default=None, ge=0, le=2**32 - 1)
    addresses: list[str] = Field(default_factory=list, max_length=64)
    aliases: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        return canonical_asset_key(AssetKind.HOSTNAME, value)

    @field_validator("addresses")
    @classmethod
    def _validate_addresses(cls, values: list[str]) -> list[str]:
        return [canonical_asset_key(AssetKind.IP_ADDRESS, value) for value in values]

    @field_validator("aliases")
    @classmethod
    def _validate_aliases(cls, values: list[str]) -> list[str]:
        return [canonical_asset_key(AssetKind.HOSTNAME, value) for value in values]


class WebAnswer(ContractModel):
    """An HTTP answer. Every text field was written by the target."""

    origin: str
    status_code: int = Field(ge=100, le=599)
    title: str | None = Field(default=None, min_length=1, max_length=300)
    web_server: str | None = Field(default=None, min_length=1, max_length=300)
    content_type: str | None = Field(default=None, min_length=1, max_length=300)
    # Without query and fragment, which may hold a token.
    location: str | None = Field(default=None, min_length=1, max_length=300, pattern=r"^[^?#]*$")
    technologies: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return canonical_asset_key(AssetKind.WEB_ORIGIN, value)

    @field_validator("title", "web_server", "content_type", "location")
    @classmethod
    def _validate_text(cls, value: str | None) -> str | None:
        return _plain(value)

    @field_validator("technologies")
    @classmethod
    def _validate_technologies(cls, values: list[str]) -> list[str]:
        for value in values:
            if not 1 <= len(value) <= 200:
                raise ValueError("a technology must have between 1 and 200 characters")
            _plain(value)
        return values


def _names(values: list[str]) -> list[str]:
    """Parameter names, never their values: a value may be a secret."""

    for value in values:
        if not 1 <= len(value) <= 200:
            raise ValueError("a parameter name must have between 1 and 200 characters")
        _plain(value)
    return values


class PageForm(ContractModel):
    """An HTML form on a page. It is never submitted."""

    method: str
    # Without query and fragment.
    origin: str
    path: str
    fields: list[str] = Field(default_factory=list, max_length=200)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return canonical_asset_key(AssetKind.WEB_ORIGIN, value)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_url_path(value)

    @field_validator("fields")
    @classmethod
    def _validate_fields(cls, values: list[str]) -> list[str]:
        return _names(values)


class PageAnswer(ContractModel):
    """One address a crawler found on its origin.

    The crawler follows redirects by itself, so ``status_code`` may belong to
    another page. The gateway's audit events know better.
    """

    origin: str
    path: str
    method: str
    # None: found, but there was no answer.
    status_code: int | None = Field(default=None, ge=100, le=599)
    parameters: list[str] = Field(default_factory=list, max_length=200)
    # The page that led here, without query and fragment.
    linked_from: str | None = Field(
        default=None, min_length=1, max_length=2300, pattern=r"^[!-~]*$"
    )
    # Found at the depth limit, so not visited.
    too_deep: bool = False
    forms: list[PageForm] = Field(default_factory=list, max_length=100)

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return canonical_asset_key(AssetKind.WEB_ORIGIN, value)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_url_path(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("parameters")
    @classmethod
    def _validate_parameters(cls, values: list[str]) -> list[str]:
        return _names(values)


class ToolRecord(ContractModel):
    """One line of a tool's output, read by the runner. Exactly one part is set."""

    # Counted from 1 in the stored output, so every fact leads back to its source.
    line: int = Field(ge=1)
    found: FoundHost | None = None
    dns: DnsAnswer | None = None
    web: WebAnswer | None = None
    page: PageAnswer | None = None

    @model_validator(mode="after")
    def _check_exactly_one(self) -> Self:
        parts = (self.found, self.dns, self.web, self.page)
        if sum(part is not None for part in parts) != 1:
            raise ValueError("a tool record must contain exactly one of found, dns, web or page")
        return self


class WildcardProbe(ContractModel):
    """A random name the runner made up. Its records describe the zone, not a host."""

    zone: str
    host: str

    @field_validator("zone", "host")
    @classmethod
    def _validate_names(cls, value: str) -> str:
        return canonical_asset_key(AssetKind.HOSTNAME, value)

    @model_validator(mode="after")
    def _check_parent(self) -> Self:
        if self.host.partition(".")[2] != self.zone:
            raise ValueError("a wildcard probe must be directly below its zone")
        return self


class GatewayReport(ContractModel):
    """The gateway's closing count for one session."""

    grant_id: str
    complete: bool
    completed: int = Field(ge=0)
    denied: int = Field(ge=0)
    unresolved: int = Field(ge=0)
    # Like an unresolved name, an answer about the target and not a gap.
    refused: int = Field(default=0, ge=0)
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
    records: list[ToolRecord] = Field(default_factory=list, max_length=MAX_TOOL_RECORDS)
    # Lines that are not a valid record, or answer a question nobody asked.
    records_rejected: int = Field(default=0, ge=0)
    wildcard_probes: list[WildcardProbe] = Field(
        default_factory=list, max_length=MAX_TOOL_INPUTS * 2
    )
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
        lines = [record.line for record in self.records]
        if lines != sorted(set(lines)):
            raise ValueError("records must follow the output, one per line")
        return self

    def output(self) -> bytes:
        try:
            return base64.b64decode(self.output_base64, validate=True)
        except binascii.Error as exc:
            raise ValueError("output_base64 is not valid base64") from exc
