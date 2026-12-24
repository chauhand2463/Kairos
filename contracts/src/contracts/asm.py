"""Attack-surface mapping contracts (ADR 014).

An ``Asset`` is an identity. An ``AssetObservation`` is what one tool run
reported about it at one moment, so history is kept instead of overwritten.
Asset and relationship ids are derived from their content: a retried tool run
produces the same ids and therefore no duplicates.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime
from typing import Self
from urllib.parse import urlsplit

from pydantic import Field, JsonValue, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import (
    AssetKind,
    AssetState,
    EndpointSource,
    ErrorCode,
    RelationshipBasis,
    RelationshipType,
    ScopeStatus,
    ToolRunStatus,
)
from contracts.evidence import OBJECT_REF_PATTERN, SHA256_PATTERN
from contracts.validation import (
    normalize_hostname,
    require_aware_datetime,
    validate_explicit_origin,
    validate_http_method,
    validate_id,
    validate_semver,
    validate_token,
    validate_url_path,
)

IMAGE_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"


def _canonical_ip(value: str) -> str:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            raise ValueError("IP address must not carry a zone identifier")
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
    return str(address)


def _canonical_origin(value: str) -> str:
    parts = urlsplit(validate_explicit_origin(value))
    raw_host = parts.hostname or ""
    try:
        host = _canonical_ip(raw_host)
    except ValueError:
        host = normalize_hostname(raw_host)
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme.lower()}://{host}:{parts.port}"


def canonical_asset_key(kind: AssetKind, value: str) -> str:
    """Return the one spelling used to match an asset across tools."""

    if kind is AssetKind.HOSTNAME:
        return normalize_hostname(value)
    if kind is AssetKind.IP_ADDRESS:
        return _canonical_ip(value)
    if kind is AssetKind.WEB_ORIGIN:
        return _canonical_origin(value)
    # Product name only; a version belongs to the observation, not the identity.
    name = " ".join(value.split()).casefold()
    if not name or not name.isprintable():
        raise ValueError("technology name must be non-empty printable text")
    return name


def _derived_id(prefix: str, *parts: str) -> str:
    encoded = json.dumps(parts, separators=(",", ":")).encode("utf-8")
    return f"{prefix}_{hashlib.sha256(encoded).hexdigest()[:32]}"


def asset_id_for(engagement_id: str, kind: AssetKind, value: str) -> str:
    """Deterministic asset id, scoped to one engagement."""

    return _derived_id("ast", engagement_id, kind.value, canonical_asset_key(kind, value))


def relationship_id_for(
    engagement_id: str,
    relationship_type: RelationshipType,
    from_asset_id: str,
    to_asset_id: str,
) -> str:
    """Deterministic, directed relationship id, scoped to one engagement."""

    return _derived_id("rel", engagement_id, relationship_type.value, from_asset_id, to_asset_id)


def endpoint_id_for(assessment_id: str, origin: str, method: str, path: str) -> str:
    """Deterministic endpoint id, scoped to one assessment."""

    key = canonical_asset_key(AssetKind.WEB_ORIGIN, origin)
    return _derived_id("wep", assessment_id, key, method, path)


class Asset(ContractModel):
    """One canonical thing on the attack surface of one engagement."""

    asset_id: str
    engagement_id: str
    kind: AssetKind
    canonical_key: str = Field(min_length=1, max_length=2000)
    state: AssetState = AssetState.CANDIDATE
    scope_status: ScopeStatus = ScopeStatus.UNKNOWN
    first_seen_at: datetime
    last_seen_at: datetime

    @field_validator("asset_id", "engagement_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_identity(self) -> Self:
        if canonical_asset_key(self.kind, self.canonical_key) != self.canonical_key:
            raise ValueError("canonical_key is not in canonical form")
        if self.asset_id != asset_id_for(self.engagement_id, self.kind, self.canonical_key):
            raise ValueError("asset_id must be derived from engagement, kind and canonical_key")
        if self.last_seen_at < self.first_seen_at:
            raise ValueError("last_seen_at must not precede first_seen_at")
        return self


class ToolRun(ContractModel):
    """One policy-checked run of a pinned tool, and the output it stored.

    ``options`` are typed adapter inputs, never a command line.
    """

    tool_run_id: str
    engagement_id: str
    assessment_id: str
    task_id: str
    policy_decision_id: str
    tool_id: str
    tool_version: str
    image_digest: str = Field(pattern=IMAGE_DIGEST_PATTERN)
    options: dict[str, str | int | bool] = Field(default_factory=dict)
    status: ToolRunStatus
    started_at: datetime
    finished_at: datetime
    exit_code: int | None = None
    output_ref: str | None = Field(default=None, pattern=OBJECT_REF_PATTERN)
    output_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)
    records_parsed: int = Field(default=0, ge=0)
    records_rejected: int = Field(default=0, ge=0)
    output_truncated: bool = False
    error_code: ErrorCode | None = None
    limitation: str | None = Field(default=None, min_length=1, max_length=1000)

    @field_validator(
        "tool_run_id", "engagement_id", "assessment_id", "task_id", "policy_decision_id"
    )
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("tool_id")
    @classmethod
    def _validate_tool_id(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("tool_version")
    @classmethod
    def _validate_tool_version(cls, value: str) -> str:
        return validate_semver(value)

    @field_validator("options")
    @classmethod
    def _validate_options(cls, values: dict[str, str | int | bool]) -> dict[str, str | int | bool]:
        return {validate_token(key): value for key, value in values.items()}

    @field_validator("started_at", "finished_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        if (self.output_ref is None) != (self.output_sha256 is None):
            raise ValueError("output_ref and output_sha256 must be provided together")
        if self.records_parsed and self.output_ref is None:
            raise ValueError("parsed records require stored output")
        if self.status is ToolRunStatus.SUCCEEDED:
            if self.exit_code != 0 or self.output_ref is None:
                raise ValueError("a SUCCEEDED run requires exit code 0 and stored output")
            if self.output_truncated or self.records_rejected:
                raise ValueError("truncated or partly rejected output must be PARTIAL")
            if self.error_code is not None or self.limitation is not None:
                raise ValueError("a SUCCEEDED run must not carry an error or limitation")
            return self
        if self.limitation is None:
            raise ValueError("a run that did not succeed must state a limitation")
        if self.status is ToolRunStatus.PARTIAL:
            if self.output_ref is None:
                raise ValueError("a PARTIAL run requires stored output")
        elif self.status is not ToolRunStatus.CANCELLED and self.error_code is None:
            raise ValueError("failed, timed-out and blocked runs require an error_code")
        if self.status is ToolRunStatus.BLOCKED and (
            self.exit_code is not None or self.output_ref is not None
        ):
            raise ValueError("a BLOCKED run never started and cannot have output")
        return self


class AssetObservation(ContractModel):
    """What one tool run reported about one asset at one moment."""

    observation_id: str
    engagement_id: str
    asset_id: str
    tool_run_id: str
    source: str
    observed_at: datetime
    raw_value: str = Field(min_length=1, max_length=2000)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    confidence: float = Field(ge=0, le=1)

    @field_validator("observation_id", "engagement_id", "asset_id", "tool_run_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("observed_at")
    @classmethod
    def _validate_observed_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class WebEndpoint(ContractModel):
    """An address that a crawler found on one web origin (ADR 020).

    It is a lead, not evidence, and the scan does not test it. Parameters are
    names only. ``status_code`` is None when nobody has asked for the address.
    """

    endpoint_id: str
    engagement_id: str
    assessment_id: str
    asset_id: str
    # The last run that reported it, and the line in that run's output.
    tool_run_id: str
    line: int = Field(ge=1)
    origin: str
    method: str
    path: str
    source: EndpointSource
    linked_from: str | None = Field(default=None, min_length=1, max_length=2300)
    parameters: list[str] = Field(default_factory=list, max_length=1000)
    status_code: int | None = Field(default=None, ge=100, le=599)
    scope_status: ScopeStatus
    first_seen_at: datetime
    last_seen_at: datetime

    @field_validator("endpoint_id", "engagement_id", "assessment_id", "asset_id", "tool_run_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_url_path(value)

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_identity(self) -> Self:
        if canonical_asset_key(AssetKind.WEB_ORIGIN, self.origin) != self.origin:
            raise ValueError("origin is not in canonical form")
        if self.asset_id != asset_id_for(self.engagement_id, AssetKind.WEB_ORIGIN, self.origin):
            raise ValueError("asset_id must be that of the origin")
        expected = endpoint_id_for(self.assessment_id, self.origin, self.method, self.path)
        if self.endpoint_id != expected:
            raise ValueError("endpoint_id must be derived from assessment, origin, method and path")
        if self.last_seen_at < self.first_seen_at:
            raise ValueError("last_seen_at must not precede first_seen_at")
        return self


class AssetRelationship(ContractModel):
    """A directed link between two assets, labelled by how it is known."""

    relationship_id: str
    engagement_id: str
    type: RelationshipType
    from_asset_id: str
    to_asset_id: str
    basis: RelationshipBasis
    confidence: float = Field(ge=0, le=1)
    observation_refs: list[str] = Field(default_factory=list)
    first_seen_at: datetime
    last_seen_at: datetime

    @field_validator("relationship_id", "engagement_id", "from_asset_id", "to_asset_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("observation_refs")
    @classmethod
    def _validate_refs(cls, values: list[str]) -> list[str]:
        return [validate_id(value) for value in values]

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_relationship(self) -> Self:
        if self.from_asset_id == self.to_asset_id:
            raise ValueError("a relationship must link two different assets")
        expected = relationship_id_for(
            self.engagement_id, self.type, self.from_asset_id, self.to_asset_id
        )
        if self.relationship_id != expected:
            raise ValueError("relationship_id must be derived from engagement, type and endpoints")
        if (
            self.basis in (RelationshipBasis.OBSERVED, RelationshipBasis.DERIVED)
            and not self.observation_refs
        ):
            raise ValueError("observed and derived relationships require observation references")
        if self.last_seen_at < self.first_seen_at:
            raise ValueError("last_seen_at must not precede first_seen_at")
        return self
