"""Core cross-boundary Protocols.

Every Protocol has an in-memory fake in ``contracts.fakes`` so services
can be unit-tested without Docker, a database, a provider or a target.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable

from pydantic import JsonValue

from contracts.action import ActionIntent
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Hypothesis, ValidationResult
from contracts.model import ModelRequest, ModelResponse


@dataclass(frozen=True, slots=True)
class StoredObject:
    object_ref: str
    sha256: str
    size_bytes: int
    content_type: str


@dataclass(frozen=True, slots=True)
class RawDocument:
    source_id: str
    origin_ref: str
    content: bytes
    fetched_at: datetime
    content_sha256: str


@dataclass(frozen=True, slots=True)
class ParsedDocument:
    raw_sha256: str
    parser_version: str
    text: str
    structure: dict[str, JsonValue]
    injection_score: float
    flags: tuple[str, ...] = ()


@runtime_checkable
class SecretStore(Protocol):
    """Resolve secret references; values never leave this boundary."""

    async def resolve(self, ref: str) -> str: ...

    async def put(self, ref: str, value: str) -> None: ...

    async def delete(self, ref: str) -> None: ...


@runtime_checkable
class ObjectStore(Protocol):
    """Content-addressable evidence and package storage."""

    async def put(self, key: str, data: bytes, content_type: str) -> StoredObject: ...

    async def get(self, key: str) -> bytes: ...

    async def exists(self, key: str) -> bool: ...


@runtime_checkable
class ModelProvider(Protocol):
    @property
    def provider_id(self) -> str: ...

    async def complete(self, request: ModelRequest) -> ModelResponse: ...


@runtime_checkable
class Worker(Protocol):
    """Executes only policy-approved ActionIntents through the egress proxy."""

    @property
    def worker_id(self) -> str: ...

    async def execute(self, intent: ActionIntent) -> ExecutionResult: ...


@runtime_checkable
class Validator(Protocol):
    """Independent validation of candidate evidence."""

    @property
    def validator_id(self) -> str: ...

    async def validate(
        self, hypothesis: Hypothesis, evidence: tuple[Evidence, ...]
    ) -> ValidationResult: ...


@runtime_checkable
class Collector(Protocol):
    """Knowledge-ingestion collector; yields inert raw documents."""

    @property
    def collector_id(self) -> str: ...

    def collect(self, since: datetime | None = None) -> AsyncIterator[RawDocument]: ...


@runtime_checkable
class Parser(Protocol):
    """Deterministic parser producing canonical text plus structure."""

    @property
    def parser_id(self) -> str: ...

    def parse(self, document: RawDocument) -> ParsedDocument: ...


@runtime_checkable
class WorkflowEngine(Protocol):
    """Durable lifecycle engine adapter (ADR 002 / ADR 010).

    The database remains the domain record. Implementations start one
    workflow per assessment and deliver cooperative pause/resume/cancel
    signals. Methods are synchronous because the Application API endpoints
    are synchronous; transport failures must not roll back committed state.
    """

    @property
    def engine_name(self) -> str: ...

    def start_assessment(self, assessment_id: str) -> None: ...

    def signal_pause(self, assessment_id: str) -> None: ...

    def signal_resume(self, assessment_id: str) -> None: ...

    def signal_cancel(self, assessment_id: str, reason: str) -> None: ...

    def close(self) -> None: ...
