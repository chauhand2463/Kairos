"""In-memory fakes for every core Protocol. Tests only; never production wiring."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime

from contracts.action import ActionIntent
from contracts.enums import ConfidenceStatus, ExecutionStatus
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Hypothesis, ValidationResult
from contracts.interfaces import ParsedDocument, RawDocument, StoredObject
from contracts.model import ModelRequest, ModelResponse


class InMemorySecretStore:
    """Fake SecretStore. ``repr`` never reveals values."""

    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    async def resolve(self, ref: str) -> str:
        return self._values[ref]

    async def put(self, ref: str, value: str) -> None:
        self._values[ref] = value

    async def delete(self, ref: str) -> None:
        self._values.pop(ref, None)

    def __contains__(self, ref: object) -> bool:
        return ref in self._values

    def __repr__(self) -> str:
        return f"InMemorySecretStore(refs={sorted(self._values)!r})"


class InMemoryObjectStore:
    def __init__(self) -> None:
        self._objects: dict[str, tuple[bytes, str]] = {}

    async def put(self, key: str, data: bytes, content_type: str) -> StoredObject:
        self._objects[key] = (data, content_type)
        digest = hashlib.sha256(data).hexdigest()
        return StoredObject(
            object_ref=f"object://{key}",
            sha256=digest,
            size_bytes=len(data),
            content_type=content_type,
        )

    async def get(self, key: str) -> bytes:
        return self._objects[key][0]

    async def exists(self, key: str) -> bool:
        return key in self._objects


class FakeModelProvider:
    def __init__(self, responses: list[ModelResponse] | None = None) -> None:
        self._responses = list(responses or [])
        self.requests: list[ModelRequest] = []

    @property
    def provider_id(self) -> str:
        return "fake-provider"

    async def complete(self, request: ModelRequest) -> ModelResponse:
        self.requests.append(request)
        if not self._responses:
            raise RuntimeError("FakeModelProvider has no queued response")
        return self._responses.pop(0)


class FakeWorker:
    def __init__(
        self, result_factory: Callable[[ActionIntent], ExecutionResult] | None = None
    ) -> None:
        self._result_factory = result_factory or self._default_result
        self.intents: list[ActionIntent] = []

    @property
    def worker_id(self) -> str:
        return "fake-worker"

    async def execute(self, intent: ActionIntent) -> ExecutionResult:
        self.intents.append(intent)
        return self._result_factory(intent)

    @staticmethod
    def _default_result(intent: ActionIntent) -> ExecutionResult:
        now = datetime.now(UTC)
        return ExecutionResult(
            execution_id=f"exec_{intent.action_id}",
            action_id=intent.action_id,
            assessment_id=intent.assessment_id,
            task_id=intent.task_id,
            status=ExecutionStatus.SUCCEEDED,
            started_at=now,
            finished_at=now,
            http_status=200,
            worker_id="fake-worker",
        )


class FakeValidator:
    def __init__(self, verdict: ConfidenceStatus = ConfidenceStatus.SUSPECTED) -> None:
        self._verdict = verdict
        self.calls: list[tuple[Hypothesis, tuple[Evidence, ...]]] = []

    @property
    def validator_id(self) -> str:
        return "fake-validator"

    async def validate(
        self, hypothesis: Hypothesis, evidence: tuple[Evidence, ...]
    ) -> ValidationResult:
        self.calls.append((hypothesis, evidence))
        return ValidationResult(
            candidate_id=hypothesis.hypothesis_id,
            validator="fake-validator@1.0.0",
            checks={"owner_baseline": True},
            evidence_refs=[item.evidence_id for item in evidence],
            verdict=self._verdict,
            reasons=["fake validator"],
        )


class FakeCollector:
    def __init__(self, documents: list[RawDocument] | None = None) -> None:
        self._documents = list(documents or [])

    @property
    def collector_id(self) -> str:
        return "fake-collector"

    async def collect(self, since: datetime | None = None) -> AsyncIterator[RawDocument]:
        for document in self._documents:
            if since is None or document.fetched_at >= since:
                yield document


class FakeParser:
    def __init__(self, parsed: ParsedDocument | None = None) -> None:
        self._parsed = parsed
        self.documents: list[RawDocument] = []

    @property
    def parser_id(self) -> str:
        return "fake-parser"

    def parse(self, document: RawDocument) -> ParsedDocument:
        self.documents.append(document)
        if self._parsed is not None:
            return self._parsed
        return ParsedDocument(
            raw_sha256=document.content_sha256,
            parser_version="fake-parser@1.0.0",
            text=document.content.decode("utf-8", errors="replace"),
            structure={},
            injection_score=0.0,
        )


class FakeWorkflowEngine:
    """In-memory WorkflowEngine fake recording lifecycle signals."""

    def __init__(self) -> None:
        self.started: list[str] = []
        self.pauses: list[str] = []
        self.resumes: list[str] = []
        self.cancellations: list[tuple[str, str]] = []
        self.closed = False

    @property
    def engine_name(self) -> str:
        return "fake-workflow-engine"

    def start_assessment(self, assessment_id: str) -> None:
        self.started.append(assessment_id)

    def signal_pause(self, assessment_id: str) -> None:
        self.pauses.append(assessment_id)

    def signal_resume(self, assessment_id: str) -> None:
        self.resumes.append(assessment_id)

    def signal_cancel(self, assessment_id: str, reason: str) -> None:
        self.cancellations.append((assessment_id, reason))

    def close(self) -> None:
        self.closed = True
