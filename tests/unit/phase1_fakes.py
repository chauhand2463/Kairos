"""In-memory fakes shared by the Phase 1 unit tests.

Nothing in this module opens a socket, writes to PostgreSQL, or contacts a
target. The transports replay canned httpx responses and the unit-of-work
fakes keep their state in plain dictionaries.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
from evidence.hashing import sha256_hex

from aihacker_database import (
    AgentRunRecord,
    AssessmentRow,
    InvalidTransition,
    ModelCallRecord,
    RouteRecord,
    ValidationRecord,
)
from aihacker_database.repositories import ParameterRecord, ProxyExchangeRow
from contracts.assessment import Assessment, AuthProfile, EngagementRules, ScopeEntry
from contracts.auth import AuthenticationResult
from contracts.enums import TERMINAL_ASSESSMENT_STATES, AssessmentState
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Finding, Hypothesis
from contracts.interfaces import StoredObject
from contracts.reporting import ReportArtifact
from contracts.task import Task

UNIT_TEST_NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)


class RecordingTransport(httpx.BaseTransport):
    """Record every request and replay one canned response (or raise)."""

    def __init__(
        self,
        status_code: int = 200,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        *,
        body: bytes | None = None,
        error: Exception | None = None,
    ) -> None:
        if content is None:
            content = b"{}" if body is None else body
        self.status_code = status_code
        self.content = content
        self.headers = headers if headers is not None else {"content-type": "application/json"}
        self.error = error
        self.requests: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return httpx.Response(
            self.status_code,
            content=self.content,
            headers=self.headers,
            request=request,
        )


class InMemoryObjectStore:
    """Async object-store fake holding evidence bytes in a dict."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.puts: list[tuple[str, bytes, str]] = []

    async def put(self, key: str, data: bytes, content_type: str) -> StoredObject:
        self.puts.append((key, data, content_type))
        self.objects[key] = data
        return StoredObject(
            object_ref=f"object://{key}",
            sha256=sha256_hex(data),
            size_bytes=len(data),
            content_type=content_type,
        )

    async def get(self, key: str) -> bytes:
        return self.objects[key]

    async def exists(self, key: str) -> bool:
        return key in self.objects


class InMemoryWorkflowStore:
    """Mutable state shared by all fake unit-of-work instances in a test."""

    def __init__(
        self,
        *,
        assessment_id: str = "asmt_001",
        state: AssessmentState = AssessmentState.AUTHORIZED,
        rules: EngagementRules | None = None,
        paused: bool = False,
        requests_used: int = 0,
        terminal_reason: str | None = None,
        started_at: datetime | None = None,
    ) -> None:
        self.assessment = Assessment(
            assessment_id=assessment_id,
            name="Unit test assessment",
            state=state,
            engagement_id="eng_001",
            created_at=UNIT_TEST_NOW,
            updated_at=UNIT_TEST_NOW,
            terminal_reason=terminal_reason,
        )
        self.rules = rules
        self.paused = paused
        self.requests_used = requests_used
        self.started_at = started_at
        self.preflight: dict[str, Any] | None = None
        self.tasks: dict[str, Task] = {}
        self.executions: dict[str, ExecutionResult] = {}
        self.evidence: dict[str, Evidence] = {}
        self.findings_by_id: dict[str, Finding] = {}
        self.hypotheses_by_id: dict[str, Hypothesis] = {}
        self.auth_profiles: dict[tuple[str, str], AuthProfile] = {}
        self.auth_sessions: dict[str, AuthenticationResult] = {}
        self.scope_entries: list[ScopeEntry] = []
        self.routes: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.parameters: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
        self.forms: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.objects: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.report_artifacts: dict[str, ReportArtifact] = {}
        self.validations: dict[str, ValidationRecord] = {}
        self.agent_runs: dict[str, AgentRunRecord] = {}
        self.model_calls: dict[str, ModelCallRecord] = {}
        self.proxy_exchanges: dict[str, ProxyExchangeRow] = {}
        self.audit: list[dict[str, Any]] = []
        self.outbox: list[dict[str, Any]] = []
        self.intent_rows: list[Any] = []
        self.sent_actions: set[str] = set()
        self.transitions: list[tuple[AssessmentState, AssessmentState, str | None]] = []

    @property
    def assessment_id(self) -> str:
        return self.assessment.assessment_id

    @property
    def row(self) -> AssessmentRow:
        return AssessmentRow(
            assessment=self.assessment,
            paused=self.paused,
            requests_used=self.requests_used,
            preflight=self.preflight,
            started_at=self.started_at,
        )

    @property
    def event_types(self) -> list[str]:
        return [str(event["event_type"]) for event in self.outbox]

    def transition(
        self,
        new_state: AssessmentState,
        *,
        expected: tuple[AssessmentState, ...] | list[AssessmentState],
        terminal_reason: str | None = None,
        finished_at: datetime | None = None,
    ) -> None:
        """Mimic the repository's optimistic expected-state guard."""

        current = self.assessment.state
        if current not in expected:
            raise InvalidTransition(f"assessment {self.assessment_id!r} is not in {expected}")
        reason = terminal_reason if new_state in TERMINAL_ASSESSMENT_STATES else None
        self.assessment = self.assessment.model_copy(
            update={
                "state": new_state,
                "terminal_reason": reason,
                "updated_at": finished_at or self.assessment.updated_at,
            }
        )
        self.transitions.append((current, new_state, reason))


class FakeSession:
    """Only the surface used by ``record_intent``."""

    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self.store = store

    def add(self, value: Any) -> None:
        self.store.intent_rows.append(value)

    def flush(self) -> None:
        return None


class FakeAssessmentRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def list_active(self, *, limit: int = 50) -> list[AssessmentRow]:
        if self._store.paused or self._store.assessment.state in TERMINAL_ASSESSMENT_STATES:
            return []
        return [self._store.row][:limit]

    def get(self, assessment_id: str) -> AssessmentRow | None:
        return self._store.row if assessment_id == self._store.assessment_id else None

    def get_for_update(self, assessment_id: str) -> AssessmentRow:
        row = self.get(assessment_id)
        if row is None:
            raise InvalidTransition(f"unknown assessment {assessment_id!r}")
        return row

    def get_rules(self, assessment_id: str) -> EngagementRules | None:
        return self._store.rules if assessment_id == self._store.assessment_id else None

    def set_preflight(self, assessment_id: str, report: dict[str, Any]) -> None:
        if assessment_id != self._store.assessment_id:
            raise InvalidTransition(f"unknown assessment {assessment_id!r}")
        self._store.preflight = report

    def transition(
        self,
        assessment_id: str,
        *,
        expected: tuple[AssessmentState, ...] | list[AssessmentState],
        new_state: AssessmentState,
        terminal_reason: str | None = None,
        finished_at: datetime | None = None,
        **kwargs: Any,
    ) -> None:
        if assessment_id != self._store.assessment_id:
            raise InvalidTransition(f"unknown assessment {assessment_id!r}")
        self._store.transition(
            new_state,
            expected=expected,
            terminal_reason=terminal_reason,
            finished_at=finished_at,
        )

    def increment_requests(self, assessment_id: str, *, max_total: int) -> int | None:
        if assessment_id != self._store.assessment_id:
            raise InvalidTransition(f"unknown assessment {assessment_id!r}")
        if self._store.requests_used >= max_total:
            return None
        self._store.requests_used += 1
        return self._store.requests_used

    def claim_send(self, assessment_id: str, action_id: str) -> bool | None:
        if assessment_id != self._store.assessment_id or action_id not in {
            row.action_id for row in self._store.intent_rows
        }:
            return None
        if action_id in self._store.sent_actions:
            return False
        self._store.sent_actions.add(action_id)
        return True

    def set_rules(self, assessment_id: str, rules: EngagementRules) -> None:
        if assessment_id != self._store.assessment_id:
            raise InvalidTransition(f"unknown assessment {assessment_id!r}")
        self._store.rules = rules


class FakeScopeRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def replace(self, assessment_id: str, entries: list[ScopeEntry]) -> list[ScopeEntry]:
        self._store.scope_entries = [
            entry.model_copy(update={"assessment_id": assessment_id}) for entry in entries
        ]
        return self.list(assessment_id)

    def list(self, assessment_id: str) -> list[ScopeEntry]:
        return sorted(
            (entry for entry in self._store.scope_entries if entry.assessment_id == assessment_id),
            key=lambda entry: (entry.origin, entry.path),
        )


class FakeTaskRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get_by_task_id(self, task_id: str) -> Task | None:
        return self._store.tasks.get(task_id)

    def list(self, assessment_id: str) -> list[Task]:
        return [task for task in self._store.tasks.values() if task.assessment_id == assessment_id]

    def create(self, task: Task) -> Task:
        self._store.tasks[task.task_id] = task
        return task

    def get(self, task_id: str) -> Task | None:
        return self.get_by_task_id(task_id)

    def update_status(
        self, task_id: str, status: Any, *, error_code: Any = None, limitation: str | None = None
    ) -> Task:
        existing = self._store.tasks[task_id]
        updated = existing.model_copy(
            update={"status": status, "error_code": error_code, "limitation": limitation}
        )
        self._store.tasks[task_id] = updated
        return updated


class FakeExecutionRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get_by_action_id(self, action_id: str) -> ExecutionResult | None:
        return next(
            (item for item in self._store.executions.values() if item.action_id == action_id),
            None,
        )

    def list(self, assessment_id: str) -> list[ExecutionResult]:
        return [
            item for item in self._store.executions.values() if item.assessment_id == assessment_id
        ]

    def create(self, result: ExecutionResult) -> ExecutionResult:
        self._store.executions[result.execution_id] = result
        return result

    def action_types(self, assessment_id: str) -> dict[str, str]:
        return {}


class FakeAuthProfileRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get(self, assessment_id: str, profile_id: str) -> AuthProfile | None:
        return self._store.auth_profiles.get((assessment_id, profile_id))

    def list(self, assessment_id: str) -> list[AuthProfile]:
        return [
            profile
            for profile in self._store.auth_profiles.values()
            if profile.assessment_id == assessment_id
        ]


class FakeAuthSessionRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def upsert(self, session_id: str, result: AuthenticationResult) -> AuthenticationResult:
        self._store.auth_sessions[session_id] = result
        return result

    def list(self, assessment_id: str) -> list[AuthenticationResult]:
        return [
            result
            for result in self._store.auth_sessions.values()
            if result.assessment_id == assessment_id
        ]


class FakeEvidenceRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def create(self, evidence: Evidence) -> Evidence:
        self._store.evidence[evidence.evidence_id] = evidence
        return evidence

    def get(self, evidence_id: str) -> Evidence | None:
        return self._store.evidence.get(evidence_id)

    def list(self, assessment_id: str) -> list[Evidence]:
        return [
            evidence
            for evidence in self._store.evidence.values()
            if evidence.assessment_id == assessment_id
        ]

    def count(self, assessment_id: str) -> int:
        return len(self.list(assessment_id))


class FakeRouteRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def upsert(
        self,
        *,
        assessment_id: str,
        method: str,
        path_template: str,
        evidence_ref: str,
        first_seen_at: datetime,
        observed_url: str,
    ) -> str:
        key = (assessment_id, method, path_template)
        route_id = f"route_{len(self._store.routes) + 1:04d}"
        self._store.routes[key] = {
            "route_id": self._store.routes.get(key, {}).get("route_id", route_id),
            "assessment_id": assessment_id,
            "method": method,
            "path_template": path_template,
            "observed_url": self._store.routes.get(key, {}).get("observed_url", observed_url),
            "evidence_ref": evidence_ref,
            "first_seen_at": first_seen_at,
        }
        return str(self._store.routes[key]["route_id"])

    def list(self, assessment_id: str) -> list[RouteRecord]:
        return [
            RouteRecord(
                route_id=str(route["route_id"]),
                assessment_id=str(route["assessment_id"]),
                method=str(route["method"]),
                path_template=str(route["path_template"]),
                observed_url=str(route["observed_url"]),
                evidence_ref=route["evidence_ref"],
                first_seen_at=route["first_seen_at"],
            )
            for (route_assessment, _, _), route in sorted(self._store.routes.items())
            if route_assessment == assessment_id
        ]


class FakeParameterRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def upsert(
        self,
        *,
        assessment_id: str,
        route_id: str,
        name: str,
        location: str,
        observed_type: str,
        source: str,
        owning_profile: str,
        evidence_ref: str | None,
        first_seen_at: datetime,
    ) -> str:
        key = (assessment_id, route_id, name, location, owning_profile)
        parameter_id = f"param_{len(self._store.parameters) + 1:04d}"
        self._store.parameters[key] = {
            "parameter_id": self._store.parameters.get(key, {}).get("parameter_id", parameter_id),
            "assessment_id": assessment_id,
            "route_id": route_id,
            "name": name,
            "location": location,
            "observed_type": self._store.parameters.get(key, {}).get(
                "observed_type", observed_type
            ),
            "source": source,
            "owning_profile": owning_profile,
            "evidence_ref": evidence_ref,
            "first_seen_at": first_seen_at,
        }
        return str(self._store.parameters[key]["parameter_id"])

    def list(self, assessment_id: str) -> list[ParameterRecord]:
        return [
            ParameterRecord(
                parameter_id=str(item["parameter_id"]),
                assessment_id=str(item["assessment_id"]),
                route_id=str(item["route_id"]),
                name=str(item["name"]),
                location=str(item["location"]),
                observed_type=str(item["observed_type"]),
                source=str(item["source"]),
                owning_profile=str(item["owning_profile"]),
                evidence_ref=item["evidence_ref"],
                first_seen_at=item["first_seen_at"],
            )
            for (item_assessment, _, _, _, _), item in sorted(self._store.parameters.items())
            if item_assessment == assessment_id
        ]


class FakeFormRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def upsert(
        self,
        *,
        assessment_id: str,
        route_id: str | None,
        method: str,
        action_url: str,
        path_template: str,
        field_names: Any,
        owning_profile: str,
        evidence_ref: str | None,
        first_seen_at: datetime,
    ) -> str:
        key = (assessment_id, method, action_url, owning_profile)
        form_id = f"form_{len(self._store.forms) + 1:04d}"
        self._store.forms[key] = {
            "form_id": self._store.forms.get(key, {}).get("form_id", form_id),
            "assessment_id": assessment_id,
            "route_id": route_id,
            "method": method,
            "action_url": action_url,
            "path_template": path_template,
            "field_names": list(field_names),
            "owning_profile": owning_profile,
            "evidence_ref": evidence_ref,
            "first_seen_at": first_seen_at,
        }
        return str(self._store.forms[key]["form_id"])

    def list(self, assessment_id: str) -> list[dict[str, Any]]:
        return [
            item
            for (item_assessment, _, _, _), item in sorted(self._store.forms.items())
            if item_assessment == assessment_id
        ]


class FakeObjectRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def upsert(
        self,
        *,
        assessment_id: str,
        object_type: str,
        object_value: str,
        owning_profile: str | None,
        evidence_ref: str | None = None,
    ) -> str:
        profile = owning_profile or "anonymous"
        key = (assessment_id, object_type, object_value, profile)
        object_id = f"obj_{len(self._store.objects) + 1:04d}"
        self._store.objects[key] = {
            "object_id": self._store.objects.get(key, {}).get("object_id", object_id),
            "assessment_id": assessment_id,
            "object_type": object_type,
            "object_value": object_value,
            "owning_profile": profile,
            "evidence_ref": evidence_ref,
            "created_at": UNIT_TEST_NOW,
        }
        return str(self._store.objects[key]["object_id"])

    def list(self, assessment_id: str) -> list[dict[str, Any]]:
        return [
            item
            for (item_assessment, _, _, _), item in sorted(self._store.objects.items())
            if item_assessment == assessment_id
        ]


class FakeAuditRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def append(self, **kwargs: Any) -> None:
        self._store.audit.append(kwargs)


class FakeOutboxRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def append(self, **kwargs: Any) -> None:
        self._store.outbox.append(kwargs)


class FakeFindingRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get(self, finding_id: str) -> Finding | None:
        return self._store.findings_by_id.get(finding_id)

    def upsert(self, finding: Finding) -> Finding:
        self._store.findings_by_id[finding.finding_id] = finding
        return finding

    def list(self, assessment_id: str) -> list[Finding]:
        return [
            finding
            for finding in self._store.findings_by_id.values()
            if finding.assessment_id == assessment_id
        ]

    def count(self, assessment_id: str) -> int:
        return len(self.list(assessment_id))


class FakeHypothesisRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get(self, hypothesis_id: str) -> Hypothesis | None:
        return self._store.hypotheses_by_id.get(hypothesis_id)

    def upsert(self, hypothesis: Hypothesis) -> Hypothesis:
        self._store.hypotheses_by_id[hypothesis.hypothesis_id] = hypothesis
        return hypothesis

    def list(self, assessment_id: str) -> list[Hypothesis]:
        return [
            hypothesis
            for hypothesis in self._store.hypotheses_by_id.values()
            if hypothesis.assessment_id == assessment_id
        ]


class FakeReportArtifactRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def create(self, artifact: ReportArtifact) -> ReportArtifact:
        self._store.report_artifacts[artifact.report_id] = artifact
        return artifact

    def get(self, report_id: str) -> ReportArtifact | None:
        return self._store.report_artifacts.get(report_id)

    def list(self, assessment_id: str) -> list[ReportArtifact]:
        return [
            artifact
            for artifact in self._store.report_artifacts.values()
            if artifact.assessment_id == assessment_id
        ]

    def count(self, assessment_id: str) -> int:
        return len(self.list(assessment_id))

    def next_version(self, assessment_id: str) -> int:
        versions = [artifact.version for artifact in self.list(assessment_id)]
        return max(versions, default=0) + 1


class FakeValidationRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def create(self, record: ValidationRecord) -> ValidationRecord:
        self._store.validations[record.validation_id] = record
        return record

    def get(self, validation_id: str) -> ValidationRecord | None:
        return self._store.validations.get(validation_id)

    def list(self, assessment_id: str) -> list[ValidationRecord]:
        return [
            record
            for record in self._store.validations.values()
            if record.assessment_id == assessment_id
        ]


class FakeAgentRunRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get(self, run_id: str) -> AgentRunRecord | None:
        return self._store.agent_runs.get(run_id)

    def create(self, record: AgentRunRecord) -> AgentRunRecord:
        self._store.agent_runs[record.run_id] = record
        return record

    def list_for_assessment(self, assessment_id: str) -> list[AgentRunRecord]:
        task_ids = {
            task.task_id
            for task in self._store.tasks.values()
            if task.assessment_id == assessment_id
        }
        return [record for record in self._store.agent_runs.values() if record.task_id in task_ids]


class FakeModelCallRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def get(self, call_id: str) -> ModelCallRecord | None:
        return self._store.model_calls.get(call_id)

    def create(self, record: ModelCallRecord) -> ModelCallRecord:
        self._store.model_calls[record.call_id] = record
        return record

    def list(self, assessment_id: str) -> list[ModelCallRecord]:
        return [
            record
            for record in self._store.model_calls.values()
            if record.assessment_id == assessment_id
        ]


class FakeProxyExchangeRepository:
    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self._store = store

    def create(
        self,
        *,
        exchange_id: str,
        assessment_id: str,
        action_id: str | None,
        method: str,
        url: str,
        status_code: int | None,
        response_time_ms: int | None,
        request_headers: dict[str, str],
        request_body_b64: str | None,
        response_headers: dict[str, str],
        response_body_b64: str | None,
        resolved_ips: list[str],
        decision: str,
        error_code: str | None,
        created_at: datetime,
    ) -> ProxyExchangeRow:
        row = ProxyExchangeRow(
            exchange_id=exchange_id,
            assessment_id=assessment_id,
            action_id=action_id,
            method=method,
            url=url,
            status_code=status_code,
            response_time_ms=response_time_ms,
            request_headers=request_headers,
            request_body_b64=request_body_b64,
            response_headers=response_headers,
            response_body_b64=response_body_b64,
            resolved_ips=resolved_ips,
            decision=decision,
            error_code=error_code,
            created_at=created_at,
        )
        self._store.proxy_exchanges[exchange_id] = row
        return row

    def list(
        self,
        *,
        assessment_id: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        decision: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[ProxyExchangeRow], int]:
        rows = [
            row
            for row in self._store.proxy_exchanges.values()
            if (assessment_id is None or row.assessment_id == assessment_id)
            and (method is None or row.method == method.upper())
            and (status_code is None or row.status_code == status_code)
            and (decision is None or row.decision == decision)
            and (
                search is None
                or search.lower() in row.url.lower()
                or search.lower() in row.method.lower()
            )
        ]
        rows.sort(key=lambda row: row.created_at, reverse=True)
        return rows[offset : offset + limit], len(rows)

    def get(self, exchange_id: str) -> ProxyExchangeRow | None:
        return self._store.proxy_exchanges.get(exchange_id)


class FakeToolJobRepository:
    """No tool runner in unit tests: nothing is ever queued."""

    def lock_queued(self, assessment_id: str) -> list[Any]:
        return []


class FakeUnitOfWork:
    """Context manager with the repositories the runner and proxy use."""

    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self.store = store
        self.session = FakeSession(store)
        self.assessments = FakeAssessmentRepository(store)
        self.scope = FakeScopeRepository(store)
        self.auth_profiles = FakeAuthProfileRepository(store)
        self.auth_sessions = FakeAuthSessionRepository(store)
        self.tasks = FakeTaskRepository(store)
        self.tool_jobs = FakeToolJobRepository()
        self.executions = FakeExecutionRepository(store)
        self.evidence = FakeEvidenceRepository(store)
        self.findings = FakeFindingRepository(store)
        self.hypotheses = FakeHypothesisRepository(store)
        self.routes = FakeRouteRepository(store)
        self.parameters = FakeParameterRepository(store)
        self.forms = FakeFormRepository(store)
        self.objects = FakeObjectRepository(store)
        self.reports = FakeReportArtifactRepository(store)
        self.validations = FakeValidationRepository(store)
        self.agent_runs = FakeAgentRunRepository(store)
        self.model_calls = FakeModelCallRepository(store)
        self.proxy_exchanges = FakeProxyExchangeRepository(store)
        self.audit = FakeAuditRepository(store)
        self.outbox = FakeOutboxRepository(store)

    def __enter__(self) -> FakeUnitOfWork:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class FakeUnitOfWorkFactory:
    """Callable factory returning a fresh unit over the same in-memory state."""

    def __init__(self, store: InMemoryWorkflowStore) -> None:
        self.store = store
        self.units: list[FakeUnitOfWork] = []

    def __call__(self) -> FakeUnitOfWork:
        unit = FakeUnitOfWork(self.store)
        self.units.append(unit)
        return unit
