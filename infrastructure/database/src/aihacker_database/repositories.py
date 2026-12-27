"""SQLAlchemy repositories for the Phase 1 application core.

The repositories translate between the frozen Pydantic contracts and the
database rows. They never perform network I/O and never resolve secrets.
All state changes that must be visible to the event stream are made through
``UnitOfWork`` so the caller can append the outbox row in the same
transaction.
"""

from __future__ import annotations

import builtins
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from evidence.audit import build_audit_event, verify_audit_chain
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from aihacker_database import models
from aihacker_database.asm_repositories import (
    AssetObservationRepository,
    AssetRelationshipRepository,
    AssetRepository,
    ToolGrantRepository,
    ToolJobRepository,
    ToolRunRepository,
    WebEndpointRepository,
)
from aihacker_database.cve_repositories import CveRepository
from contracts.action import ActionIntent
from contracts.assessment import Assessment, AuthProfile, EngagementRules, ScopeEntry
from contracts.audit import GENESIS_HASH, AuditEvent
from contracts.auth import AuthenticationResult
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    AssessmentState,
    AuthenticationStatus,
    ConfidenceStatus,
    Decision,
    ErrorCode,
    EvidenceType,
    ExecutionStatus,
    RiskLevel,
    SessionTokenSource,
    TaskStatus,
)
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import (
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
    Hypothesis,
    ValidationResult,
)
from contracts.reporting import ReportArtifact
from contracts.task import Task

_UNSET: Any = object()
_ACTIVE_STATES: tuple[str, ...] = tuple(
    state.value for state in AssessmentState if state not in TERMINAL_ASSESSMENT_STATES
)


class RecordNotFound(LookupError):
    """Raised when an identifier does not exist."""


class InvalidTransition(RuntimeError):
    """Raised when a state transition is not allowed from the current state."""


@dataclass(frozen=True, slots=True)
class AssessmentRow:
    """An assessment plus Phase 1 workflow fields not present in the contract."""

    assessment: Assessment
    paused: bool = False
    requests_used: int = 0
    preflight: dict[str, Any] | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class RouteRecord:
    """A normalized route and the concrete URL that first revealed it."""

    route_id: str
    assessment_id: str
    method: str
    path_template: str
    observed_url: str
    evidence_ref: str | None
    first_seen_at: datetime


@dataclass(frozen=True, slots=True)
class GatewayPage:
    """One web request as the gateway's audit events recorded it."""

    origin: str
    method: str
    path: str
    allowed: bool
    status_code: int | None


@dataclass(frozen=True, slots=True)
class ObjectRecord:
    """A discovered object identifier and the profile that observed it."""

    object_id: str
    assessment_id: str
    object_type: str
    object_value: str
    owning_profile: str | None
    evidence_ref: str | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class ParameterRecord:
    """A route parameter observed in verified evidence."""

    parameter_id: str
    assessment_id: str
    route_id: str
    name: str
    location: str
    observed_type: str
    source: str
    owning_profile: str
    evidence_ref: str | None
    first_seen_at: datetime


@dataclass(frozen=True, slots=True)
class FormRecord:
    """An HTML form observed in verified evidence."""

    form_id: str
    assessment_id: str
    route_id: str | None
    method: str
    action_url: str
    path_template: str
    field_names: tuple[str, ...]
    owning_profile: str
    evidence_ref: str | None
    first_seen_at: datetime


def _assessment_contract(row: models.Assessment) -> Assessment:
    return Assessment(
        assessment_id=row.assessment_id,
        name=row.name,
        state=AssessmentState(row.state),
        engagement_id=row.engagement_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        terminal_reason=row.terminal_reason,
    )


def _assessment_row(row: models.Assessment) -> AssessmentRow:
    return AssessmentRow(
        assessment=_assessment_contract(row),
        paused=row.paused,
        requests_used=row.requests_used,
        preflight=row.preflight,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def _scope_contract(row: models.ScopeEntry) -> ScopeEntry:
    return ScopeEntry(
        scope_id=row.scope_id,
        assessment_id=row.assessment_id,
        origin=row.origin,
        path=row.path,
        methods=list(row.methods),
        excluded=row.excluded,
        notes=row.notes,
    )


def _profile_contract(row: models.AuthProfile) -> AuthProfile:
    return AuthProfile(
        profile_id=row.profile_id,
        assessment_id=row.assessment_id,
        name=row.name,
        role=row.role,
        login_type=row.login_type,
        username_secret_ref=row.username_secret_ref,
        password_secret_ref=row.password_secret_ref,
        login_url=row.login_url,
        session_probe_path=row.session_probe_path,
        login_method=row.login_method,
        username_field=row.username_field,
        password_field=row.password_field,
        success_statuses=list(row.success_statuses),
        session_token_source=SessionTokenSource(row.session_token_source),
        session_token_name=row.session_token_name,
        session_header=row.session_header,
        session_header_template=row.session_header_template,
        session_secret_ref=row.session_secret_ref,
        probe_method=row.probe_method,
        probe_expected_statuses=list(row.probe_expected_statuses),
        identity_json_path=row.identity_json_path,
        identity_secret_ref=row.identity_secret_ref,
    )


def _task_contract(row: models.Task) -> Task:
    return Task(
        task_id=row.task_id,
        assessment_id=row.assessment_id,
        status=TaskStatus(row.status),
        objective=row.objective,
        skill_ref=row.skill_ref,
        auth_profile_id=row.auth_profile_id,
        risk_level=RiskLevel(row.risk_level),
        dependencies=list(row.dependencies),
        max_iterations=row.max_iterations,
        max_runtime_seconds=row.max_runtime_seconds,
        expected_evidence=[EvidenceType(value) for value in row.expected_evidence],
        error_code=ErrorCode(row.error_code) if row.error_code else None,
        limitation=row.limitation,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _execution_contract(row: models.Execution) -> ExecutionResult:
    return ExecutionResult(
        execution_id=row.execution_id,
        action_id=row.action_id,
        assessment_id=row.assessment_id,
        task_id=row.task_id,
        status=ExecutionStatus(row.status),
        error_code=ErrorCode(row.error_code) if row.error_code else None,
        started_at=row.started_at,
        finished_at=row.finished_at,
        http_status=row.http_status,
        request_ref=row.request_ref,
        response_ref=row.response_ref,
        evidence_refs=list(row.evidence_refs),
        worker_id=row.worker_id,
        metadata=dict(row.execution_metadata),
    )


def _evidence_contract(row: models.EvidenceRecord) -> Evidence:
    return Evidence.model_validate(
        {
            "evidence_id": row.evidence_id,
            "assessment_id": row.assessment_id,
            "task_id": row.task_id,
            "type": row.evidence_type,
            "target": row.target,
            "context": row.context,
            "artifacts": row.artifacts,
            "integrity": row.integrity,
            "observed_at": row.observed_at,
            "redacted_ref": row.redacted_ref,
        }
    )


class AssessmentRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, assessment: Assessment, rules: EngagementRules) -> AssessmentRow:
        row = models.Assessment(
            assessment_id=assessment.assessment_id,
            name=assessment.name,
            state=assessment.state.value,
            engagement_id=assessment.engagement_id,
            created_at=assessment.created_at,
            updated_at=assessment.updated_at,
            terminal_reason=assessment.terminal_reason,
            rules=rules.model_dump(mode="json"),
        )
        self._session.add(row)
        self._session.flush()
        return _assessment_row(row)

    def get(self, assessment_id: str) -> AssessmentRow | None:
        row = self._session.get(models.Assessment, assessment_id)
        return None if row is None else _assessment_row(row)

    def get_for_update(self, assessment_id: str) -> AssessmentRow | None:
        row = self._session.execute(
            select(models.Assessment)
            .where(models.Assessment.assessment_id == assessment_id)
            .with_for_update()
        ).scalar_one_or_none()
        return None if row is None else _assessment_row(row)

    def list(self, *, limit: int = 50, offset: int = 0) -> builtins.list[AssessmentRow]:
        rows = (
            self._session.execute(
                select(models.Assessment)
                .order_by(models.Assessment.created_at.desc(), models.Assessment.assessment_id)
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return [_assessment_row(row) for row in rows]

    def count(self) -> int:
        return int(self._session.scalar(select(func.count()).select_from(models.Assessment)) or 0)

    def count_by_state(self, state: AssessmentState) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.Assessment)
                .where(models.Assessment.state == state.value)
            )
            or 0
        )

    def count_active(self) -> int:
        """How many assessments have not reached a final state."""

        statement = select(func.count()).where(models.Assessment.state.in_(_ACTIVE_STATES))
        return int(self._session.scalar(statement) or 0)

    def list_active(self, *, limit: int = 100) -> builtins.list[AssessmentRow]:
        """Return non-terminal assessments ordered for deterministic processing."""

        rows = (
            self._session.execute(
                select(models.Assessment)
                .where(models.Assessment.state.in_(_ACTIVE_STATES))
                .order_by(models.Assessment.created_at, models.Assessment.assessment_id)
                .limit(limit)
            )
            .scalars()
            .all()
        )
        return [_assessment_row(row) for row in rows]

    def get_rules(self, assessment_id: str) -> EngagementRules | None:
        row = self._session.get(models.Assessment, assessment_id)
        if row is None or row.rules is None:
            return None
        return EngagementRules.model_validate(row.rules)

    def transition(
        self,
        assessment_id: str,
        *,
        expected: Sequence[AssessmentState],
        new_state: AssessmentState,
        terminal_reason: str | None = None,
        paused: bool | None = None,
        started_at: datetime | object | None = _UNSET,
        finished_at: datetime | object | None = _UNSET,
    ) -> AssessmentRow:
        values: dict[str, Any] = {
            "state": new_state.value,
            "updated_at": datetime.now(UTC),
            "terminal_reason": terminal_reason,
        }
        if paused is not None:
            values["paused"] = paused
        if started_at is not _UNSET:
            values["started_at"] = started_at
        if finished_at is not _UNSET:
            values["finished_at"] = finished_at
        result = self._session.execute(
            update(models.Assessment)
            .where(
                models.Assessment.assessment_id == assessment_id,
                models.Assessment.state.in_([state.value for state in expected]),
            )
            .values(**values)
            .returning(models.Assessment)
        )
        row = result.scalar_one_or_none()
        if row is None:
            raise InvalidTransition(
                f"assessment {assessment_id!r} is not in one of "
                f"{[state.value for state in expected]}"
            )
        return _assessment_row(row)

    def set_paused(self, assessment_id: str, paused: bool) -> AssessmentRow:
        result = self._session.execute(
            update(models.Assessment)
            .where(models.Assessment.assessment_id == assessment_id)
            .values(paused=paused, updated_at=datetime.now(UTC))
            .returning(models.Assessment)
        )
        row = result.scalar_one_or_none()
        if row is None:
            raise RecordNotFound(f"assessment {assessment_id!r} does not exist")
        return _assessment_row(row)

    def set_rules(self, assessment_id: str, rules: EngagementRules) -> None:
        result = self._session.execute(
            update(models.Assessment)
            .where(models.Assessment.assessment_id == assessment_id)
            .values(rules=rules.model_dump(mode="json"), updated_at=datetime.now(UTC))
            .returning(models.Assessment.assessment_id)
        )
        if result.scalar_one_or_none() is None:
            raise RecordNotFound(f"assessment {assessment_id!r} does not exist")

    def set_preflight(self, assessment_id: str, report: dict[str, Any]) -> None:
        result = self._session.execute(
            update(models.Assessment)
            .where(models.Assessment.assessment_id == assessment_id)
            .values(preflight=report, updated_at=datetime.now(UTC))
            .returning(models.Assessment.assessment_id)
        )
        if result.scalar_one_or_none() is None:
            raise RecordNotFound(f"assessment {assessment_id!r} does not exist")

    def increment_requests(self, assessment_id: str, *, max_total: int) -> int | None:
        """Atomically consume one request slot; ``None`` means the budget is exhausted."""

        result = self._session.execute(
            update(models.Assessment)
            .where(
                models.Assessment.assessment_id == assessment_id,
                models.Assessment.requests_used < max_total,
            )
            .values(requests_used=models.Assessment.requests_used + 1)
            .returning(models.Assessment.requests_used)
        )
        return result.scalar_one_or_none()

    def claim_send(self, assessment_id: str, action_id: str) -> bool | None:
        """Allow one state-changing action to be sent, once.

        False means that it was already sent; None means that nobody recorded it.
        The update is atomic, so two senders can never both get True.
        """

        recorded = (
            models.ActionIntent.assessment_id == assessment_id,
            models.ActionIntent.action_id == action_id,
        )
        claimed = self._session.execute(
            update(models.ActionIntent)
            .where(*recorded, models.ActionIntent.sent_at.is_(None))
            .values(sent_at=func.now())
            .returning(models.ActionIntent.action_id)
        ).scalar_one_or_none()
        if claimed is not None:
            return True
        known = self._session.execute(select(models.ActionIntent.action_id).where(*recorded))
        return None if known.scalar_one_or_none() is None else False


class ScopeRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def replace(self, assessment_id: str, entries: Sequence[ScopeEntry]) -> list[ScopeEntry]:
        self._session.execute(
            delete(models.ScopeEntry).where(models.ScopeEntry.assessment_id == assessment_id)
        )
        rows = [
            models.ScopeEntry(
                scope_id=entry.scope_id,
                assessment_id=assessment_id,
                origin=entry.origin,
                path=entry.path,
                methods=list(entry.methods),
                excluded=entry.excluded,
                notes=entry.notes,
            )
            for entry in entries
        ]
        self._session.add_all(rows)
        self._session.flush()
        return [_scope_contract(row) for row in rows]

    def list(self, assessment_id: str) -> builtins.list[ScopeEntry]:
        rows = (
            self._session.execute(
                select(models.ScopeEntry)
                .where(models.ScopeEntry.assessment_id == assessment_id)
                .order_by(models.ScopeEntry.origin, models.ScopeEntry.path)
            )
            .scalars()
            .all()
        )
        return [_scope_contract(row) for row in rows]


class AuthProfileRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, profile: AuthProfile) -> AuthProfile:
        row = models.AuthProfile(
            profile_id=profile.profile_id,
            assessment_id=profile.assessment_id,
            name=profile.name,
            role=profile.role,
            login_type=profile.login_type.value,
            username_secret_ref=profile.username_secret_ref,
            password_secret_ref=profile.password_secret_ref,
            login_url=profile.login_url,
            session_probe_path=profile.session_probe_path,
            login_method=profile.login_method,
            username_field=profile.username_field,
            password_field=profile.password_field,
            success_statuses=list(profile.success_statuses),
            session_token_source=profile.session_token_source.value,
            session_token_name=profile.session_token_name,
            session_header=profile.session_header,
            session_header_template=profile.session_header_template,
            session_secret_ref=profile.session_secret_ref,
            probe_method=profile.probe_method,
            probe_expected_statuses=list(profile.probe_expected_statuses),
            identity_json_path=profile.identity_json_path,
            identity_secret_ref=profile.identity_secret_ref,
        )
        self._session.add(row)
        self._session.flush()
        return _profile_contract(row)

    def get(self, assessment_id: str, profile_id: str) -> AuthProfile | None:
        # Session.get() expects composite primary-key values in the mapped
        # primary-key order. models.AuthProfile declares profile_id first and
        # assessment_id second, so the tuple must be (profile_id, assessment_id).
        row = self._session.get(models.AuthProfile, (profile_id, assessment_id))
        return None if row is None else _profile_contract(row)

    def list(self, assessment_id: str) -> builtins.list[AuthProfile]:
        rows = (
            self._session.execute(
                select(models.AuthProfile)
                .where(models.AuthProfile.assessment_id == assessment_id)
                .order_by(models.AuthProfile.created_at, models.AuthProfile.profile_id)
            )
            .scalars()
            .all()
        )
        return [_profile_contract(row) for row in rows]


class AuthSessionRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(self, session_id: str, result: AuthenticationResult) -> AuthenticationResult:
        row = self._session.get(models.AuthSession, session_id)
        if row is None:
            row = models.AuthSession(session_id=session_id)
            self._session.add(row)
        row.assessment_id = result.assessment_id
        row.profile_id = result.profile_id
        row.session_secret_ref = result.session_secret_ref or ""
        row.status = result.status.value
        row.probe_status = result.probe_status
        row.evidence_refs = list(result.evidence_ids)
        row.error_code = result.error_code.value if result.error_code is not None else None
        row.updated_at = result.observed_at
        self._session.flush()
        return result

    def list(self, assessment_id: str) -> builtins.list[AuthenticationResult]:
        rows = (
            self._session.execute(
                select(models.AuthSession)
                .where(models.AuthSession.assessment_id == assessment_id)
                .order_by(models.AuthSession.profile_id)
            )
            .scalars()
            .all()
        )
        return [
            AuthenticationResult(
                assessment_id=row.assessment_id,
                profile_id=row.profile_id,
                status=AuthenticationStatus(row.status),
                session_secret_ref=row.session_secret_ref or None,
                evidence_ids=list(row.evidence_refs),
                error_code=ErrorCode(row.error_code) if row.error_code else None,
                probe_status=row.probe_status,
                observed_at=row.updated_at,
            )
            for row in rows
        ]


class TaskRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, task: Task) -> Task:
        row = models.Task(
            task_id=task.task_id,
            assessment_id=task.assessment_id,
            status=task.status.value,
            objective=task.objective,
            skill_ref=task.skill_ref,
            auth_profile_id=task.auth_profile_id,
            risk_level=task.risk_level.value,
            dependencies=list(task.dependencies),
            max_iterations=task.max_iterations,
            max_runtime_seconds=task.max_runtime_seconds,
            expected_evidence=[value.value for value in task.expected_evidence],
            error_code=task.error_code.value if task.error_code else None,
            limitation=task.limitation,
            created_at=task.created_at,
            updated_at=task.updated_at,
        )
        self._session.add(row)
        self._session.flush()
        return _task_contract(row)

    def get(self, task_id: str) -> Task | None:
        row = self._session.get(models.Task, task_id)
        return None if row is None else _task_contract(row)

    def list(self, assessment_id: str) -> builtins.list[Task]:
        rows = (
            self._session.execute(
                select(models.Task)
                .where(models.Task.assessment_id == assessment_id)
                .order_by(models.Task.created_at, models.Task.task_id)
            )
            .scalars()
            .all()
        )
        return [_task_contract(row) for row in rows]

    def update_status(
        self,
        task_id: str,
        status: TaskStatus,
        *,
        error_code: ErrorCode | None = None,
        limitation: str | None = None,
    ) -> Task:
        result = self._session.execute(
            update(models.Task)
            .where(models.Task.task_id == task_id)
            .values(
                status=status.value,
                error_code=error_code.value if error_code else None,
                limitation=limitation,
                # The creator's clock may be ahead of this one. A task that seems
                # to end before it began could never be loaded again.
                updated_at=func.greatest(models.Task.created_at, datetime.now(UTC)),
            )
            .returning(models.Task)
        )
        row = result.scalar_one_or_none()
        if row is None:
            raise RecordNotFound(f"task {task_id!r} does not exist")
        return _task_contract(row)

    def count(self, assessment_id: str) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.Task)
                .where(models.Task.assessment_id == assessment_id)
            )
            or 0
        )

    def get_by_task_id(self, task_id: str) -> Task | None:
        row = self._session.scalar(select(models.Task).where(models.Task.task_id == task_id))
        return None if row is None else _task_contract(row)


class ExecutionRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, result: ExecutionResult) -> ExecutionResult:
        row = models.Execution(
            execution_id=result.execution_id,
            action_id=result.action_id,
            assessment_id=result.assessment_id,
            task_id=result.task_id,
            status=result.status.value,
            error_code=result.error_code.value if result.error_code else None,
            started_at=result.started_at,
            finished_at=result.finished_at,
            http_status=result.http_status,
            request_ref=result.request_ref,
            response_ref=result.response_ref,
            evidence_refs=list(result.evidence_refs),
            worker_id=result.worker_id,
            execution_metadata=dict(result.metadata),
        )
        self._session.add(row)
        self._session.flush()
        return _execution_contract(row)

    def list(self, assessment_id: str) -> builtins.list[ExecutionResult]:
        rows = (
            self._session.execute(
                select(models.Execution)
                .where(models.Execution.assessment_id == assessment_id)
                .order_by(models.Execution.started_at, models.Execution.execution_id)
            )
            .scalars()
            .all()
        )
        return [_execution_contract(row) for row in rows]

    def action_types(self, assessment_id: str) -> dict[str, str]:
        """The type of every planned action, by action id."""

        table = models.ActionIntent
        rows = self._session.execute(
            select(table.action_id, table.action_type).where(table.assessment_id == assessment_id)
        )
        return {action_id: action_type for action_id, action_type in rows}

    def count(self, assessment_id: str) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.Execution)
                .where(models.Execution.assessment_id == assessment_id)
            )
            or 0
        )

    def get_by_action_id(self, action_id: str) -> ExecutionResult | None:
        row = self._session.scalar(
            select(models.Execution).where(models.Execution.action_id == action_id)
        )
        return None if row is None else _execution_contract(row)


class EvidenceRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, evidence: Evidence) -> Evidence:
        row = models.EvidenceRecord(
            evidence_id=evidence.evidence_id,
            assessment_id=evidence.assessment_id,
            task_id=evidence.task_id,
            evidence_type=evidence.type.value,
            target=evidence.target.model_dump(mode="json"),
            context=evidence.context.model_dump(mode="json"),
            artifacts=evidence.artifacts.model_dump(mode="json"),
            integrity=evidence.integrity.model_dump(mode="json"),
            observed_at=evidence.observed_at,
            redacted_ref=evidence.redacted_ref,
        )
        self._session.add(row)
        self._session.flush()
        return _evidence_contract(row)

    def get(self, evidence_id: str) -> Evidence | None:
        row = self._session.get(models.EvidenceRecord, evidence_id)
        return None if row is None else _evidence_contract(row)

    def list(self, assessment_id: str) -> builtins.list[Evidence]:
        rows = (
            self._session.execute(
                select(models.EvidenceRecord)
                .where(models.EvidenceRecord.assessment_id == assessment_id)
                .order_by(models.EvidenceRecord.observed_at, models.EvidenceRecord.evidence_id)
            )
            .scalars()
            .all()
        )
        return [_evidence_contract(row) for row in rows]

    def count(self, assessment_id: str) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.EvidenceRecord)
                .where(models.EvidenceRecord.assessment_id == assessment_id)
            )
            or 0
        )


class FindingRepository:
    """Evidence-linked findings. A row is never created without proof refs."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(self, finding: Finding) -> Finding:
        existing = self._session.get(models.FindingRecord, finding.finding_id)
        values = {
            "title": finding.title,
            "classification": finding.classification.model_dump(mode="json"),
            "severity": finding.severity.model_dump(mode="json"),
            "confidence": finding.confidence.model_dump(mode="json"),
            "affected": finding.affected.model_dump(mode="json"),
            "proof": finding.proof.model_dump(mode="json"),
            "remediation": finding.remediation.model_dump(mode="json"),
        }
        if existing is None:
            self._session.add(
                models.FindingRecord(
                    finding_id=finding.finding_id,
                    assessment_id=finding.assessment_id,
                    **values,
                )
            )
        else:
            for key, value in values.items():
                setattr(existing, key, value)
        for evidence_ref in finding.proof.evidence_refs:
            link = self._session.get(models.FindingEvidence, (finding.finding_id, evidence_ref))
            if link is None:
                self._session.add(
                    models.FindingEvidence(
                        finding_id=finding.finding_id,
                        evidence_id=evidence_ref,
                        relationship="supports",
                    )
                )
        self._session.flush()
        return finding

    def get(self, finding_id: str) -> Finding | None:
        row = self._session.get(models.FindingRecord, finding_id)
        return None if row is None else _finding_contract(row)

    def list(self, assessment_id: str) -> builtins.list[Finding]:
        rows = (
            self._session.execute(
                select(models.FindingRecord)
                .where(models.FindingRecord.assessment_id == assessment_id)
                .order_by(models.FindingRecord.finding_id)
            )
            .scalars()
            .all()
        )
        return [_finding_contract(row) for row in rows]

    def count(self, assessment_id: str) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.FindingRecord)
                .where(models.FindingRecord.assessment_id == assessment_id)
            )
            or 0
        )


def _finding_contract(row: models.FindingRecord) -> Finding:
    return Finding(
        finding_id=row.finding_id,
        assessment_id=row.assessment_id,
        title=row.title,
        classification=FindingClassification.model_validate(row.classification),
        severity=FindingSeverity.model_validate(row.severity),
        confidence=FindingConfidence.model_validate(row.confidence),
        affected=FindingAffected.model_validate(row.affected),
        proof=FindingProof.model_validate(row.proof),
        remediation=FindingRemediation.model_validate(row.remediation),
    )


class HypothesisRepository:
    """Agent proposals. Status never reaches CONFIRMED here."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(self, hypothesis: Hypothesis) -> Hypothesis:
        existing = self._session.get(models.HypothesisRecord, hypothesis.hypothesis_id)
        values = {
            "assessment_id": hypothesis.assessment_id,
            "task_id": hypothesis.task_id,
            "statement": hypothesis.statement,
            "status": hypothesis.status.value,
            "evidence_refs": list(hypothesis.evidence_refs),
            "skill_ref": hypothesis.skill_ref,
            "created_at": hypothesis.created_at,
        }
        if existing is None:
            self._session.add(
                models.HypothesisRecord(
                    hypothesis_id=hypothesis.hypothesis_id,
                    **values,
                )
            )
        else:
            for key, value in values.items():
                setattr(existing, key, value)
        self._session.flush()
        return hypothesis

    def get(self, hypothesis_id: str) -> Hypothesis | None:
        row = self._session.get(models.HypothesisRecord, hypothesis_id)
        return None if row is None else _hypothesis_contract(row)

    def list(self, assessment_id: str) -> builtins.list[Hypothesis]:
        rows = (
            self._session.execute(
                select(models.HypothesisRecord)
                .where(models.HypothesisRecord.assessment_id == assessment_id)
                .order_by(models.HypothesisRecord.hypothesis_id)
            )
            .scalars()
            .all()
        )
        return [_hypothesis_contract(row) for row in rows]

    def count(self, assessment_id: str) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.HypothesisRecord)
                .where(models.HypothesisRecord.assessment_id == assessment_id)
            )
            or 0
        )


def _hypothesis_contract(row: models.HypothesisRecord) -> Hypothesis:
    return Hypothesis(
        hypothesis_id=row.hypothesis_id,
        assessment_id=row.assessment_id,
        task_id=row.task_id,
        statement=row.statement,
        status=ConfidenceStatus(row.status),
        evidence_refs=[str(ref) for ref in row.evidence_refs],
        skill_ref=row.skill_ref,
        created_at=row.created_at,
    )


class AuditRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def append(
        self,
        *,
        event_type: str,
        actor: str,
        action: str,
        timestamp: datetime,
        assessment_id: str | None = None,
        decision: str | None = None,
        policy_version: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> AuditEvent:
        # Serialize chain appends across every API/runner process.
        self._session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext('aihacker.audit_chain'))")
        )
        last = (
            self._session.execute(
                select(models.AuditEventRecord)
                .order_by(models.AuditEventRecord.seq.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )
        seq = 0 if last is None else last.seq + 1
        prev_hash = GENESIS_HASH if last is None else last.hash
        event = build_audit_event(
            prev_hash=prev_hash,
            event_id=f"aud_{uuid.uuid4().hex[:24]}",
            assessment_id=assessment_id,
            event_type=event_type,
            actor=actor,
            action=action,
            decision=decision,
            policy_version=policy_version,
            payload=payload or {},
            timestamp=timestamp,
        )
        self._session.add(
            models.AuditEventRecord(
                event_id=event.event_id,
                seq=seq,
                assessment_id=event.assessment_id,
                event_type=event.event_type,
                actor=event.actor,
                action=event.action,
                decision=event.decision,
                policy_version=event.policy_version,
                payload=dict(event.payload),
                timestamp=event.timestamp,
                prev_hash=event.prev_hash,
                hash=event.hash,
            )
        )
        self._session.flush()
        return event

    def gateway_errors(self, assessment_id: str, grant_id: str) -> int:
        """How many requests of one tool run were answered with an HTTP error."""

        payload = models.AuditEventRecord.payload
        statement = (
            select(func.count())
            .select_from(models.AuditEventRecord)
            .where(
                models.AuditEventRecord.assessment_id == assessment_id,
                models.AuditEventRecord.event_type == "GATEWAY_RESULT",
                payload["grant_id"].astext == grant_id,
                payload["http_status"].astext >= "400",
            )
        )
        return self._session.execute(statement).scalar_one()

    def gateway_gaps(self, assessment_id: str, grant_id: str) -> builtins.list[dict[str, Any]]:
        """The questions of one tool run that were allowed but got no clear answer."""

        event = models.AuditEventRecord
        mine = (event.assessment_id == assessment_id, event.payload["grant_id"].astext == grant_id)
        open_ids = select(event.payload["decision_id"].astext).where(
            *mine,
            event.event_type == "GATEWAY_RESULT",
            event.payload["outcome"].astext.not_in(["COMPLETED", "REFUSED"]),
        )
        rows = self._session.scalars(
            select(event.payload)
            .where(
                *mine,
                event.event_type == "POLICY_DECISION",
                event.payload["decision_id"].astext.in_(open_ids),
            )
            .order_by(event.seq)
        )
        return [dict(payload["question"]) for payload in rows]

    def gateway_pages(self, assessment_id: str, grant_id: str) -> builtins.list[GatewayPage]:
        """The web requests of one tool run in order, with what became of each."""

        event = models.AuditEventRecord
        rows = self._session.execute(
            select(event.event_type, event.decision, event.payload)
            .where(
                event.assessment_id == assessment_id,
                event.payload["grant_id"].astext == grant_id,
                event.event_type.in_(["POLICY_DECISION", "GATEWAY_RESULT"]),
            )
            .order_by(event.seq)
        ).all()
        statuses = {
            payload["decision_id"]: payload.get("http_status")
            for kind, _, payload in rows
            if kind == "GATEWAY_RESULT"
        }
        pages = []
        for kind, decision, payload in rows:
            web = (payload.get("question") or {}).get("web")
            if kind != "POLICY_DECISION" or web is None:
                continue
            host = f"[{web['host']}]" if ":" in web["host"] else web["host"]
            pages.append(
                GatewayPage(
                    origin=f"{web['scheme']}://{host}:{web['port']}",
                    method=web["method"],
                    path=web["path"],
                    allowed=decision == Decision.ALLOW.value,
                    status_code=statuses.get(payload["decision_id"]),
                )
            )
        return pages

    def list(
        self,
        *,
        assessment_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> builtins.list[AuditEvent]:
        statement = select(models.AuditEventRecord).order_by(models.AuditEventRecord.seq)
        if assessment_id is not None:
            statement = statement.where(models.AuditEventRecord.assessment_id == assessment_id)
        rows = self._session.execute(statement.limit(limit).offset(offset)).scalars().all()
        return [
            AuditEvent(
                event_id=row.event_id,
                assessment_id=row.assessment_id,
                event_type=row.event_type,
                actor=row.actor,
                action=row.action,
                decision=row.decision,
                policy_version=row.policy_version,
                payload=dict(row.payload),
                timestamp=row.timestamp,
                prev_hash=row.prev_hash,
                hash=row.hash,
            )
            for row in rows
        ]

    def count(self, *, assessment_id: str | None = None) -> int:
        statement = select(func.count()).select_from(models.AuditEventRecord)
        if assessment_id is not None:
            statement = statement.where(models.AuditEventRecord.assessment_id == assessment_id)
        return int(self._session.scalar(statement) or 0)

    def verify(self) -> tuple[bool, int, str | None, str | None]:
        rows = (
            self._session.execute(
                select(models.AuditEventRecord).order_by(models.AuditEventRecord.seq)
            )
            .scalars()
            .all()
        )
        events = [
            AuditEvent(
                event_id=row.event_id,
                assessment_id=row.assessment_id,
                event_type=row.event_type,
                actor=row.actor,
                action=row.action,
                decision=row.decision,
                policy_version=row.policy_version,
                payload=dict(row.payload),
                timestamp=row.timestamp,
                prev_hash=row.prev_hash,
                hash=row.hash,
            )
            for row in rows
        ]
        valid, broken_event_id, reason = verify_audit_chain(events)
        return valid, len(events), broken_event_id, reason


class OutboxRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def append(
        self,
        *,
        assessment_id: str,
        event_type: str,
        payload: dict[str, Any],
        created_at: datetime,
    ) -> dict[str, Any]:
        self._session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
            {"lock_key": f"aihacker.outbox:{assessment_id}"},
        )
        max_seq = self._session.scalar(
            select(func.coalesce(func.max(models.OutboxEvent.seq), 0)).where(
                models.OutboxEvent.assessment_id == assessment_id
            )
        )
        seq = int(max_seq or 0) + 1
        event_id = f"evt_{uuid.uuid4().hex[:24]}"
        row = models.OutboxEvent(
            event_id=event_id,
            assessment_id=assessment_id,
            seq=seq,
            type=event_type,
            payload=payload,
            created_at=created_at,
        )
        self._session.add(row)
        self._session.flush()
        return {
            "event_id": event_id,
            "assessment_id": assessment_id,
            "seq": seq,
            "event_type": event_type,
            "payload": payload,
            "created_at": created_at,
        }

    def list_since(
        self, assessment_id: str, *, since_seq: int = 0, limit: int = 500
    ) -> list[dict[str, Any]]:
        rows = (
            self._session.execute(
                select(models.OutboxEvent)
                .where(
                    models.OutboxEvent.assessment_id == assessment_id,
                    models.OutboxEvent.seq > since_seq,
                )
                .order_by(models.OutboxEvent.seq)
                .limit(limit)
            )
            .scalars()
            .all()
        )
        return [self._message(row) for row in rows]

    def pending(self, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = (
            self._session.execute(
                select(models.OutboxEvent)
                .where(models.OutboxEvent.published_at.is_(None))
                .order_by(models.OutboxEvent.created_at, models.OutboxEvent.seq)
                .limit(limit)
            )
            .scalars()
            .all()
        )
        return [self._message(row) for row in rows]

    def mark_published(self, event_ids: Sequence[str], *, published_at: datetime) -> None:
        if not event_ids:
            return
        self._session.execute(
            update(models.OutboxEvent)
            .where(models.OutboxEvent.event_id.in_(event_ids))
            .values(published_at=published_at)
        )

    def max_seq(self, assessment_id: str) -> int:
        value = self._session.scalar(
            select(func.coalesce(func.max(models.OutboxEvent.seq), 0)).where(
                models.OutboxEvent.assessment_id == assessment_id
            )
        )
        return int(value or 0)

    @staticmethod
    def _message(row: models.OutboxEvent) -> dict[str, Any]:
        return {
            "event_id": row.event_id,
            "assessment_id": row.assessment_id,
            "seq": row.seq,
            "event_type": row.type,
            "payload": dict(row.payload),
            "created_at": row.created_at,
        }


class RouteRepository:
    """Evidence-backed route inventory for one assessment."""

    def __init__(self, session: Session) -> None:
        self._session = session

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
        existing = self._session.scalar(
            select(models.Route).where(
                models.Route.assessment_id == assessment_id,
                models.Route.method == method,
                models.Route.path_template == path_template,
            )
        )
        if existing is not None:
            existing.evidence_ref = evidence_ref
            existing.first_seen_at = first_seen_at
            existing.observed_url = observed_url
            self._session.flush()
            return existing.route_id
        route_id = f"route_{uuid.uuid4().hex[:24]}"
        self._session.add(
            models.Route(
                route_id=route_id,
                assessment_id=assessment_id,
                method=method,
                path_template=path_template,
                observed_url=observed_url,
                evidence_ref=evidence_ref,
                first_seen_at=first_seen_at,
            )
        )
        self._session.flush()
        return route_id

    def list(self, assessment_id: str) -> list[RouteRecord]:
        rows = (
            self._session.execute(
                select(models.Route)
                .where(models.Route.assessment_id == assessment_id)
                .order_by(models.Route.method, models.Route.path_template)
            )
            .scalars()
            .all()
        )
        return [
            RouteRecord(
                route_id=row.route_id,
                assessment_id=row.assessment_id,
                method=row.method,
                path_template=row.path_template,
                observed_url=row.observed_url,
                evidence_ref=row.evidence_ref,
                first_seen_at=row.first_seen_at,
            )
            for row in rows
        ]


class ParameterRepository:
    """Route parameters backed by observed response evidence."""

    def __init__(self, session: Session) -> None:
        self._session = session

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
        existing = self._session.scalar(
            select(models.RouteParameter).where(
                models.RouteParameter.assessment_id == assessment_id,
                models.RouteParameter.route_id == route_id,
                models.RouteParameter.name == name,
                models.RouteParameter.location == location,
                models.RouteParameter.owning_profile == owning_profile,
            )
        )
        if existing is not None:
            existing.observed_type = observed_type
            existing.source = source
            if evidence_ref is not None:
                existing.evidence_ref = evidence_ref
            self._session.flush()
            return existing.parameter_id
        parameter_id = f"param_{uuid.uuid4().hex[:24]}"
        self._session.add(
            models.RouteParameter(
                parameter_id=parameter_id,
                assessment_id=assessment_id,
                route_id=route_id,
                name=name,
                location=location,
                observed_type=observed_type,
                source=source,
                owning_profile=owning_profile,
                evidence_ref=evidence_ref,
                first_seen_at=first_seen_at,
            )
        )
        self._session.flush()
        return parameter_id

    def list(self, assessment_id: str) -> list[ParameterRecord]:
        rows = (
            self._session.execute(
                select(models.RouteParameter)
                .where(models.RouteParameter.assessment_id == assessment_id)
                .order_by(
                    models.RouteParameter.route_id,
                    models.RouteParameter.location,
                    models.RouteParameter.name,
                )
            )
            .scalars()
            .all()
        )
        return [
            ParameterRecord(
                parameter_id=row.parameter_id,
                assessment_id=row.assessment_id,
                route_id=row.route_id,
                name=row.name,
                location=row.location,
                observed_type=row.observed_type,
                source=row.source,
                owning_profile=row.owning_profile,
                evidence_ref=row.evidence_ref,
                first_seen_at=row.first_seen_at,
            )
            for row in rows
        ]


class FormRepository:
    """HTML forms backed by observed response evidence."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(
        self,
        *,
        assessment_id: str,
        route_id: str | None,
        method: str,
        action_url: str,
        path_template: str,
        field_names: Sequence[str],
        owning_profile: str,
        evidence_ref: str | None,
        first_seen_at: datetime,
    ) -> str:
        existing = self._session.scalar(
            select(models.DiscoveredForm).where(
                models.DiscoveredForm.assessment_id == assessment_id,
                models.DiscoveredForm.method == method,
                models.DiscoveredForm.action_url == action_url,
                models.DiscoveredForm.owning_profile == owning_profile,
            )
        )
        names = list(dict.fromkeys(field_names))
        if existing is not None:
            existing.route_id = route_id
            existing.path_template = path_template
            existing.field_names = names
            if evidence_ref is not None:
                existing.evidence_ref = evidence_ref
            self._session.flush()
            return existing.form_id
        form_id = f"form_{uuid.uuid4().hex[:24]}"
        self._session.add(
            models.DiscoveredForm(
                form_id=form_id,
                assessment_id=assessment_id,
                route_id=route_id,
                method=method,
                action_url=action_url,
                path_template=path_template,
                field_names=names,
                owning_profile=owning_profile,
                evidence_ref=evidence_ref,
                first_seen_at=first_seen_at,
            )
        )
        self._session.flush()
        return form_id

    def list(self, assessment_id: str) -> list[FormRecord]:
        rows = (
            self._session.execute(
                select(models.DiscoveredForm)
                .where(models.DiscoveredForm.assessment_id == assessment_id)
                .order_by(models.DiscoveredForm.method, models.DiscoveredForm.action_url)
            )
            .scalars()
            .all()
        )
        return [
            FormRecord(
                form_id=row.form_id,
                assessment_id=row.assessment_id,
                route_id=row.route_id,
                method=row.method,
                action_url=row.action_url,
                path_template=row.path_template,
                field_names=tuple(str(value) for value in row.field_names),
                owning_profile=row.owning_profile,
                evidence_ref=row.evidence_ref,
                first_seen_at=row.first_seen_at,
            )
            for row in rows
        ]


class ObjectRepository:
    """Discovered object identifiers and the auth profile that observed them."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(
        self,
        *,
        assessment_id: str,
        object_type: str,
        object_value: str,
        owning_profile: str | None,
        evidence_ref: str | None = None,
    ) -> str:
        existing = self._session.scalar(
            select(models.DiscoveredObject).where(
                models.DiscoveredObject.assessment_id == assessment_id,
                models.DiscoveredObject.object_type == object_type,
                models.DiscoveredObject.object_value == object_value,
                models.DiscoveredObject.owning_profile == owning_profile,
            )
        )
        if existing is not None:
            if evidence_ref is not None:
                existing.evidence_ref = evidence_ref
            self._session.flush()
            return existing.object_id
        object_id = f"obj_{uuid.uuid4().hex[:24]}"
        self._session.add(
            models.DiscoveredObject(
                object_id=object_id,
                assessment_id=assessment_id,
                object_type=object_type,
                object_value=object_value,
                owning_profile=owning_profile,
                evidence_ref=evidence_ref,
            )
        )
        self._session.flush()
        return object_id

    def list(self, assessment_id: str) -> list[ObjectRecord]:
        rows = (
            self._session.execute(
                select(models.DiscoveredObject)
                .where(models.DiscoveredObject.assessment_id == assessment_id)
                .order_by(models.DiscoveredObject.object_type, models.DiscoveredObject.object_value)
            )
            .scalars()
            .all()
        )
        return [
            ObjectRecord(
                object_id=row.object_id,
                assessment_id=row.assessment_id,
                object_type=row.object_type,
                object_value=row.object_value,
                owning_profile=row.owning_profile,
                evidence_ref=row.evidence_ref,
                created_at=row.created_at,
            )
            for row in rows
        ]


class ReportArtifactRepository:
    """Immutable report artifact rows; rows are never updated or deleted."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, artifact: ReportArtifact) -> ReportArtifact:
        row = models.ReportArtifact(
            report_id=artifact.report_id,
            assessment_id=artifact.assessment_id,
            format=artifact.format.value,
            object_ref=artifact.object_ref,
            sha256=artifact.sha256,
            version=artifact.version,
            created_at=artifact.created_at,
        )
        self._session.add(row)
        self._session.flush()
        return artifact

    def get(self, report_id: str) -> ReportArtifact | None:
        row = self._session.get(models.ReportArtifact, report_id)
        return None if row is None else _report_artifact_contract(row)

    def list(self, assessment_id: str) -> builtins.list[ReportArtifact]:
        rows = (
            self._session.execute(
                select(models.ReportArtifact)
                .where(models.ReportArtifact.assessment_id == assessment_id)
                .order_by(models.ReportArtifact.created_at, models.ReportArtifact.report_id)
            )
            .scalars()
            .all()
        )
        return [_report_artifact_contract(row) for row in rows]

    def count(self, assessment_id: str) -> int:
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(models.ReportArtifact)
                .where(models.ReportArtifact.assessment_id == assessment_id)
            )
            or 0
        )

    def next_version(self, assessment_id: str) -> int:
        value = self._session.scalar(
            select(func.coalesce(func.max(models.ReportArtifact.version), 0)).where(
                models.ReportArtifact.assessment_id == assessment_id
            )
        )
        return int(value or 0) + 1


def _report_artifact_contract(row: models.ReportArtifact) -> ReportArtifact:
    return ReportArtifact(
        report_id=row.report_id,
        assessment_id=row.assessment_id,
        format=row.format,
        object_ref=row.object_ref,
        sha256=row.sha256,
        version=row.version,
        created_at=row.created_at,
    )


@dataclass(frozen=True, slots=True)
class ValidationRecord:
    """A persisted validator verdict for one candidate finding."""

    validation_id: str
    assessment_id: str
    result: ValidationResult
    created_at: datetime


@dataclass(frozen=True, slots=True)
class AgentRunRecord:
    """One agent run against one task; provenance for replay attribution."""

    run_id: str
    task_id: str
    agent_role: str
    model_profile: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    error_code: str | None
    metadata: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ModelCallRecord:
    """One model request/response accounting row; provenance for replay."""

    call_id: str
    assessment_id: str
    task_id: str
    request_id: str
    response_id: str | None
    agent_role: str
    model_profile: str
    model_id: str
    input_tokens: int | None
    output_tokens: int | None
    latency_ms: int
    outcome: str
    created_at: datetime


class ValidationRepository:
    """Persisted validator verdicts. Rows are append-only (DB trigger)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, record: ValidationRecord) -> ValidationRecord:
        result = record.result
        self._session.add(
            models.ValidationResultRecord(
                validation_id=record.validation_id,
                assessment_id=record.assessment_id,
                candidate_id=result.candidate_id,
                validator=result.validator,
                checks=dict(result.checks),
                markers_matched=list(result.markers_matched),
                evidence_refs=list(result.evidence_refs),
                verdict=result.verdict.value,
                reasons=list(result.reasons),
                created_at=record.created_at,
            )
        )
        self._session.flush()
        return record

    def get(self, validation_id: str) -> ValidationRecord | None:
        row = self._session.get(models.ValidationResultRecord, validation_id)
        if row is None:
            return None
        return ValidationRecord(
            validation_id=row.validation_id,
            assessment_id=row.assessment_id,
            result=ValidationResult(
                candidate_id=row.candidate_id,
                validator=row.validator,
                checks=dict(row.checks),
                markers_matched=list(row.markers_matched),
                evidence_refs=list(row.evidence_refs),
                verdict=ConfidenceStatus(row.verdict),
                reasons=list(row.reasons),
            ),
            created_at=row.created_at,
        )

    def list(self, assessment_id: str) -> builtins.list[ValidationRecord]:
        rows = (
            self._session.execute(
                select(models.ValidationResultRecord)
                .where(models.ValidationResultRecord.assessment_id == assessment_id)
                .order_by(
                    models.ValidationResultRecord.created_at,
                    models.ValidationResultRecord.validation_id,
                )
            )
            .scalars()
            .all()
        )
        return [
            ValidationRecord(
                validation_id=row.validation_id,
                assessment_id=row.assessment_id,
                result=ValidationResult(
                    candidate_id=row.candidate_id,
                    validator=row.validator,
                    checks=dict(row.checks),
                    markers_matched=[str(item) for item in row.markers_matched],
                    evidence_refs=[str(item) for item in row.evidence_refs],
                    verdict=ConfidenceStatus(row.verdict),
                    reasons=[str(item) for item in row.reasons],
                ),
                created_at=row.created_at,
            )
            for row in rows
        ]


class AgentRunRepository:
    """Agent run provenance. ``agent_runs`` has no assessment column, so the
    assessment is resolved through the owning task."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, run_id: str) -> AgentRunRecord | None:
        row = self._session.get(models.AgentRun, run_id)
        if row is None:
            return None
        return AgentRunRecord(
            run_id=row.run_id,
            task_id=row.task_id,
            agent_role=row.agent_role,
            model_profile=row.model_profile,
            status=row.status,
            started_at=row.started_at,
            finished_at=row.finished_at,
            error_code=row.error_code,
            metadata=dict(row.run_metadata),
        )

    def create(self, record: AgentRunRecord) -> AgentRunRecord:
        self._session.add(
            models.AgentRun(
                run_id=record.run_id,
                task_id=record.task_id,
                agent_role=record.agent_role,
                model_profile=record.model_profile,
                status=record.status,
                started_at=record.started_at,
                finished_at=record.finished_at,
                error_code=record.error_code,
                run_metadata=dict(record.metadata),
            )
        )
        self._session.flush()
        return record

    def list_for_assessment(self, assessment_id: str) -> builtins.list[AgentRunRecord]:
        rows = (
            self._session.execute(
                select(models.AgentRun)
                .join(models.Task, models.AgentRun.task_id == models.Task.task_id)
                .where(models.Task.assessment_id == assessment_id)
                .order_by(models.AgentRun.started_at, models.AgentRun.run_id)
            )
            .scalars()
            .all()
        )
        return [
            AgentRunRecord(
                run_id=row.run_id,
                task_id=row.task_id,
                agent_role=row.agent_role,
                model_profile=row.model_profile,
                status=row.status,
                started_at=row.started_at,
                finished_at=row.finished_at,
                error_code=row.error_code,
                metadata=dict(row.run_metadata),
            )
            for row in rows
        ]


class ModelCallRepository:
    """Model call accounting rows for replay provenance."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, call_id: str) -> ModelCallRecord | None:
        row = self._session.get(models.ModelCall, call_id)
        if row is None:
            return None
        return ModelCallRecord(
            call_id=row.call_id,
            assessment_id=row.assessment_id,
            task_id=row.task_id,
            request_id=row.request_id,
            response_id=row.response_id,
            agent_role=row.agent_role,
            model_profile=row.model_profile,
            model_id=row.model_id,
            input_tokens=row.input_tokens,
            output_tokens=row.output_tokens,
            latency_ms=row.latency_ms,
            outcome=row.outcome,
            created_at=row.created_at,
        )

    def create(self, record: ModelCallRecord) -> ModelCallRecord:
        self._session.add(
            models.ModelCall(
                call_id=record.call_id,
                assessment_id=record.assessment_id,
                task_id=record.task_id,
                request_id=record.request_id,
                response_id=record.response_id,
                agent_role=record.agent_role,
                model_profile=record.model_profile,
                model_id=record.model_id,
                input_tokens=record.input_tokens,
                output_tokens=record.output_tokens,
                latency_ms=record.latency_ms,
                outcome=record.outcome,
                created_at=record.created_at,
            )
        )
        self._session.flush()
        return record

    def list(self, assessment_id: str) -> builtins.list[ModelCallRecord]:
        rows = (
            self._session.execute(
                select(models.ModelCall)
                .where(models.ModelCall.assessment_id == assessment_id)
                .order_by(models.ModelCall.created_at, models.ModelCall.call_id)
            )
            .scalars()
            .all()
        )
        return [
            ModelCallRecord(
                call_id=row.call_id,
                assessment_id=row.assessment_id,
                task_id=row.task_id,
                request_id=row.request_id,
                response_id=row.response_id,
                agent_role=row.agent_role,
                model_profile=row.model_profile,
                model_id=row.model_id,
                input_tokens=row.input_tokens,
                output_tokens=row.output_tokens,
                latency_ms=row.latency_ms,
                outcome=row.outcome,
                created_at=row.created_at,
            )
            for row in rows
        ]


class UnitOfWork:
    """One transaction with every repository the Phase 1 core needs."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.assessments = AssessmentRepository(session)
        self.scope = ScopeRepository(session)
        self.auth_profiles = AuthProfileRepository(session)
        self.auth_sessions = AuthSessionRepository(session)
        self.tasks = TaskRepository(session)
        self.executions = ExecutionRepository(session)
        self.evidence = EvidenceRepository(session)
        self.findings = FindingRepository(session)
        self.hypotheses = HypothesisRepository(session)
        self.audit = AuditRepository(session)
        self.outbox = OutboxRepository(session)
        self.objects = ObjectRepository(session)
        self.routes = RouteRepository(session)
        self.parameters = ParameterRepository(session)
        self.forms = FormRepository(session)
        self.reports = ReportArtifactRepository(session)
        self.validations = ValidationRepository(session)
        self.agent_runs = AgentRunRepository(session)
        self.model_calls = ModelCallRepository(session)
        self.proxy_exchanges = ProxyExchangeRepository(session)
        self.tool_runs = ToolRunRepository(session)
        self.tool_grants = ToolGrantRepository(session)
        self.tool_jobs = ToolJobRepository(session)
        self.assets = AssetRepository(session)
        self.asset_observations = AssetObservationRepository(session)
        self.asset_relationships = AssetRelationshipRepository(session)
        self.web_endpoints = WebEndpointRepository(session)
        self.cves = CveRepository(session)

    def commit(self) -> None:
        self.session.commit()

    def rollback(self) -> None:
        self.session.rollback()

    def __enter__(self) -> UnitOfWork:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()


class UnitOfWorkFactory:
    """Callable factory used by the API and the workflow runner."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    @contextmanager
    def __call__(self) -> Iterator[UnitOfWork]:
        session = self._session_factory()
        unit = UnitOfWork(session)
        try:
            yield unit
            unit.commit()
        except Exception:
            unit.rollback()
            raise
        finally:
            session.close()


def record_intent(unit: UnitOfWork, intent: ActionIntent, *, now: datetime) -> None:
    """Persist an ActionIntent row before it is sent to a worker."""

    unit.session.add(
        models.ActionIntent(
            action_id=intent.action_id,
            assessment_id=intent.assessment_id,
            task_id=intent.task_id,
            action_type=intent.action_type.value,
            origin=intent.target.origin,
            path=intent.target.path,
            method=intent.target.method,
            auth_profile=intent.auth_profile,
            skill_ref=intent.skill_ref,
            risk_level=intent.risk_level.value,
            purpose=intent.purpose,
            expected_evidence=list(intent.expected_evidence),
            max_attempts=intent.max_attempts,
            timeout_seconds=intent.timeout_seconds,
            scope_reference=intent.scope_reference,
            body_secret_refs=dict(intent.body_secret_refs),
            header_secret_refs=dict(intent.header_secret_refs),
            header_templates=dict(intent.header_templates),
        )
    )
    unit.session.flush()


@dataclass(frozen=True, slots=True)
class ProxyExchangeRow:
    """One persisted proxy exchange row."""

    exchange_id: str
    assessment_id: str
    action_id: str | None
    method: str
    url: str
    status_code: int | None
    response_time_ms: int | None
    request_headers: dict[str, str]
    request_body_b64: str | None
    response_headers: dict[str, str]
    response_body_b64: str | None
    resolved_ips: list[str]
    decision: str
    error_code: str | None
    created_at: datetime


class ProxyExchangeRepository:
    """Persistent proxy exchange log with filtering support."""

    def __init__(self, session: Session) -> None:
        self._session = session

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
        row = models.ProxyExchangeRecord(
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
        self._session.add(row)
        self._session.flush()
        return ProxyExchangeRow(
            exchange_id=row.exchange_id,
            assessment_id=row.assessment_id,
            action_id=row.action_id,
            method=row.method,
            url=row.url,
            status_code=row.status_code,
            response_time_ms=row.response_time_ms,
            request_headers=dict(row.request_headers),
            request_body_b64=row.request_body_b64,
            response_headers=dict(row.response_headers),
            response_body_b64=row.response_body_b64,
            resolved_ips=list(row.resolved_ips),
            decision=row.decision,
            error_code=row.error_code,
            created_at=row.created_at,
        )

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
    ) -> tuple[builtins.list[ProxyExchangeRow], int]:
        statement = select(models.ProxyExchangeRecord)
        if assessment_id is not None:
            statement = statement.where(models.ProxyExchangeRecord.assessment_id == assessment_id)
        if method is not None:
            statement = statement.where(models.ProxyExchangeRecord.method == method.upper())
        if status_code is not None:
            statement = statement.where(models.ProxyExchangeRecord.status_code == status_code)
        if decision is not None:
            statement = statement.where(models.ProxyExchangeRecord.decision == decision)
        if search is not None:
            like = f"%{search}%"
            statement = statement.where(
                sa.or_(
                    models.ProxyExchangeRecord.url.ilike(like),
                    models.ProxyExchangeRecord.method.ilike(like),
                )
            )
        count_stmt = select(func.count()).select_from(statement.subquery())
        total = int(self._session.scalar(count_stmt) or 0)
        statement = statement.order_by(
            models.ProxyExchangeRecord.created_at.desc(),
            models.ProxyExchangeRecord.exchange_id,
        )
        rows = self._session.execute(statement.limit(limit).offset(offset)).scalars().all()
        return (
            [
                ProxyExchangeRow(
                    exchange_id=row.exchange_id,
                    assessment_id=row.assessment_id,
                    action_id=row.action_id,
                    method=row.method,
                    url=row.url,
                    status_code=row.status_code,
                    response_time_ms=row.response_time_ms,
                    request_headers=dict(row.request_headers),
                    request_body_b64=row.request_body_b64,
                    response_headers=dict(row.response_headers),
                    response_body_b64=row.response_body_b64,
                    resolved_ips=list(row.resolved_ips),
                    decision=row.decision,
                    error_code=row.error_code,
                    created_at=row.created_at,
                )
                for row in rows
            ],
            total,
        )

    def get(self, exchange_id: str) -> ProxyExchangeRow | None:
        row = self._session.get(models.ProxyExchangeRecord, exchange_id)
        if row is None:
            return None
        return ProxyExchangeRow(
            exchange_id=row.exchange_id,
            assessment_id=row.assessment_id,
            action_id=row.action_id,
            method=row.method,
            url=row.url,
            status_code=row.status_code,
            response_time_ms=row.response_time_ms,
            request_headers=dict(row.request_headers),
            request_body_b64=row.request_body_b64,
            response_headers=dict(row.response_headers),
            response_body_b64=row.response_body_b64,
            resolved_ips=list(row.resolved_ips),
            decision=row.decision,
            error_code=row.error_code,
            created_at=row.created_at,
        )

    def count(self, *, assessment_id: str | None = None) -> int:
        statement = select(func.count()).select_from(models.ProxyExchangeRecord)
        if assessment_id is not None:
            statement = statement.where(models.ProxyExchangeRecord.assessment_id == assessment_id)
        return int(self._session.scalar(statement) or 0)
