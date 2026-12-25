"""Application-core lifecycle logic. No sockets, no agents, no target access."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, cast
from urllib.parse import urlsplit

from cve_intelligence.catalogue import possible_cves
from evidence.hashing import verify_integrity
from orchestrator.mapping import STAGES, mapping_task_id, stop_mapping
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.redaction import redact_bytes
from policy_engine.secrets import EncryptedLocalSecretStore
from policy_engine.validators import (
    Violation,
    engagement_violations,
    lab_network_violations,
    mode_violations,
)

from aihacker_database import InvalidTransition, RecordNotFound, UnitOfWorkFactory
from api.services.inventory import build_inventory_snapshot
from api.settings import DEFAULT_LAB_NETWORKS
from contracts.action import ActionIntent, Target
from contracts.api_models import (
    AssessmentDetail,
    AssessmentListResponse,
    AssessmentSummary,
    AssetCount,
    AssetListResponse,
    AuditEventListResponse,
    AuditVerificationResult,
    AuthProfileDraft,
    CancelAssessmentRequest,
    CreateAssessmentRequest,
    EndpointListResponse,
    EvidenceListResponse,
    EvidenceView,
    FindingListResponse,
    HypothesisListResponse,
    InventorySnapshot,
    LifecycleRequest,
    MappingRun,
    MappingSnapshot,
    MappingStage,
    OutboxMessage,
    PossibleCveResponse,
    PreflightReport,
    ProbeActionRequest,
    ProbeResponse,
    RevokeAssessmentRequest,
    ScopeUpdateRequest,
    TaskListResponse,
    WorkerTokenResponse,
)
from contracts.assessment import (
    ACTIVE_CHECK_CATEGORIES,
    Assessment,
    AuthorizationGrant,
    AuthProfile,
    EngagementRules,
    EngagementTarget,
    ScopeEntry,
    has_active_check_category,
)
from contracts.auth import credential_secret_ref, session_secret_ref
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    TERMINAL_TASK_STATUSES,
    ActionType,
    AssessmentState,
    AssetKind,
    ErrorCode,
    LoginType,
    MappingStatus,
    RiskLevel,
    ScanProfile,
    ScopeStatus,
    TaskStatus,
)
from contracts.interfaces import ObjectStore, WorkflowEngine

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]
JobStatus = Literal["QUEUED", "CLAIMED", "FINISHED"]


def _object_key(ref: str) -> str:
    prefix = "object://"
    if not ref.startswith(prefix):
        raise ValueError(f"not an object reference: {ref!r}")
    return ref[len(prefix) :]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_worker_token(
    *,
    signing_key: str,
    job_id: str,
    scope: str,
    ttl_seconds: float = 300.0,
    now: float | None = None,
) -> str:
    """Sign a short-lived worker token (HMAC-SHA256, same format as workers.token)."""
    import time

    issued_at = int(now if now is not None else time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "job_id": job_id,
        "scope": scope,
        "iat": issued_at,
        "exp": issued_at + int(ttl_seconds),
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    signature = hmac.new(signing_key.encode(), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{signature_b64}"


def _mapping_status(state: AssessmentState, stages: list[MappingStage]) -> MappingStatus:
    if not stages:
        return MappingStatus.NOT_REQUESTED
    if all(stage.status is TaskStatus.SUCCEEDED for stage in stages):
        return MappingStatus.COMPLETE
    if state in TERMINAL_ASSESSMENT_STATES or all(
        stage.status in TERMINAL_TASK_STATUSES for stage in stages
    ):
        return MappingStatus.INCOMPLETE
    if all(stage.status is TaskStatus.PENDING for stage in stages):
        return MappingStatus.WAITING
    return MappingStatus.RUNNING


def _discovery_payload(rules: EngagementRules) -> dict[str, Any] | None:
    """Domains and exclusions are part of the authorization, so the audit keeps them."""

    if rules.discovery is None:
        return None
    return rules.discovery.model_dump(mode="json", exclude={"schema_version"})


def _authorization_payload(rules: EngagementRules) -> dict[str, Any]:
    """What the audit keeps about who allowed this engagement, and on what proof."""

    return {
        "engagement_type": rules.engagement_type.value,
        "approved_by": rules.authorization.approved_by,
        "program_name": rules.program_name,
        "authorization_source": rules.authorization_source,
        "evidence_of_authorization": rules.evidence_of_authorization,
        "program_policy_reference": rules.program_policy_reference,
    }


class AssessmentService:
    """Deterministic lifecycle transitions with audit and outbox in one transaction."""

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        secret_store: EncryptedLocalSecretStore,
        object_store: ObjectStore,
        *,
        clock: Clock | None = None,
        workflow_engine: WorkflowEngine | None = None,
        settings: Any = None,
        lab_networks: Sequence[str] = DEFAULT_LAB_NETWORKS,
    ) -> None:
        self._uow_factory = uow_factory
        self._secrets = secret_store
        self._objects = object_store
        self._clock = clock or (lambda: datetime.now(UTC))
        self._workflow_engine = workflow_engine
        self._settings = settings
        self._lab_networks = tuple(lab_networks)

    # ------------------------------------------------------------------ reads
    def list_assessments(self, *, limit: int = 50, offset: int = 0) -> AssessmentListResponse:
        with self._uow_factory() as unit:
            rows = unit.assessments.list(limit=limit, offset=offset)
            items = [self._summary(unit, row) for row in rows]
            return AssessmentListResponse(items=items, total=unit.assessments.count())

    def get_detail(self, assessment_id: str) -> AssessmentDetail:
        with self._uow_factory() as unit:
            return self._detail(unit, assessment_id)

    def list_tasks(self, assessment_id: str) -> TaskListResponse:
        with self._uow_factory() as unit:
            items = unit.tasks.list(assessment_id)
            return TaskListResponse(items=items, total=len(items))

    def list_events(self, assessment_id: str, *, since_seq: int = 0) -> list[OutboxMessage]:
        with self._uow_factory() as unit:
            return [
                OutboxMessage.model_validate(message)
                for message in unit.outbox.list_since(assessment_id, since_seq=since_seq)
            ]

    def list_evidence(self, assessment_id: str) -> EvidenceListResponse:
        with self._uow_factory() as unit:
            items = unit.evidence.list(assessment_id)
            return EvidenceListResponse(items=items, total=len(items))

    def list_findings(self, assessment_id: str) -> FindingListResponse:
        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            items = unit.findings.list(assessment_id)
            return FindingListResponse(items=items, total=len(items))

    def list_hypotheses(self, assessment_id: str) -> HypothesisListResponse:
        """Agent proposals for one assessment; never a confirmation surface."""

        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            items = unit.hypotheses.list(assessment_id)
            return HypothesisListResponse(items=items, total=len(items))

    def inventory(self, assessment_id: str) -> InventorySnapshot:
        """Return the evidence-backed route and object inventory.

        The service exposes what the runner stored from verified artifacts; it
        never reads lab files, ground truth, or target internals.
        """

        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            return build_inventory_snapshot(unit, assessment_id)

    def list_assets(
        self,
        assessment_id: str,
        *,
        kind: AssetKind | None = None,
        scope_status: ScopeStatus | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> AssetListResponse:
        with self._uow_factory() as unit:
            engagement_id = self._require(unit, assessment_id).assessment.engagement_id
            return AssetListResponse(
                items=unit.assets.list(
                    engagement_id,
                    kind=kind,
                    scope_status=scope_status,
                    limit=limit,
                    offset=offset,
                ),
                total=unit.assets.count(engagement_id, kind=kind, scope_status=scope_status),
            )

    def list_endpoints(
        self, assessment_id: str, *, limit: int = 100, offset: int = 0
    ) -> EndpointListResponse:
        """What crawling found. Leads only: the scan does not test them."""

        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            return EndpointListResponse(
                items=unit.web_endpoints.list(assessment_id, limit=limit, offset=offset),
                total=unit.web_endpoints.count(assessment_id),
            )

    def possible_cves(self, assessment_id: str) -> PossibleCveResponse:
        """CVEs that fit the announced versions, from the local list. Leads only."""

        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            seen = unit.asset_observations.technologies(assessment_id)
            return PossibleCveResponse(
                assessment_id=assessment_id, items=possible_cves(unit, seen, self._clock())
            )

    def mapping(self, assessment_id: str) -> MappingSnapshot:
        """What asset mapping did so far. Unfinished and failed runs are part of it."""

        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            rules = self._rules(unit, assessment_id)
            engagement_id = row.assessment.engagement_id
            runs = {run.tool_run_id: run for run in unit.tool_runs.list(assessment_id)}
            jobs = unit.tool_jobs.list(assessment_id)
            stages = []
            for tool_id in STAGES if rules.discovery is not None else ():
                task = unit.tasks.get(mapping_task_id(assessment_id, tool_id))
                if task is None:
                    stages.append(MappingStage(tool_id=tool_id, status=TaskStatus.PENDING))
                    continue
                stages.append(
                    MappingStage(
                        tool_id=tool_id,
                        status=task.status,
                        objective=task.objective,
                        limitation=task.limitation,
                        runs=[
                            MappingRun(
                                tool_run_id=job.job.tool_run_id,
                                status=cast("JobStatus", job.status),
                                input_count=len(job.job.inputs),
                                requested_at=job.created_at,
                                claimed_at=job.claimed_at,
                                run=runs.get(job.job.tool_run_id),
                            )
                            for job in jobs
                            if job.task_id == task.task_id
                        ],
                    )
                )
            return MappingSnapshot(
                assessment_id=assessment_id,
                status=_mapping_status(row.assessment.state, stages),
                stages=stages,
                assets=[
                    AssetCount(kind=kind, state=state, scope_status=scope, count=count)
                    for kind, state, scope, count in unit.assets.summary(engagement_id)
                ],
            )

    def list_audit(
        self, *, assessment_id: str | None = None, limit: int = 100, offset: int = 0
    ) -> AuditEventListResponse:
        with self._uow_factory() as unit:
            valid, _, _, _ = unit.audit.verify()
            return AuditEventListResponse(
                items=unit.audit.list(assessment_id=assessment_id, limit=limit, offset=offset),
                total=unit.audit.count(assessment_id=assessment_id),
                chain_valid=valid,
            )

    def verify_audit(self) -> AuditVerificationResult:
        with self._uow_factory() as unit:
            valid, total, broken_event_id, reason = unit.audit.verify()
            return AuditVerificationResult(
                valid=valid,
                total_events=total,
                verified_events=total if valid else 0,
                broken_event_id=broken_event_id,
                reason=reason,
            )

    def evidence_view(self, evidence_id: str) -> EvidenceView:
        with self._uow_factory() as unit:
            evidence = unit.evidence.get(evidence_id)
        if evidence is None:
            raise RecordNotFound(f"evidence {evidence_id!r} does not exist")

        request_bytes = asyncio.run(self._objects.get(_object_key(evidence.artifacts.request_ref)))
        response_bytes: bytes | None = None
        if evidence.artifacts.response_ref is not None:
            response_bytes = asyncio.run(
                self._objects.get(_object_key(evidence.artifacts.response_ref))
            )
        verified = verify_integrity(evidence.integrity, request_bytes, response_bytes)
        preview = ""
        if evidence.redacted_ref is not None:
            preview = asyncio.run(self._objects.get(_object_key(evidence.redacted_ref))).decode(
                "utf-8", errors="replace"
            )
        else:
            preview = redact_bytes(request_bytes).decode("utf-8", errors="replace")
        return EvidenceView(
            evidence=evidence,
            redacted_request_preview=preview[:4000],
            redacted_response_preview=(
                redact_bytes(response_bytes).decode("utf-8", errors="replace")[:4000]
                if response_bytes is not None
                else None
            ),
            integrity_verified=verified,
        )

    # ---------------------------------------------------------------- writes
    def create(self, request: CreateAssessmentRequest) -> AssessmentDetail:
        now = self._clock()
        suffix = uuid.uuid4().hex[:12]
        assessment_id = f"asmt_{suffix}"
        engagement_id = request.engagement_id or f"eng_{suffix}"
        profile_ids = [profile.profile_id for profile in request.auth_profiles]
        permitted = list(dict.fromkeys([*request.permitted_profiles, *profile_ids]))
        rules = EngagementRules(
            engagement_id=engagement_id,
            target=EngagementTarget(
                origins=request.target_origins,
                allowed_paths=request.allowed_paths,
                excluded_paths=request.excluded_paths,
            ),
            authorization=AuthorizationGrant(
                approved=True,
                approved_by=request.approved_by,
                expires_at=request.expires_at,
            ),
            constraints=request.constraints,
            allowed_action_types=list(ActionType),
            permitted_profiles=permitted,
            allow_wildcard_origins=request.allow_wildcard_origins,
            allow_private_ranges=request.allow_private_ranges,
            allowed_private_cidrs=request.allowed_private_cidrs,
            scan_profile=request.scan_profile,
            allow_weaponized=request.allow_weaponized,
            discovery=request.discovery,
            notes=request.notes,
            program_name=request.program_name,
            authorization_source=request.authorization_source,
            program_policy_reference=request.program_policy_reference,
            evidence_of_authorization=request.evidence_of_authorization,
            engagement_type=request.engagement_type,
        )
        self._require_valid_mode(rules)
        assessment = Assessment(
            assessment_id=assessment_id,
            name=request.name,
            state=AssessmentState.CREATED,
            engagement_id=engagement_id,
            created_at=now,
            updated_at=now,
        )
        with self._uow_factory() as unit:
            unit.assessments.create(assessment, rules)
            self._replace_scope(unit, assessment_id, rules.target, now)
            for profile in request.auth_profiles:
                self._create_profile(unit, assessment_id, profile, now)
            unit.audit.append(
                event_type="ASSESSMENT_CREATED",
                actor="operator",
                action="create_assessment",
                timestamp=now,
                assessment_id=assessment_id,
                payload={
                    "name": request.name,
                    "engagement_id": engagement_id,
                    "origins": list(request.target_origins),
                    "expires_at": request.expires_at.isoformat(),
                    "discovery": _discovery_payload(rules),
                    "authorization": _authorization_payload(rules),
                },
            )
            unit.outbox.append(
                assessment_id=assessment_id,
                event_type="ASSESSMENT_CREATED",
                payload={
                    "state": AssessmentState.CREATED.value,
                    "name": request.name,
                    "origins": list(request.target_origins),
                },
                created_at=now,
            )
            return self._detail(unit, assessment_id)

    def _require_valid_mode(self, rules: EngagementRules) -> None:
        violations = (*mode_violations(rules), *lab_network_violations(rules, self._lab_networks))
        if violations:
            raise ValueError("; ".join(item.message for item in violations))

    def update_scope(self, assessment_id: str, request: ScopeUpdateRequest) -> AssessmentDetail:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state is not AssessmentState.CREATED:
                raise InvalidTransition("scope can only be changed while CREATED")
            rules = self._rules(unit, assessment_id)
            updated = EngagementRules.model_validate(
                rules.model_copy(
                    update={
                        "target": request.target,
                        "allow_wildcard_origins": request.allow_wildcard_origins,
                        "allow_private_ranges": request.allow_private_ranges,
                        "allowed_private_cidrs": list(request.allowed_private_cidrs),
                        "discovery": (
                            request.discovery
                            if "discovery" in request.model_fields_set
                            else rules.discovery
                        ),
                    }
                ).model_dump()
            )
            # The new scope is what will be used; the grant itself cannot change here.
            violations = (
                *engagement_violations(updated, now=now),
                *lab_network_violations(updated, self._lab_networks),
            )
            if violations:
                raise ValueError("; ".join(item.message for item in violations))
            unit.assessments.set_rules(assessment_id, updated)
            self._replace_scope(unit, assessment_id, request.target, now)
            unit.audit.append(
                event_type="SCOPE_UPDATED",
                actor="operator",
                action="update_scope",
                timestamp=now,
                assessment_id=assessment_id,
                payload={
                    "origins": list(request.target.origins),
                    "allowed_paths": list(request.target.allowed_paths),
                    "excluded_paths": list(request.target.excluded_paths),
                    "discovery": _discovery_payload(updated),
                },
            )
            unit.outbox.append(
                assessment_id=assessment_id,
                event_type="SCOPE_UPDATED",
                payload={"origins": list(request.target.origins)},
                created_at=now,
            )
            return self._detail(unit, assessment_id)

    def add_auth_profile(self, assessment_id: str, request: AuthProfileDraft) -> AssessmentDetail:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state is not AssessmentState.CREATED:
                raise InvalidTransition("auth profiles can only be added while CREATED")
            rules = self._rules(unit, assessment_id)
            self._create_profile(unit, assessment_id, request, now)
            permitted = list(dict.fromkeys([*rules.permitted_profiles, request.profile_id]))
            unit.assessments.set_rules(
                assessment_id, rules.model_copy(update={"permitted_profiles": permitted})
            )
            unit.audit.append(
                event_type="AUTH_PROFILE_ADDED",
                actor="operator",
                action="add_auth_profile",
                timestamp=now,
                assessment_id=assessment_id,
                payload={"profile_id": request.profile_id, "role": request.role},
            )
            unit.outbox.append(
                assessment_id=assessment_id,
                event_type="AUTH_PROFILE_ADDED",
                payload={"profile_id": request.profile_id, "role": request.role},
                created_at=now,
            )
            return self._detail(unit, assessment_id)

    def start(self, assessment_id: str) -> AssessmentDetail:
        now = self._clock()
        started = False
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state is not AssessmentState.CREATED:
                raise InvalidTransition(f"cannot start assessment in {row.assessment.state.value}")
            rules = self._rules(unit, assessment_id)
            violations = (
                *engagement_violations(rules, now=now),
                *lab_network_violations(rules, self._lab_networks),
            )
            concrete = [origin for origin in rules.target.origins if "*" not in origin]
            if not concrete:
                violations_text = ["at least one explicit scheme://host:port origin is required"]
            else:
                violations_text = []
            if rules.scan_profile is not ScanProfile.PASSIVE and not has_active_check_category(
                rules.constraints
            ):
                violations_text.append(
                    f"{rules.scan_profile.value} scan profile requires at least one allowed "
                    "category matching its active checks "
                    f"({', '.join(sorted(ACTIVE_CHECK_CATEGORIES))})"
                )
            if violations:
                violations_text.extend(item.message for item in violations)
            if violations_text:
                reason = "; ".join(violations_text)
                unit.assessments.transition(
                    assessment_id,
                    expected=[AssessmentState.CREATED],
                    new_state=AssessmentState.BLOCKED,
                    terminal_reason=reason,
                    started_at=now,
                    finished_at=now,
                )
                self._record(
                    unit,
                    assessment_id,
                    now,
                    "ASSESSMENT_BLOCKED",
                    "start_assessment",
                    {"reason": reason},
                )
                detail = self._detail(unit, assessment_id)
            else:
                unit.assessments.transition(
                    assessment_id,
                    expected=[AssessmentState.CREATED],
                    new_state=AssessmentState.PREFLIGHT,
                    started_at=now,
                )
                self._record(
                    unit,
                    assessment_id,
                    now,
                    "ASSESSMENT_STATE_CHANGED",
                    "start_assessment",
                    {
                        "from": "CREATED",
                        "to": "PREFLIGHT",
                        "authorization": _authorization_payload(rules),
                    },
                )
                detail = self._detail(unit, assessment_id)
                started = True
        if started:
            self._notify_workflow(
                assessment_id, "start", lambda engine: engine.start_assessment(assessment_id)
            )
        return detail

    def pause(self, assessment_id: str, request: LifecycleRequest) -> AssessmentDetail:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                raise InvalidTransition("terminal assessments cannot be paused")
            unit.assessments.set_paused(assessment_id, True)
            self._record(
                unit,
                assessment_id,
                now,
                "ASSESSMENT_PAUSED",
                "pause_assessment",
                {"reason": request.reason or "operator pause"},
            )
            detail = self._detail(unit, assessment_id)
        self._notify_workflow(
            assessment_id, "pause", lambda engine: engine.signal_pause(assessment_id)
        )
        return detail

    def resume(self, assessment_id: str, request: LifecycleRequest) -> AssessmentDetail:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                raise InvalidTransition("terminal assessments cannot be resumed")
            unit.assessments.set_paused(assessment_id, False)
            self._record(
                unit,
                assessment_id,
                now,
                "ASSESSMENT_RESUMED",
                "resume_assessment",
                {"reason": request.reason or "operator resume"},
            )
            detail = self._detail(unit, assessment_id)
        self._notify_workflow(
            assessment_id, "resume", lambda engine: engine.signal_resume(assessment_id)
        )
        return detail

    def cancel(self, assessment_id: str, request: CancelAssessmentRequest) -> AssessmentDetail:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                return self._detail(unit, assessment_id)
            unit.assessments.transition(
                assessment_id,
                expected=[
                    state for state in AssessmentState if state not in TERMINAL_ASSESSMENT_STATES
                ],
                new_state=AssessmentState.CANCELLED,
                terminal_reason=request.reason,
                paused=False,
                finished_at=now,
            )
            stop_mapping(unit, assessment_id, now)
            self._record(
                unit,
                assessment_id,
                now,
                "ASSESSMENT_CANCELLED",
                "cancel_assessment",
                {"reason": request.reason, "from": row.assessment.state.value},
            )
            detail = self._detail(unit, assessment_id)
        self._notify_workflow(
            assessment_id,
            "cancel",
            lambda engine: engine.signal_cancel(assessment_id, request.reason),
        )
        return detail

    def revoke(self, assessment_id: str, request: RevokeAssessmentRequest) -> AssessmentDetail:
        """Revoke an engagement authorization. Terminal, cannot be undone."""
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                raise InvalidTransition(f"cannot revoke assessment in {row.assessment.state.value}")
            unit.assessments.transition(
                assessment_id,
                expected=[
                    state for state in AssessmentState if state not in TERMINAL_ASSESSMENT_STATES
                ],
                new_state=AssessmentState.CANCELLED,
                terminal_reason=request.reason,
                paused=False,
                finished_at=now,
            )
            stop_mapping(unit, assessment_id, now)
            self._record(
                unit,
                assessment_id,
                now,
                "ASSESSMENT_REVOKED",
                "revoke_assessment",
                {"reason": request.reason, "from": row.assessment.state.value},
            )
            detail = self._detail(unit, assessment_id)
        self._notify_workflow(
            assessment_id,
            "revoke",
            lambda engine: engine.signal_cancel(assessment_id, request.reason),
        )
        return detail

    def issue_worker_token(
        self,
        assessment_id: str,
        scope: str,
        ttl_seconds: int,
    ) -> WorkerTokenResponse:
        """Issue a short-lived signed worker token for the egress proxy.

        The token is scoped to a single destination origin and expires after
        ``ttl_seconds`` (bounded by the engagement authorization expiry). The
        proxy verifies it independently using the same signing key.
        """
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            rules = self._rules(unit, assessment_id)
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                raise InvalidTransition(
                    f"cannot issue worker token for assessment in {row.assessment.state.value}"
                )
            violations = engagement_violations(rules, now=now)
            if violations:
                raise ValueError("; ".join(item.message for item in violations))
            # Scope must match one of the engagement's explicit origins.
            if not any(
                scope == origin or scope.startswith(origin.rstrip("/") + "/")
                for origin in rules.target.origins
                if "*" not in origin
            ):
                raise ValueError(f"scope {scope!r} is not an explicit engagement origin")
            # Token never outlives the engagement authorization.
            max_ttl = int((rules.authorization.expires_at - now).total_seconds())
            if max_ttl <= 0:
                raise ValueError("engagement authorization has expired")
            effective_ttl = min(ttl_seconds, max_ttl)
            if effective_ttl < 60:
                raise ValueError("engagement expires too soon for a worker token")

        signing_key = self._settings.token_signing_key
        if not signing_key:
            raise ValueError("worker token signing key is not configured")
        token = sign_worker_token(
            signing_key=signing_key,
            job_id=assessment_id,
            scope=scope,
            ttl_seconds=float(effective_ttl),
            now=now.timestamp(),
        )
        import time as _time

        expires_at = datetime.fromtimestamp(_time.time() + effective_ttl, tz=UTC)
        grant_id = f"wtok_{uuid.uuid4().hex[:16]}"
        with self._uow_factory() as unit:
            self._record(
                unit,
                assessment_id,
                now,
                "WORKER_TOKEN_ISSUED",
                "issue_worker_token",
                {
                    "grant_id": grant_id,
                    "scope": scope,
                    "expires_at": expires_at.isoformat(),
                    "ttl_seconds": effective_ttl,
                },
            )
        return WorkerTokenResponse(
            token=token,
            grant_id=grant_id,
            scope=scope,
            expires_at=expires_at.isoformat(),
        )

    def policy_check(self, assessment_id: str, request: ProbeActionRequest) -> ProbeResponse:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            rules = self._rules(unit, assessment_id)
            intent = ActionIntent(
                action_id=f"act_check_{uuid.uuid4().hex[:12]}",
                assessment_id=assessment_id,
                task_id=f"tsk_check_{assessment_id}",
                action_type=ActionType.HTTP_REQUEST,
                target=Target(origin=request.origin, path=request.path, method=request.method),
                auth_profile=request.auth_profile,
                risk_level=request.risk_level,
                purpose=request.purpose,
                expected_evidence=["http_exchange"],
                timeout_seconds=15,
            )
            # A policy check is a dry run: it returns the proposed intent but does
            # not persist an action row, because no execution task owns it.
            decision = evaluate(
                intent,
                rules,
                UsageState(requests_used=row.requests_used),
                NetFacts(),
                now,
                require_approval_for=(RiskLevel.STATE_CHANGING,),
            )
            unit.audit.append(
                event_type="POLICY_DECISION",
                actor="operator",
                action="policy_check",
                timestamp=now,
                assessment_id=assessment_id,
                decision=decision.decision.value,
                policy_version=decision.policy_version,
                payload={
                    "intent_id": intent.action_id,
                    "decision": decision.decision.value,
                    "reasons": list(decision.reasons),
                },
            )
            unit.outbox.append(
                assessment_id=assessment_id,
                event_type="POLICY_DECISION",
                payload={
                    "intent_id": intent.action_id,
                    "decision": decision.decision.value,
                    "reasons": list(decision.reasons),
                },
                created_at=now,
            )
            return ProbeResponse(intent=intent, decision=decision)

    # ---------------------------------------------------------------- helpers
    def _notify_workflow(
        self,
        assessment_id: str,
        label: str,
        action: Callable[[WorkflowEngine], None],
    ) -> None:
        """Deliver a best-effort workflow signal after the state commit.

        The PostgreSQL record is durable; a failed signal is logged (without
        payloads or secrets) and the Temporal reconciler starts/replays later.
        """

        if self._workflow_engine is None:
            return
        try:
            action(self._workflow_engine)
        except Exception:
            logger.warning(
                "workflow signal %s failed for %s; durable state remains authoritative",
                label,
                assessment_id,
                exc_info=True,
            )

    def scope_check(self, assessment_id: str) -> dict[str, Any]:
        """Re-validate the recorded engagement authorization right now.

        Pure read: reports expiry, revocation, category overlap and origin
        problems without changing any state. The operator runs it against a
        program whose policy may have changed mid-engagement.
        """

        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            rules = self._rules(unit, assessment_id)
            violations = (
                *engagement_violations(rules, now=now),
                *lab_network_violations(rules, self._lab_networks),
            )
            if row.assessment.state in TERMINAL_ASSESSMENT_STATES:
                violations = (
                    *violations,
                    Violation(
                        code=ErrorCode.ASSESSMENT_INTERRUPTED,
                        message=(
                            f"assessment is terminal ({row.assessment.state.value}); "
                            "no further activity is authorized"
                        ),
                    ),
                )
            unit.audit.append(
                event_type="SCOPE_CHECK",
                actor="operator",
                action="scope_check",
                timestamp=now,
                assessment_id=assessment_id,
                payload={
                    "state": row.assessment.state.value,
                    "expires_at": rules.authorization.expires_at.isoformat(),
                    "violations": [item.message for item in violations],
                },
            )
        return {
            "assessment_id": assessment_id,
            "state": row.assessment.state.value,
            "expires_at": rules.authorization.expires_at.isoformat(),
            "valid": not violations,
            "violations": [
                {"code": item.code.value, "message": item.message} for item in violations
            ],
        }

    def _require(self, unit: Any, assessment_id: str) -> Any:
        row = unit.assessments.get_for_update(assessment_id)
        if row is None:
            raise RecordNotFound(f"assessment {assessment_id!r} does not exist")
        return row

    def _rules(self, unit: Any, assessment_id: str) -> EngagementRules:
        rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise ValueError(f"assessment {assessment_id!r} has no engagement rules")
        return cast("EngagementRules", rules)

    def _detail(self, unit: Any, assessment_id: str) -> AssessmentDetail:
        row = unit.assessments.get(assessment_id)
        if row is None:
            raise RecordNotFound(f"assessment {assessment_id!r} does not exist")
        rules = self._rules(unit, assessment_id)
        preflight = (
            PreflightReport.model_validate(row.preflight) if row.preflight is not None else None
        )
        return AssessmentDetail(
            assessment=row.assessment,
            rules=rules,
            scope_entries=unit.scope.list(assessment_id),
            auth_profiles=unit.auth_profiles.list(assessment_id),
            auth_sessions=unit.auth_sessions.list(assessment_id),
            tasks=unit.tasks.list(assessment_id),
            executions=unit.executions.list(assessment_id),
            evidence=unit.evidence.list(assessment_id),
            preflight=preflight,
            paused=row.paused,
            requests_used=row.requests_used,
        )

    def _summary(self, unit: Any, row: Any) -> AssessmentSummary:
        rules = unit.assessments.get_rules(row.assessment.assessment_id)
        return AssessmentSummary(
            assessment=row.assessment,
            origins=list(rules.target.origins) if rules is not None else [],
            paused=row.paused,
            task_count=unit.tasks.count(row.assessment.assessment_id),
            evidence_count=unit.evidence.count(row.assessment.assessment_id),
            finding_count=unit.findings.count(row.assessment.assessment_id),
            requests_used=row.requests_used,
            max_total_requests=(
                rules.constraints.max_total_requests if rules is not None else 10_000
            ),
        )

    def _replace_scope(
        self, unit: Any, assessment_id: str, target: EngagementTarget, now: datetime
    ) -> None:
        entries: list[ScopeEntry] = []
        index = 0
        for origin in target.origins:
            if "*" in origin:
                continue
            host = urlsplit(origin).hostname or "host"
            for path in target.allowed_paths:
                index += 1
                entries.append(
                    ScopeEntry(
                        scope_id=f"{assessment_id}_scope_{index}_{host.replace('.', '_')}"[:128],
                        assessment_id=assessment_id,
                        origin=origin,
                        path=path,
                        methods=["GET", "HEAD", "OPTIONS"],
                    )
                )
            for path in target.excluded_paths:
                index += 1
                entries.append(
                    ScopeEntry(
                        scope_id=f"{assessment_id}_scope_{index}_{host.replace('.', '_')}"[:128],
                        assessment_id=assessment_id,
                        origin=origin,
                        path=path,
                        methods=["GET", "HEAD", "OPTIONS"],
                        excluded=True,
                    )
                )
        unit.scope.replace(assessment_id, entries)

    def _create_profile(
        self, unit: Any, assessment_id: str, draft: AuthProfileDraft, now: datetime
    ) -> AuthProfile:
        username_ref: str | None = None
        password_ref: str | None = None
        if draft.username is not None:
            username_ref = credential_secret_ref(assessment_id, draft.profile_id, "username")
            asyncio.run(self._secrets.put(username_ref, draft.username))
        if draft.password is not None:
            password_ref = credential_secret_ref(assessment_id, draft.profile_id, "password")
            asyncio.run(self._secrets.put(password_ref, draft.password))
        profile = AuthProfile(
            profile_id=draft.profile_id,
            assessment_id=assessment_id,
            name=draft.name,
            role=draft.role,
            login_type=draft.login_type,
            username_secret_ref=username_ref,
            password_secret_ref=password_ref,
            login_url=draft.login_url,
            session_probe_path=draft.session_probe_path,
            login_method=draft.login_method,
            username_field=draft.username_field,
            password_field=draft.password_field,
            success_statuses=draft.success_statuses,
            session_token_source=draft.session_token_source,
            session_token_name=draft.session_token_name,
            session_header=draft.session_header,
            session_header_template=draft.session_header_template,
            session_secret_ref=(
                session_secret_ref(assessment_id, draft.profile_id)
                if draft.login_type is not LoginType.NONE
                else None
            ),
            probe_method=draft.probe_method,
            probe_expected_statuses=draft.probe_expected_statuses,
            identity_secret_ref=(username_ref if draft.identity_json_path is not None else None),
            identity_json_path=draft.identity_json_path,
        )
        return cast("AuthProfile", unit.auth_profiles.create(profile))

    def _record(
        self,
        unit: Any,
        assessment_id: str,
        now: datetime,
        event_type: str,
        action: str,
        payload: dict[str, Any],
    ) -> None:
        unit.audit.append(
            event_type=event_type,
            actor="operator",
            action=action,
            timestamp=now,
            assessment_id=assessment_id,
            payload=payload,
        )
        unit.outbox.append(
            assessment_id=assessment_id,
            event_type=event_type,
            payload=payload,
            created_at=now,
        )
