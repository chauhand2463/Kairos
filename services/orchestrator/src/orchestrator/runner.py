"""Durable local Phase 1 runner backed by PostgreSQL and the worker control API."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex, verify_integrity

from aihacker_database import AssessmentRow, UnitOfWorkFactory, record_intent
from contracts.action import ActionIntent, Target
from contracts.api_models import PreflightReport
from contracts.assessment import AuthProfile, EngagementRules
from contracts.auth import AuthenticationResult
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    TERMINAL_TASK_STATUSES,
    ActionType,
    AssessmentState,
    AuthenticationStatus,
    ErrorCode,
    EvidenceType,
    ExecutionStatus,
    LoginType,
    ParameterLocation,
    ParameterType,
    RiskLevel,
    TaskStatus,
)
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.interfaces import ObjectStore
from contracts.policy import PolicyDecision
from contracts.task import Task
from orchestrator.analysis import (
    CHECK_OPEN_REDIRECT,
    CHECK_REFLECTED_XSS,
    CHECK_SQL_ERROR,
    detect_active_issue,
    detect_passive_issues,
    issues_to_findings,
)
from orchestrator.discovery import (
    MAX_DISCOVERY_TARGETS,
    MAX_OBSERVED_TARGETS,
    MAX_PASSIVE_TARGETS,
    ObservedTarget,
    build_inventory,
    discover_passive_targets,
    observed_targets,
)
from orchestrator.scan_profiles import ProbeCandidate, plan_active_probes
from orchestrator.state_machine import (
    InvalidAssessmentTransition,
    next_phase1_state,
    require_transition,
)
from orchestrator.worker_client import WorkerClient, WorkerUnavailable

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


class RunnerError(RuntimeError):
    """Raised when the runner cannot make safe progress."""


def deterministic_id(prefix: str, *parts: object) -> str:
    digest = sha256_hex(canonical_json_bytes(list(parts)))[:20]
    return f"{prefix}_{digest}"


def _object_key(ref: str) -> str:
    prefix = "object://"
    if not ref.startswith(prefix):
        raise ValueError(f"not an object reference: {ref!r}")
    return ref[len(prefix) :]


def _seed_intent(
    assessment_id: str, target: Target, profile: AuthProfile | None = None
) -> ActionIntent:
    """Build one evidence-backed GET, optionally replayed under a live session."""

    scope = [assessment_id, "passive", target.origin, target.path, target.method]
    if profile is not None:
        scope.append(profile.profile_id)
    header_secret_refs: dict[str, str] = {}
    header_templates: dict[str, str] = {}
    if (
        profile is not None
        and profile.session_header is not None
        and profile.session_secret_ref is not None
    ):
        header_secret_refs[profile.session_header] = profile.session_secret_ref
        if profile.session_header_template is not None:
            header_templates[profile.session_header] = profile.session_header_template
    owner = "anonymous" if profile is None else profile.profile_id
    return ActionIntent(
        action_id=deterministic_id("act", *scope),
        assessment_id=assessment_id,
        task_id=deterministic_id("tsk", *scope),
        action_type=ActionType.HTTP_REQUEST,
        target=target,
        auth_profile=owner,
        risk_level=RiskLevel.PASSIVE,
        purpose=f"Authorized passive GET {target.path} under {owner} through egress proxy",
        expected_evidence=["http_exchange"],
        timeout_seconds=15,
        header_secret_refs=header_secret_refs,
        header_templates=header_templates,
    )


def build_intent(assessment_id: str, rules: EngagementRules) -> ActionIntent:
    """Build the first deterministic passive probe from authorized scope only."""

    targets = discover_passive_targets(rules, limit=MAX_DISCOVERY_TARGETS)
    if not targets:
        raise RunnerError("no explicit in-scope origin and path is available")
    target = next((item for item in targets if item.path != "/"), targets[0])
    return _seed_intent(assessment_id, target)


def build_intents(
    assessment_id: str,
    rules: EngagementRules,
    *,
    limit: int = MAX_DISCOVERY_TARGETS,
    observed: Sequence[ObservedTarget] = (),
) -> list[ActionIntent]:
    """Build a deterministic, bounded passive GET set from scope and observations."""

    targets = discover_passive_targets(rules, limit=limit)
    keys = {(target.origin, target.path) for target in targets}
    for item in observed:
        if len(targets) >= limit:
            break
        key = (item.target.origin, item.target.path)
        if key in keys:
            continue
        keys.add(key)
        targets.append(item.target)
    if not targets:
        raise RunnerError("no concrete in-scope path is available for passive discovery")
    return [_seed_intent(assessment_id, target) for target in targets]


class Phase1Runner:
    """Advance one non-terminal assessment per requested unit of work."""

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        worker: WorkerClient,
        *,
        clock: Clock | None = None,
        object_store: ObjectStore | None = None,
        object_reader: Callable[[str], bytes] | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._worker = worker
        self._clock = clock or (lambda: datetime.now(UTC))
        self._objects = object_store
        self._object_reader = object_reader

    def run_once(self, *, limit: int = 50) -> int:
        """Process up to ``limit`` assessments once; return the number advanced."""

        with self._uow_factory() as unit:
            rows = unit.assessments.list_active(limit=limit)
        advanced = 0
        for row in rows:
            try:
                if self.process(row):
                    advanced += 1
            except (RunnerError, WorkerUnavailable, InvalidAssessmentTransition) as exc:
                logger.warning("runner skipped %s: %s", row.assessment.assessment_id, exc)
        return advanced

    def run_forever(self, *, poll_seconds: float = 1.0) -> None:
        """Poll the durable store; a restart resumes without duplicating work."""

        while True:
            advanced = self.run_once()
            if advanced == 0:
                time.sleep(poll_seconds)

    def process(self, row: AssessmentRow) -> bool:
        state = row.assessment.state
        if row.paused:
            return False
        if next_phase1_state(state) is None:
            return False
        if state is AssessmentState.PREFLIGHT:
            return self._preflight(row)
        if state is AssessmentState.AUTHORIZED:
            return self._prepare_execution(row)
        if state is AssessmentState.EXECUTION:
            return self._execute(row)
        return False

    def _read_object(self, ref: str) -> bytes:
        key = _object_key(ref)
        if self._object_reader is not None:
            return self._object_reader(key)
        if self._objects is None:
            raise KeyError("no object store is configured for this runner")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self._objects.get(key))
        raise RunnerError(
            "an async caller must supply object_reader to Phase1Runner for evidence reads"
        )

    def _observed_targets(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
    ) -> tuple[ObservedTarget, ...]:
        if self._object_reader is None and self._objects is None:
            return ()
        found: dict[tuple[str, str], ObservedTarget] = {}
        for evidence in unit.evidence.list(assessment_id):
            if evidence.assessment_id != assessment_id:
                continue
            if evidence.artifacts.response_ref is None:
                continue
            try:
                request_bytes = self._read_object(evidence.artifacts.request_ref)
                response_bytes = self._read_object(evidence.artifacts.response_ref)
            except (KeyError, OSError, ValueError):
                continue
            if not verify_integrity(evidence.integrity, request_bytes, response_bytes):
                continue
            for item in observed_targets(evidence, response_bytes, rules, now=now):
                key = (item.target.origin, item.target.path)
                if key not in found:
                    found[key] = item
        return tuple(
            sorted(
                found.values(),
                key=lambda item: (
                    item.target.origin,
                    item.target.path,
                ),
            )
        )[:MAX_OBSERVED_TARGETS]

    def _build_intents(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
        *,
        limit: int = MAX_PASSIVE_TARGETS,
    ) -> list[ActionIntent]:
        total_limit = max(0, min(limit, MAX_PASSIVE_TARGETS))
        if total_limit < 1:
            return []
        seeds = discover_passive_targets(rules, limit=min(total_limit, MAX_DISCOVERY_TARGETS))
        observed = self._observed_targets(unit, assessment_id, rules, now)[
            : total_limit - len(seeds)
        ]
        base = build_intents(assessment_id, rules, limit=total_limit, observed=observed)
        intents = list(base)
        # Every established session replays the same evidence-backed target
        # set under its own identity. Headers carry only secret references;
        # the worker resolves them locally at execution time.
        for session in unit.auth_sessions.list(assessment_id):
            if session.status is not AuthenticationStatus.ESTABLISHED:
                continue
            profile = unit.auth_profiles.get(session.profile_id)
            if profile is None or profile.login_type is LoginType.NONE:
                continue
            for intent in base:
                if len(intents) >= total_limit:
                    break
                intents.append(_seed_intent(assessment_id, intent.target, profile))
            if len(intents) >= total_limit:
                break
        intents.extend(self._active_intents(unit, assessment_id, rules, now))
        return intents

    def _active_intents(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
    ) -> list[ActionIntent]:
        """Plan controlled probes only from stored, evidence-backed parameters."""

        routes = {route.route_id: route for route in unit.routes.list(assessment_id)}
        candidates: list[ProbeCandidate] = []
        for parameter in unit.parameters.list(assessment_id):
            route = routes.get(parameter.route_id)
            if route is None:
                continue
            parts = urlsplit(route.observed_url)
            candidates.append(
                ProbeCandidate(
                    origin=f"{parts.scheme}://{parts.netloc}",
                    method=route.method,
                    observed_url=route.observed_url,
                    name=parameter.name,
                    location=ParameterLocation(parameter.location),
                    observed_type=ParameterType(parameter.observed_type),
                    owning_profile=parameter.owning_profile,
                )
            )
        return plan_active_probes(assessment_id, rules, candidates, now=now)

    def _ensure_intent_tasks(
        self,
        unit: Any,
        assessment_id: str,
        intents: Sequence[ActionIntent],
        now: datetime,
    ) -> None:
        """Create tasks and intent rows once for every planned passive action."""

        for intent in intents:
            if unit.tasks.get_by_task_id(intent.task_id) is not None:
                continue
            task = Task(
                task_id=intent.task_id,
                assessment_id=assessment_id,
                status=TaskStatus.PENDING,
                objective=intent.purpose,
                auth_profile_id=intent.auth_profile,
                risk_level=intent.risk_level,
                expected_evidence=[EvidenceType.HTTP_EXCHANGE],
                created_at=now,
                updated_at=now,
            )
            unit.tasks.create(task)
            record_intent(unit, intent, now=now)
            self._event(
                unit,
                assessment_id,
                now,
                "TASK_STATUS_CHANGED",
                {"task_id": intent.task_id, "from": "NONE", "to": TaskStatus.PENDING.value},
            )
            self._event(
                unit,
                assessment_id,
                now,
                "OBSERVED_TARGET_DISCOVERED",
                {
                    "task_id": intent.task_id,
                    "origin": intent.target.origin,
                    "path": intent.target.path,
                },
            )

    def _authenticate_profiles(
        self, assessment_id: str, rules: EngagementRules, now: datetime
    ) -> None:
        """Authenticate each permitted, declared profile once, before execution.

        A failed or unavailable login is recorded as a failed session; it never
        blocks anonymous passive discovery and never exposes a session value to
        the orchestrator.
        """

        with self._uow_factory() as unit:
            profiles = [
                profile
                for profile in unit.auth_profiles.list(assessment_id)
                if profile.login_type is not LoginType.NONE
                and profile.profile_id in rules.permitted_profiles
            ]
            established = {session.profile_id for session in unit.auth_sessions.list(assessment_id)}
        for profile in profiles:
            if profile.profile_id in established:
                continue
            try:
                response = self._worker.authenticate(
                    assessment_id=assessment_id, profile=profile.model_dump(mode="json")
                )
                result = AuthenticationResult.model_validate(response["authentication"])
                evidence = [Evidence.model_validate(item) for item in response.get("evidence", [])]
            except WorkerUnavailable:
                result = AuthenticationResult(
                    assessment_id=assessment_id,
                    profile_id=profile.profile_id,
                    status=AuthenticationStatus.FAILED,
                    error_code=ErrorCode.WORKER_FAILURE,
                    observed_at=now,
                )
                evidence = []
            except (KeyError, ValueError) as exc:
                raise RunnerError(
                    f"worker returned an invalid authentication result: {exc}"
                ) from exc
            with self._uow_factory() as unit:
                current = unit.assessments.get(assessment_id)
                if current is None or current.assessment.state is not AssessmentState.AUTHORIZED:
                    return
                session_id = deterministic_id("ses", assessment_id, profile.profile_id)
                unit.auth_sessions.upsert(session_id, result)
                for item in evidence:
                    if unit.evidence.get(item.evidence_id) is None:
                        unit.evidence.create(item)
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "AUTHENTICATION_COMPLETED",
                    {"profile_id": profile.profile_id, "status": result.status.value},
                )

    # ------------------------------------------------------------------ stages
    def _preflight(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
        try:
            intent = build_intent(assessment_id, rules)
        except RunnerError:
            return self._block(
                assessment_id,
                AssessmentState.PREFLIGHT,
                "no explicit scheme://host:port origin is available",
                "PREFLIGHT_FAILED",
                ErrorCode.SCOPE_VIOLATION,
            )
        response = self._worker.preflight(
            assessment_id=assessment_id,
            origin=intent.target.origin,
        )
        report = PreflightReport.model_validate(response["report"])
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.PREFLIGHT:
                return False
            unit.assessments.set_preflight(assessment_id, report.model_dump(mode="json"))
            if not report.passed:
                reason = "; ".join(check.detail for check in report.checks if not check.passed)
                self._transition(
                    unit,
                    assessment_id,
                    expected=[AssessmentState.PREFLIGHT],
                    new=AssessmentState.BLOCKED,
                    reason=reason,
                    now=now,
                    finished=True,
                )
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "PREFLIGHT_FAILED",
                    {"passed": False, "reason": reason},
                )
                return True
            self._transition(
                unit,
                assessment_id,
                expected=[AssessmentState.PREFLIGHT],
                new=AssessmentState.AUTHORIZED,
                now=now,
            )
            self._event(unit, assessment_id, now, "PREFLIGHT_PASSED", {"passed": True})
        return True

    def _prepare_execution(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
        now = self._clock()
        self._authenticate_profiles(assessment_id, rules, now)
        intents = build_intents(assessment_id, rules)
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.AUTHORIZED:
                return False
            for intent in intents:
                if unit.tasks.get_by_task_id(intent.task_id) is not None:
                    continue
                task = Task(
                    task_id=intent.task_id,
                    assessment_id=assessment_id,
                    status=TaskStatus.PENDING,
                    objective=intent.purpose,
                    auth_profile_id=intent.auth_profile,
                    risk_level=intent.risk_level,
                    expected_evidence=[EvidenceType.HTTP_EXCHANGE],
                    created_at=now,
                    updated_at=now,
                )
                unit.tasks.create(task)
                record_intent(unit, intent, now=now)
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "TASK_STATUS_CHANGED",
                    {"task_id": intent.task_id, "from": "NONE", "to": TaskStatus.PENDING.value},
                )
            self._event(
                unit,
                assessment_id,
                now,
                "PASSIVE_TARGETS_DISCOVERED",
                {
                    "count": len(intents),
                    "paths": [intent.target.path for intent in intents],
                },
            )
            self._transition(
                unit,
                assessment_id,
                expected=[AssessmentState.AUTHORIZED],
                new=AssessmentState.EXECUTION,
                now=now,
            )
        return True

    def _execute(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        now = self._clock()
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
            if rules is None:
                raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
            intents = self._build_intents(unit, assessment_id, rules, now)
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.EXECUTION:
                return False
            self._ensure_intent_tasks(unit, assessment_id, intents, now)
            stored = [unit.executions.get_by_action_id(intent.action_id) for intent in intents]
            for intent, execution in zip(intents, stored, strict=True):
                stored_task = unit.tasks.get_by_task_id(intent.task_id)
                if stored_task is None:
                    raise RunnerError("execution state reached without a committed task")
                if execution is not None and stored_task.status not in TERMINAL_TASK_STATUSES:
                    self._record_intent_outcome(
                        unit,
                        assessment_id,
                        intent,
                        False,
                        execution,
                        None,
                        None,
                        now,
                    )
            if all(execution is not None for execution in stored):
                self._complete(unit, assessment_id, intents, stored, now)
                return True
            pending = next(
                intent
                for intent, execution in zip(intents, stored, strict=True)
                if execution is None
            )
            if unit.tasks.get_by_task_id(pending.task_id) is None:
                raise RunnerError("execution state reached without a committed task")

        response = self._worker.execute(intent=pending.model_dump(mode="json"))
        execution = ExecutionResult.model_validate(response["execution"])
        evidence = (
            None
            if response.get("evidence") is None
            else Evidence.model_validate(response["evidence"])
        )
        decision = PolicyDecision.model_validate(response["decision"])
        if execution.action_id != pending.action_id:
            raise RunnerError("worker returned an execution for a different action")

        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.EXECUTION:
                return False
            if unit.tasks.get_by_task_id(pending.task_id) is None:
                raise RunnerError("committed task disappeared during execution")
            if unit.executions.get_by_action_id(pending.action_id) is not None:
                return True
            unit.executions.create(execution)
            if evidence is not None:
                unit.evidence.create(evidence)
                response_bytes = self._record_inventory(unit, evidence, rules, now)
                if response_bytes is not None:
                    self._record_findings(unit, evidence, pending, response_bytes, now)
            self._record_intent_outcome(
                unit,
                assessment_id,
                pending,
                False,
                execution,
                evidence,
                decision,
                now,
            )
            # A verified response can reveal new passive targets. Refresh the
            # plan in the same transaction so the assessment cannot complete
            # while a newly observed, in-scope target is still unexecuted.
            current_intents = self._build_intents(unit, assessment_id, rules, now)
            self._ensure_intent_tasks(unit, assessment_id, current_intents, now)
            all_executions = [
                unit.executions.get_by_action_id(intent.action_id) for intent in current_intents
            ]
            self._complete(unit, assessment_id, current_intents, all_executions, now)
        return True

    def _record_intent_outcome(
        self,
        unit: Any,
        assessment_id: str,
        intent: ActionIntent,
        task_already_terminal: bool,
        execution: ExecutionResult,
        evidence: Evidence | None,
        decision: PolicyDecision | None,
        now: datetime,
    ) -> None:
        succeeded = execution.status is ExecutionStatus.SUCCEEDED
        new_task_status = (
            TaskStatus.SUCCEEDED
            if succeeded
            else TaskStatus.BLOCKED
            if execution.status is ExecutionStatus.BLOCKED
            else TaskStatus.FAILED
        )
        if not task_already_terminal:
            unit.tasks.update_status(
                intent.task_id,
                new_task_status,
                error_code=execution.error_code,
            )
            self._event(
                unit,
                assessment_id,
                now,
                "TASK_STATUS_CHANGED",
                {
                    "task_id": intent.task_id,
                    "from": TaskStatus.PENDING.value,
                    "to": new_task_status.value,
                },
            )
        if decision is not None:
            self._event(
                unit,
                assessment_id,
                now,
                "POLICY_DECISION",
                {
                    "decision": decision.decision.value,
                    "reasons": list(decision.reasons),
                    "intent_id": decision.intent_id,
                },
            )
        self._event(
            unit,
            assessment_id,
            now,
            "EXECUTION_COMPLETED",
            {
                "execution_id": execution.execution_id,
                "status": execution.status.value,
                "http_status": execution.http_status,
            },
        )
        if evidence is not None:
            self._event(
                unit,
                assessment_id,
                now,
                "EVIDENCE_CAPTURED",
                {"evidence_id": evidence.evidence_id, "sha256": evidence.integrity.request_hash},
            )

    def _record_inventory(
        self,
        unit: Any,
        evidence: Evidence,
        rules: EngagementRules,
        now: datetime,
    ) -> bytes | None:
        if evidence.artifacts.response_ref is None:
            return None
        if self._object_reader is None and self._objects is None:
            return None
        try:
            request_bytes = self._read_object(evidence.artifacts.request_ref)
            response_bytes = self._read_object(evidence.artifacts.response_ref)
        except (KeyError, OSError, ValueError) as exc:
            self._event(
                unit,
                evidence.assessment_id,
                now,
                "INVENTORY_REJECTED",
                {"evidence_id": evidence.evidence_id, "reason": "artifact unavailable"},
            )
            logger.warning("inventory skipped for %s: %s", evidence.evidence_id, exc)
            return None
        if not verify_integrity(evidence.integrity, request_bytes, response_bytes):
            self._event(
                unit,
                evidence.assessment_id,
                now,
                "INVENTORY_REJECTED",
                {"evidence_id": evidence.evidence_id, "reason": "integrity mismatch"},
            )
            return None
        snapshot = build_inventory(evidence, response_bytes, rules, now=now)
        route_ids: dict[tuple[str, str], str] = {}
        for route in snapshot.routes:
            route_ids[(route.method, route.path_template)] = unit.routes.upsert(
                assessment_id=evidence.assessment_id,
                method=route.method,
                path_template=route.path_template,
                evidence_ref=route.evidence_ref,
                first_seen_at=route.first_seen_at,
                observed_url=route.observed_url,
            )
        for parameter in snapshot.parameters:
            route_id = route_ids.get((parameter.route_method, parameter.path_template))
            if route_id is None:
                continue
            unit.parameters.upsert(
                assessment_id=evidence.assessment_id,
                route_id=route_id,
                name=parameter.name,
                location=parameter.location.value,
                observed_type=parameter.observed_type.value,
                source=parameter.source,
                owning_profile=parameter.owning_profile,
                evidence_ref=parameter.evidence_ref,
                first_seen_at=parameter.first_seen_at,
            )
        for form in snapshot.forms:
            unit.forms.upsert(
                assessment_id=evidence.assessment_id,
                route_id=route_ids.get((form.method, form.path_template)),
                method=form.method,
                action_url=form.action_url,
                path_template=form.path_template,
                field_names=form.field_names,
                owning_profile=form.owning_profile,
                evidence_ref=form.evidence_ref,
                first_seen_at=form.first_seen_at,
            )
        for item in snapshot.objects:
            unit.objects.upsert(
                assessment_id=evidence.assessment_id,
                object_type=item.object_type,
                object_value=item.object_value,
                owning_profile=item.owning_profile,
                evidence_ref=item.evidence_ref,
            )
        self._event(
            unit,
            evidence.assessment_id,
            now,
            "INVENTORY_UPDATED",
            {
                "evidence_id": evidence.evidence_id,
                "routes": len(snapshot.routes),
                "parameters": len(snapshot.parameters),
                "forms": len(snapshot.forms),
                "objects": len(snapshot.objects),
            },
        )
        return response_bytes

    @staticmethod
    def _active_signal(intent: ActionIntent) -> tuple[str, str, str] | None:
        """Recognize a controlled probe from its own canary, never from metadata."""

        for name, value in parse_qsl(urlsplit(intent.target.path).query, keep_blank_values=True):
            if value.startswith("<kx") and value.endswith(">"):
                return CHECK_REFLECTED_XSS, value, name
            if value.startswith("https://kairos.invalid/"):
                return CHECK_OPEN_REDIRECT, value, name
            if re.fullmatch(r"kx[0-9a-f]{16}'", value):
                return CHECK_SQL_ERROR, value, name
        return None

    def _record_findings(
        self,
        unit: Any,
        evidence: Evidence,
        intent: ActionIntent,
        response_bytes: bytes,
        now: datetime,
    ) -> None:
        issues = list(detect_passive_issues(evidence, response_bytes))
        signal = self._active_signal(intent)
        if signal is not None:
            check_id, canary, parameter = signal
            active = detect_active_issue(
                evidence,
                response_bytes,
                check_id=check_id,
                canary=canary,
                parameter=parameter,
            )
            if active is not None:
                issues.append(active)
        if not issues:
            return
        recorded = 0
        for finding in issues_to_findings(issues, assessment_id=evidence.assessment_id):
            if unit.findings.get(finding.finding_id) is not None:
                continue
            unit.findings.upsert(finding)
            recorded += 1
            self._event(
                unit,
                evidence.assessment_id,
                now,
                "FINDING_RECORDED",
                {
                    "finding_id": finding.finding_id,
                    "title": finding.title,
                    "severity": finding.severity.rating.value,
                    "confidence": finding.confidence.status.value,
                    "evidence_id": evidence.evidence_id,
                },
            )
        if recorded:
            logger.info("recorded %d finding(s) for %s", recorded, evidence.assessment_id)

    def _complete(
        self,
        unit: Any,
        assessment_id: str,
        intents: list[ActionIntent],
        executions: list[ExecutionResult | None],
        now: datetime,
    ) -> None:
        if any(execution is None for execution in executions) or len(executions) != len(intents):
            return
        results = [execution for execution in executions if execution is not None]
        failed = next(
            (
                execution
                for execution in results
                if execution.status is not ExecutionStatus.SUCCEEDED
            ),
            None,
        )
        new_state = AssessmentState.FAILED if failed is not None else AssessmentState.COMPLETED
        reason: str | None = None
        if failed is not None:
            reason = (
                failed.error_code.value
                if failed.error_code is not None
                else "passive discovery execution did not succeed"
            )
        self._transition(
            unit,
            assessment_id,
            expected=[AssessmentState.EXECUTION],
            new=new_state,
            reason=reason,
            now=now,
            finished=True,
        )
        self._event(
            unit,
            assessment_id,
            now,
            "ASSESSMENT_FAILED" if failed is not None else "ASSESSMENT_COMPLETED",
            {"state": new_state.value, "reason": reason, "executions": len(results)},
        )

    # ------------------------------------------------------------------ helpers
    def _block(
        self,
        assessment_id: str,
        state: AssessmentState,
        reason: str,
        event_type: str,
        error_code: ErrorCode,
    ) -> bool:
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get(assessment_id)
            if current is None or current.assessment.state is not state:
                return False
            self._transition(
                unit,
                assessment_id,
                expected=[state],
                new=AssessmentState.BLOCKED,
                reason=f"{error_code.value}: {reason}",
                now=now,
                finished=True,
            )
            self._event(unit, assessment_id, now, event_type, {"reason": reason})
        return True

    def _transition(
        self,
        unit: Any,
        assessment_id: str,
        *,
        expected: list[AssessmentState],
        new: AssessmentState,
        reason: str | None = None,
        now: datetime,
        finished: bool = False,
    ) -> None:
        current = unit.assessments.get(assessment_id)
        if current is None:
            raise RunnerError(f"assessment {assessment_id!r} does not exist")
        require_transition(current.assessment.state, new)
        unit.assessments.transition(
            assessment_id,
            expected=expected,
            new_state=new,
            terminal_reason=reason,
            finished_at=now if finished or new in TERMINAL_ASSESSMENT_STATES else None,
        )
        self._event(
            unit,
            assessment_id,
            now,
            "ASSESSMENT_STATE_CHANGED",
            {"from": current.assessment.state.value, "to": new.value, "reason": reason},
        )

    @staticmethod
    def _event(
        unit: Any,
        assessment_id: str,
        now: datetime,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        unit.audit.append(
            event_type=event_type,
            actor="runner",
            action=event_type.lower(),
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
