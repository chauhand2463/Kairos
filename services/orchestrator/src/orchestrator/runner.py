"""Durable local Phase 1 runner backed by PostgreSQL and the worker control API."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex, verify_integrity
from evidence.http_artifact import decode_http_artifact
from policy_engine.validators import intent_violations, unsafe_to_open

from agents import HypothesisLoop, ParameterObservation, SurfaceContext
from agents.hypothesis import LoopResult
from aihacker_database import (
    AgentRunRecord,
    AssessmentRow,
    ModelCallRecord,
    UnitOfWorkFactory,
    ValidationRecord,
    record_intent,
)
from contracts.action import ActionIntent, Target
from contracts.api_models import PreflightReport
from contracts.assessment import AuthProfile, EngagementRules
from contracts.auth import AuthenticationResult, login_task_id
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    TERMINAL_TASK_STATUSES,
    ActionType,
    AgentRole,
    AssessmentState,
    AuthenticationStatus,
    ConfidenceStatus,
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
from contracts.finding import (
    DifferentialControl,
    FindingConfidence,
    FindingProof,
)
from contracts.interfaces import ModelProvider, ObjectStore
from contracts.policy import PolicyDecision
from contracts.task import Task
from correlation import ConfidenceInputs, assess_confidence, correlate_findings, scope_certainty
from orchestrator.ai_context import CONTEXT_PREFIX, context_text, surface_pages
from orchestrator.analysis import (
    CHECK_ADMIN_ACCESS,
    CHECK_SESSION_FIXATION,
    active_marker,
    detect_active_issue,
    detect_admin_access_issues,
    detect_object_access_issues,
    detect_passive_issues,
    finding_id_for,
    is_admin_path,
    is_admin_role,
    issues_to_findings,
    session_fixation_issue,
)
from orchestrator.discovery import (
    MAX_DISCOVERY_TARGETS,
    MAX_EXTRACTED_LINKS,
    MAX_INVENTORY_OBJECTS,
    MAX_PASSIVE_TARGETS,
    InventoryObject,
    ObservedTarget,
    build_inventory,
    discover_passive_targets,
    normalize_path,
    observed_objects_from_url,
    observed_targets,
)
from orchestrator.mapping import advance_mapping, mapping_gaps
from orchestrator.scan_profiles import (
    ProbeCandidate,
    control_action_id,
    plan_active_probes,
    plan_control_probes,
    probe_signal,
)
from orchestrator.state_machine import (
    InvalidAssessmentTransition,
    require_transition,
)
from orchestrator.tracing import LangfuseTracer, scan_spans
from orchestrator.worker_client import WorkerClient, WorkerUnavailable
from verification import (
    DeterministicEvidenceValidator,
    DifferentialArtifacts,
    validate_differential,
)

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


class RunnerError(RuntimeError):
    """Raised when the runner cannot make safe progress."""


PAUSED_SENTINEL = "PAUSED"
DEFAULT_CLAIM_LEASE_GRACE_SECONDS = 30
OBJECT_ACCESS_REPEAT_COUNT = 2
MAX_BROWSER_PAGES = 6
MAX_ADMIN_PAGES = 8
BROWSER_TIMEOUT_SECONDS = 60
# A site that says "slow down" is tried again after 5, 10, 20, ... seconds. One scan waits
# this long in total, then it reports what is missing.
FIRST_HOLD_SECONDS = 5
MAX_HOLD_SECONDS = 600


def _claim_is_active(task: Task, intent: ActionIntent, now: datetime) -> bool:
    """Return True when ``task`` holds an unexpired in-flight claim lease."""

    if task.status is not TaskStatus.RUNNING:
        return False
    lease_seconds = max(intent.timeout_seconds, 1) + DEFAULT_CLAIM_LEASE_GRACE_SECONDS
    updated_at = (
        task.updated_at
        if task.updated_at.tzinfo is not None
        else task.updated_at.replace(tzinfo=UTC)
    )
    current = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
    return (current - updated_at) < timedelta(seconds=lease_seconds)


def deterministic_id(prefix: str, *parts: object) -> str:
    digest = sha256_hex(canonical_json_bytes(list(parts)))[:20]
    return f"{prefix}_{digest}"


def _call_details(result: LoopResult) -> dict[str, Any]:
    """Which prompt an AI call used and what it cost."""

    request, response = result.model_request, result.model_response
    if request is None or response is None:
        return {}
    return {
        "response_id": response.response_id,
        "prompt_id": request.prompt_id,
        "prompt_version": request.prompt_version,
        "context_refs": request.untrusted_context_refs,
        "cost_usd": response.metadata.get("cost_usd"),
    }


def _object_key(ref: str) -> str:
    prefix = "object://"
    if not ref.startswith(prefix):
        raise ValueError(f"not an object reference: {ref!r}")
    return ref[len(prefix) :]


class _ReadOnlyObjectStore:
    """Adapt the runner's synchronous object reader to the async ObjectStore protocol.

    Only ``get``/``exists`` are implemented because evidence validation is a
    pure read path; writes always go through the worker's real store.
    """

    def __init__(self, reader: Callable[[str], bytes]) -> None:
        self._reader = reader

    async def put(self, key: str, data: bytes, content_type: str) -> Any:  # pragma: no cover
        raise NotImplementedError("validation never writes evidence objects")

    async def get(self, key: str) -> bytes:
        return self._reader(key)

    async def exists(self, key: str) -> bool:
        try:
            self._reader(key)
        except (KeyError, OSError, ValueError):
            return False
        return True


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
    purpose = f"Authorized passive GET {target.path} under {owner} through egress proxy"
    if len(purpose) > 300:
        purpose = f"{purpose[:297]}..."
    return ActionIntent(
        action_id=deterministic_id("act", *scope),
        assessment_id=assessment_id,
        task_id=deterministic_id("tsk", *scope),
        action_type=ActionType.HTTP_REQUEST,
        target=target,
        auth_profile=owner,
        risk_level=RiskLevel.PASSIVE,
        purpose=purpose,
        expected_evidence=["http_exchange"],
        timeout_seconds=15,
        header_secret_refs=header_secret_refs,
        header_templates=header_templates,
    )


_MEDIA_RE = re.compile(
    r"\.(css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm)(\?|$)", re.IGNORECASE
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


def _admit_planned_intents(
    unit: Any, candidates: Sequence[ActionIntent], capacity: int
) -> list[ActionIntent]:
    """Keep tasks that already exist, then fill free slots in candidate order."""

    admitted = [
        intent for intent in candidates if unit.tasks.get_by_task_id(intent.task_id) is not None
    ]
    chosen = {intent.action_id for intent in admitted}
    for intent in candidates:
        if len(admitted) >= capacity:
            break
        if intent.action_id not in chosen:
            admitted.append(intent)
            chosen.add(intent.action_id)
    return admitted


class Phase1Runner:
    """Advance one non-terminal assessment per requested unit of work."""

    # After this many consecutive failures the assessment stays FAILED instead of
    # being retried forever. A restart resets the counter, so a transient worker
    # outage is still retried once.
    MAX_ASSESSMENT_FAILURES = 5

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        worker: WorkerClient,
        *,
        clock: Clock | None = None,
        object_store: ObjectStore | None = None,
        object_reader: Callable[[str], bytes] | None = None,
        hypothesis_loop: HypothesisLoop | None = None,
        model_provider: ModelProvider | None = None,
        tracer: LangfuseTracer | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._worker = worker
        self._clock = clock or (lambda: datetime.now(UTC))
        self._objects = object_store
        self._object_reader = object_reader
        self._page_hashes: dict[str, str | None] = {}
        # Per scan: when to go on, the next wait and the total wait so far. A restart forgets it
        # and tries again at once, but the egress proxy still holds the request back.
        self._holds: dict[str, tuple[datetime, int, int]] = {}
        self._hypothesis_loop = hypothesis_loop or HypothesisLoop()
        self._model_provider = model_provider
        self._tracer = tracer
        self._failures: dict[str, int] = {}
        # Observed targets are rebuilt from stored evidence on every step. Cache
        # the last build per assessment so re-scanning the same answers does not
        # re-read and re-hash every response inside the locked transaction.
        self._observed_cache: dict[str, tuple[ObservedTarget, ...]] = {}

    def _invalidate_observed(self, assessment_id: str) -> None:
        self._observed_cache.pop(assessment_id, None)

    def run_once(self, *, limit: int = 50) -> int:
        """Process up to ``limit`` assessments once; return the number advanced."""

        with self._uow_factory() as unit:
            rows = unit.assessments.list_active(limit=limit)
        advanced = 0
        for row in rows:
            assessment_id = row.assessment.assessment_id
            try:
                if self.process(row):
                    self._failures.pop(assessment_id, None)
                    advanced += 1
            except (RunnerError, WorkerUnavailable, InvalidAssessmentTransition) as exc:
                if self._fail_until_terminal(assessment_id, str(exc)):
                    continue
                logger.warning("runner skipped %s: %s", assessment_id, exc)
            except Exception as exc:
                if self._fail_until_terminal(assessment_id, repr(exc)):
                    continue
                logger.exception("runner could not advance %s", assessment_id)
        return advanced

    def run_forever(self, *, poll_seconds: float = 1.0) -> None:
        """Poll the durable store; a restart resumes without duplicating work."""

        while True:
            advanced = self.run_once()
            if advanced == 0:
                time.sleep(poll_seconds)

    def process(self, row: AssessmentRow) -> bool:
        advanced = self._advance(row)
        if advanced and self._tracer is not None:
            self._send_trace(row.assessment.assessment_id, self._tracer)
        return advanced

    def _send_trace(self, assessment_id: str, tracer: LangfuseTracer) -> None:
        """Send a scan that just ended to Langfuse. No scan fails because of it."""

        try:
            with self._uow_factory() as unit:
                current = unit.assessments.get(assessment_id)
                if current is None or current.assessment.state not in TERMINAL_ASSESSMENT_STATES:
                    return
                spans = scan_spans(unit, current, self._clock())
            tracer.send(spans)
        except Exception:
            logger.warning("no Langfuse trace for %s", assessment_id, exc_info=True)

    def _advance(self, row: AssessmentRow) -> bool:
        state = row.assessment.state
        if row.paused:
            return False
        hold = self._holds.get(row.assessment.assessment_id)
        if hold is not None and self._clock() < hold[0]:
            return False
        if state is AssessmentState.PREFLIGHT:
            return self._preflight(row)
        if state is AssessmentState.AUTHORIZED:
            return self._begin(row)
        if state is AssessmentState.DISCOVERY:
            return self._map(row)
        if state is AssessmentState.EXECUTION:
            return self._execute(row)
        return False

    def process_assessment(self, assessment_id: str) -> str:
        """Advance one assessment by id and return its committed state name.

        This is the activity boundary used by the Temporal adapter. It keeps the
        decision/idempotency logic in this runner and never performs a write
        outside the unit-of-work transaction. A paused assessment returns the
        sentinel ``PAUSED`` without advancing.
        """

        with self._uow_factory() as unit:
            row = unit.assessments.get(assessment_id)
        if row is None:
            raise RunnerError(f"assessment {assessment_id!r} does not exist")
        if row.paused:
            return PAUSED_SENTINEL
        self.process(row)
        with self._uow_factory() as unit:
            updated = unit.assessments.get(assessment_id)
        if updated is None:
            raise RunnerError(f"assessment {assessment_id!r} disappeared during processing")
        if updated.paused and updated.assessment.state not in TERMINAL_ASSESSMENT_STATES:
            return PAUSED_SENTINEL
        return updated.assessment.state.value

    def _hold(self, assessment_id: str) -> bool:
        """Leave a site alone that said "slow down". False once the scan waited long enough."""

        now = self._clock()
        _, wait, waited = self._holds.get(assessment_id, (now, FIRST_HOLD_SECONDS, 0))
        if waited + wait > MAX_HOLD_SECONDS:
            return False
        self._holds[assessment_id] = (now + timedelta(seconds=wait), wait * 2, waited + wait)
        logger.info("%s: the site said slow down; waiting %s seconds", assessment_id, wait)
        return True

    def _go_on(self, assessment_id: str) -> None:
        """The site was reached, or given up on: the next wait starts short again."""

        if assessment_id in self._holds:
            until, _, waited = self._holds[assessment_id]
            self._holds[assessment_id] = (until, FIRST_HOLD_SECONDS, waited)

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

    def _verified_response(self, evidence: Evidence) -> bytes | None:
        """The stored answer, or None if it is missing or was changed."""

        if evidence.artifacts.response_ref is None:
            return None
        try:
            request_bytes = self._read_object(evidence.artifacts.request_ref)
            response_bytes = self._read_object(evidence.artifacts.response_ref)
        except (KeyError, OSError, ValueError):
            return None
        if not verify_integrity(evidence.integrity, request_bytes, response_bytes):
            return None
        return response_bytes

    def _page_hash(self, evidence: Evidence) -> str | None:
        """The hash of a web page as the site sent it, or None for any other answer."""

        if evidence.evidence_id not in self._page_hashes:
            response = self._verified_response(evidence)
            status, headers, body = decode_http_artifact(response or b"")
            is_page = status == 200 and "html" in headers.get("content-type", "")
            # Evidence never changes, so it is read for this only once.
            self._page_hashes[evidence.evidence_id] = sha256_hex(body) if is_page else None
        return self._page_hashes[evidence.evidence_id]

    def _start_page_copies(self, unit: Any, assessment_id: str) -> set[tuple[str, str]]:
        """Each (address, user) that got the start page again, byte for byte.

        A single-page app answers every address like this, also one that does not exist. Only
        an earlier start page counts, so that an address never changes sides during a scan.
        """

        # shortcut: a start page with a changing part, such as a CSRF token, is not recognized;
        # compare the pages without it when real sites need that.
        start_pages: set[tuple[str, str]] = set()
        copies: dict[tuple[str, str], bool] = {}
        for evidence in unit.evidence.list(assessment_id):
            if evidence.type is not EvidenceType.HTTP_EXCHANGE or evidence.target.method != "GET":
                continue
            page = self._page_hash(evidence)
            if page is None:
                continue
            parts = urlsplit(evidence.target.url)
            answer = (f"{parts.scheme}://{parts.netloc}", page)
            if parts.path not in ("", "/"):
                address = (evidence.target.url, evidence.context.auth_profile)
                copies.setdefault(address, answer in start_pages)
            elif not parts.query:
                start_pages.add(answer)
        return {address for address, is_copy in copies.items() if is_copy}

    def _observed_targets(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
    ) -> tuple[ObservedTarget, ...]:
        if self._object_reader is None and self._objects is None:
            return ()
        cached = self._observed_cache.get(assessment_id)
        if cached is not None:
            return cached
        found: dict[tuple[str, str], ObservedTarget] = {}
        probes = {
            task.task_id
            for task in unit.tasks.list(assessment_id)
            if task.risk_level is not RiskLevel.PASSIVE
        }
        copies = self._start_page_copies(unit, assessment_id)
        for evidence in unit.evidence.list(assessment_id):
            if evidence.assessment_id != assessment_id or evidence.task_id in probes:
                continue
            # Its relative links lead to more addresses that do not exist.
            if (evidence.target.url, evidence.context.auth_profile) in copies:
                continue
            response_bytes = self._verified_response(evidence)
            if response_bytes is None:
                continue
            for item in observed_targets(
                evidence, response_bytes, rules, now=now, limit=MAX_EXTRACTED_LINKS
            ):
                key = (item.target.origin, item.target.path)
                if key not in found:
                    found[key] = item
        result = tuple(
            sorted(
                found.values(),
                key=lambda item: (
                    # Pages first: pictures could use up all the places.
                    _MEDIA_RE.search(item.target.path) is not None,
                    item.target.origin,
                    item.target.path,
                ),
            )
        )
        self._observed_cache[assessment_id] = result
        return result

    def _left_out(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        intents: Sequence[ActionIntent],
        now: datetime,
    ) -> str | None:
        """Say how many known addresses did not fit into the plan for every user."""

        wanted = [
            *discover_passive_targets(rules, limit=len(rules.target.origins) * 1000),
            *(
                item.target
                for item in self._observed_targets(unit, assessment_id, rules, now)
                if not unsafe_to_open(item.target.path)
            ),
        ]
        known = {(target.origin, target.path) for target in wanted}
        users = {"anonymous"} | {
            session.profile_id
            for session in unit.auth_sessions.list(assessment_id)
            if session.status is AuthenticationStatus.ESTABLISHED
        }
        opened = {(item.auth_profile, item.target.origin, item.target.path) for item in intents}
        missing = [key for key in known if any((user, *key) not in opened for user in users)]
        if not missing:
            return None
        who = " as every user" if len(users) > 1 else ""
        return (
            f"{len(missing)} of {len(known)} known addresses were not opened{who}, "
            f"because a scan opens at most {MAX_PASSIVE_TARGETS}"
        )

    def _build_intents(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
    ) -> list[ActionIntent]:
        seeds = discover_passive_targets(rules, limit=MAX_PASSIVE_TARGETS)
        seed_intents = [_seed_intent(assessment_id, target) for target in seeds]
        seen = {(intent.target.origin, intent.target.path) for intent in seed_intents}
        observed_candidates: list[ActionIntent] = []
        observed = [
            item
            for item in self._observed_targets(unit, assessment_id, rules, now)
            if not unsafe_to_open(item.target.path)
        ]
        for item in observed:
            key = (item.target.origin, item.target.path)
            if key in seen:
                continue
            seen.add(key)
            observed_candidates.append(_seed_intent(assessment_id, item.target))
        # Once a target is planned its task must stay in the plan; otherwise a
        # later response could displace a pending task and completion would
        # leave it stranded.
        base = _admit_planned_intents(
            unit, [*seed_intents, *observed_candidates], MAX_PASSIVE_TARGETS
        )
        intents = list(base)
        # Every established session replays the same evidence-backed target
        # set under its own identity. Headers carry only secret references;
        # the worker resolves them locally at execution time.
        for session in unit.auth_sessions.list(assessment_id):
            if session.status is not AuthenticationStatus.ESTABLISHED:
                continue
            profile = unit.auth_profiles.get(session.assessment_id, session.profile_id)
            if profile is None or profile.login_type is LoginType.NONE:
                continue
            intents.extend(_seed_intent(assessment_id, intent.target, profile) for intent in base)
        intents.extend(self._browser_intents(unit, rules, intents, now))
        intents.extend(self._admin_access_intents(unit, rules, intents, observed, now))
        intents.extend(self._object_access_intents(unit, assessment_id, rules, now))
        # Probes wait until every page was seen: only then is it known which pages are real,
        # and the plan cannot change any more.
        if all(unit.executions.get_by_action_id(item.action_id) is not None for item in intents):
            intents.extend(self._active_intents(unit, assessment_id, rules, now))
        return intents

    def _responses(self, unit: Any, intent: ActionIntent) -> list[tuple[Evidence, bytes]]:
        """The stored and verified answers to an action that already ran."""

        execution = unit.executions.get_by_action_id(intent.action_id)
        found = []
        for ref in execution.evidence_refs if execution is not None else ():
            evidence = unit.evidence.get(ref)
            response = None if evidence is None else self._verified_response(evidence)
            if response is not None:
                found.append((evidence, response))
        return found

    def _browser_intents(
        self, unit: Any, rules: EngagementRules, fetched: Sequence[ActionIntent], now: datetime
    ) -> list[ActionIntent]:
        """Open pages that run scripts, then fetch what those scripts asked for.

        Both happen as the user who fetched the page. The requests of a page do not
        share the limit of the other targets: guessed addresses would use it up first.
        """

        if self._object_reader is None and self._objects is None:
            return []
        candidates: list[ActionIntent] = []
        # Page by page, so that every user gets the first page before anyone gets the second.
        for intent in sorted(fetched, key=lambda item: item.target.path):
            for _evidence, response in self._responses(unit, intent):
                status, headers, body = decode_http_artifact(response)
                if (
                    status != 200
                    or "html" not in headers.get("content-type", "")
                    or b"<script" not in body.lower()
                ):
                    continue
                visit = intent.model_copy(
                    update={
                        "action_id": deterministic_id("act", "browser", intent.action_id),
                        "task_id": deterministic_id("tsk", "browser", intent.action_id),
                        "action_type": ActionType.BROWSER_NAVIGATE,
                        "purpose": f"Open {intent.target.path} in the browser"[:300],
                        "expected_evidence": ["browser_trace"],
                        "timeout_seconds": BROWSER_TIMEOUT_SECONDS,
                    }
                )
                if not intent_violations(rules, visit, now=now):
                    candidates.append(visit)
        # shortcut: pages beyond this number are only fetched, raise it when scans may run longer.
        visits = _admit_planned_intents(unit, candidates, MAX_BROWSER_PAGES)
        planned = {intent.action_id: intent for intent in [*fetched, *visits]}
        for visit in visits:
            profile = None
            if visit.header_secret_refs:
                profile = unit.auth_profiles.get(visit.assessment_id, visit.auth_profile)
            for evidence, response in self._responses(unit, visit):
                for item in observed_targets(evidence, response, rules, now=now):
                    if not unsafe_to_open(item.target.path):
                        step = _seed_intent(visit.assessment_id, item.target, profile)
                        planned.setdefault(step.action_id, step)
        return list(planned.values())[len(fetched) :]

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
        # /10 and /20 are one route, and maybe only one of them was opened.
        copies = {
            (normalize_path(urlsplit(url).path), profile)
            for url, profile in self._start_page_copies(unit, assessment_id)
        }

        def is_copy(parameter: Any) -> bool:
            route = routes.get(parameter.route_id)
            return route is not None and (route.path_template, parameter.owning_profile) in copies

        for parameter in sorted(
            unit.parameters.list(assessment_id),
            key=lambda item: (
                # Copies of the start page come last, so real pages get the probes first.
                is_copy(item),
                item.first_seen_at,
                item.route_id,
                item.location,
                item.name,
                item.owning_profile,
            ),
        ):
            route = routes.get(parameter.route_id)
            if route is None or unsafe_to_open(route.observed_url):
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
        # Established sessions may replay their own observations under the
        # same identity; headers carry secret references only.
        sessions: dict[str, tuple[dict[str, str], dict[str, str]]] = {}
        for session in unit.auth_sessions.list(assessment_id):
            if session.status is not AuthenticationStatus.ESTABLISHED:
                continue
            profile = unit.auth_profiles.get(session.assessment_id, session.profile_id)
            if (
                profile is None
                or profile.login_type is LoginType.NONE
                or profile.session_header is None
                or profile.session_secret_ref is None
            ):
                continue
            header_secret_refs = {profile.session_header: profile.session_secret_ref}
            header_templates = (
                {profile.session_header: profile.session_header_template}
                if profile.session_header_template is not None
                else {}
            )
            sessions[profile.profile_id] = (header_secret_refs, header_templates)
        probes = plan_active_probes(assessment_id, rules, candidates, now=now, sessions=sessions)
        return [*probes, *plan_control_probes(assessment_id, rules, probes, now=now)]

    def _verified_object_observations(
        self,
        stored_objects: Sequence[Any],
        evidence_items: Sequence[Evidence],
        rules: EngagementRules,
        now: datetime,
    ) -> list[InventoryObject]:
        """Rebuild endpoint-specific object observations from verified evidence."""

        if self._object_reader is None and self._objects is None:
            return []
        known_objects = {
            (
                item.get("object_type") if isinstance(item, dict) else item.object_type,
                item.get("object_value") if isinstance(item, dict) else item.object_value,
                item.get("owning_profile") if isinstance(item, dict) else item.owning_profile,
            )
            for item in stored_objects
        }
        if not known_objects:
            return []

        # Kairos opens every address as every user, so reading an object does not make it
        # yours: it belongs to a user whose own pages pointed to it.
        shown_to: dict[str, set[str]] = {}
        for evidence in evidence_items:
            viewer = evidence.context.auth_profile
            response = None if viewer == "anonymous" else self._verified_response(evidence)
            if response is not None:
                for shown in observed_targets(evidence, response, rules, now=now):
                    url = f"{shown.target.origin}{shown.target.path}"
                    if url != evidence.target.url:
                        shown_to.setdefault(url, set()).add(viewer)

        observations: dict[
            tuple[str, str, str, str],
            InventoryObject,
        ] = {}
        for evidence in sorted(
            evidence_items,
            key=lambda item: (item.observed_at, item.evidence_id),
        ):
            if (
                evidence.type is not EvidenceType.HTTP_EXCHANGE
                or evidence.target.method.upper() != "GET"
            ):
                continue
            candidates = [
                item
                for item in observed_objects_from_url(evidence.target.url, evidence)
                if (
                    item.object_type,
                    item.object_value,
                    item.owning_profile,
                )
                in known_objects
                and item.owning_profile in shown_to.get(evidence.target.url, {item.owning_profile})
                and (item.object_type, item.object_value, item.owning_profile, evidence.target.url)
                not in observations
            ]
            response_bytes = self._verified_response(evidence) if candidates else None
            if response_bytes is None:
                continue
            status, _headers, _body = decode_http_artifact(response_bytes)
            if status is None or not 200 <= status < 300:
                continue
            for item in candidates:
                observations[
                    (
                        item.object_type,
                        item.object_value,
                        item.owning_profile,
                        evidence.target.url,
                    )
                ] = item
                if len(observations) >= MAX_INVENTORY_OBJECTS:
                    break
            if len(observations) >= MAX_INVENTORY_OBJECTS:
                break
        return list(observations.values())

    def _logged_in_profiles(
        self, unit: Any, assessment_id: str, rules: EngagementRules
    ) -> dict[str, AuthProfile]:
        """The permitted profiles whose login worked."""

        permitted = set(rules.permitted_profiles)
        profiles: dict[str, AuthProfile] = {}
        for session in unit.auth_sessions.list(assessment_id):
            if session.status is not AuthenticationStatus.ESTABLISHED:
                continue
            profile = unit.auth_profiles.get(session.assessment_id, session.profile_id)
            if (
                profile is None
                or profile.login_type is LoginType.NONE
                or profile.profile_id not in permitted
                or profile.session_header is None
                or profile.session_secret_ref is None
            ):
                continue
            profiles[profile.profile_id] = profile
        return profiles

    def _admin_access_intents(
        self,
        unit: Any,
        rules: EngagementRules,
        planned: Sequence[ActionIntent],
        observed: Sequence[ObservedTarget],
        now: datetime,
    ) -> list[ActionIntent]:
        """Open each admin page without a login, as the admin, and twice as every other user."""

        assessment_id = planned[0].assessment_id if planned else ""
        profiles = self._logged_in_profiles(unit, assessment_id, rules)
        admin = next((item for item in profiles.values() if is_admin_role(item.role)), None)
        others = [item for item in profiles.values() if not is_admin_role(item.role)]
        if admin is None or not others or "anonymous" not in rules.permitted_profiles:
            return []

        pages: dict[str, tuple[bool, list[ActionIntent]]] = {}
        targets = [intent.target for intent in planned] + [item.target for item in observed]
        for target in sorted(targets, key=lambda item: (item.origin, item.path)):
            if not is_admin_path(target.path):
                continue
            steps = [_seed_intent(assessment_id, target, item) for item in (None, admin, *others)]
            for step in steps[2:]:
                steps.append(
                    step.model_copy(
                        update={
                            "action_id": deterministic_id("act", "again", step.action_id),
                            "task_id": deterministic_id("tsk", "again", step.action_id),
                        }
                    )
                )
            # /users/1 and /users/2 are one page. What was started stays in the plan.
            key = f"{target.origin}{normalize_path(target.path)}?{urlsplit(target.path).query}"
            started = unit.tasks.get_by_task_id(steps[-1].task_id) is not None
            if key not in pages or (started and not pages[key][0]):
                pages[key] = (started, steps)
        # shortcut: pages beyond this number are not compared, raise it when scans may run longer.
        chosen = sorted(pages.values(), key=lambda page: not page[0])[:MAX_ADMIN_PAGES]
        known = {intent.action_id for intent in planned}
        return [
            step
            for _started, steps in chosen
            for step in steps
            if step.action_id not in known and not intent_violations(rules, step, now=now)
        ]

    def _object_access_intents(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
    ) -> list[ActionIntent]:
        """Plan bounded owner, anonymous and repeated other-profile GETs."""

        permitted = set(rules.permitted_profiles)
        if "anonymous" not in permitted:
            return []
        profiles = self._logged_in_profiles(unit, assessment_id, rules)
        if not profiles:
            return []

        evidence_items = unit.evidence.list(assessment_id)
        evidence_by_id = {evidence.evidence_id: evidence for evidence in evidence_items}
        objects = self._verified_object_observations(
            unit.objects.list(assessment_id),
            evidence_items,
            rules,
            now,
        )
        intents: list[ActionIntent] = []
        baselines: set[tuple[str, str, str, str]] = set()
        pair_count = 0

        for obj in objects:
            owner = obj.owning_profile
            owner_evidence = evidence_by_id.get(obj.evidence_ref)
            if owner == "anonymous" or owner not in permitted:
                continue
            if owner_evidence is None or owner_evidence.context.auth_profile != owner:
                continue
            matching_profiles = [
                profile
                for profile_id, profile in sorted(profiles.items())
                if profile_id != owner and not is_admin_role(profile.role)
            ]
            if owner not in profiles or not matching_profiles:
                continue
            if pair_count >= MAX_INVENTORY_OBJECTS:
                return intents

            try:
                parts = urlsplit(owner_evidence.target.url)
                if parts.scheme not in {"http", "https"} or not parts.netloc:
                    continue
                path = parts.path or "/"
                if parts.query:
                    path = f"{path}?{parts.query}"
                target = Target(
                    origin=f"{parts.scheme}://{parts.netloc}",
                    path=path,
                    method="GET",
                )
            except ValueError:
                continue

            object_key = (
                obj.object_type,
                obj.object_value,
                owner,
                owner_evidence.target.url,
            )
            if object_key not in baselines:
                baseline_scope = [
                    assessment_id,
                    "object_access",
                    *object_key,
                    "anonymous",
                    "baseline",
                ]
                baseline = ActionIntent(
                    action_id=deterministic_id("act", *baseline_scope),
                    assessment_id=assessment_id,
                    task_id=deterministic_id("tsk", *baseline_scope),
                    action_type=ActionType.HTTP_REQUEST,
                    target=target,
                    auth_profile="anonymous",
                    risk_level=RiskLevel.PASSIVE,
                    purpose="Object access comparison without an authenticated profile",
                    expected_evidence=["http_exchange"],
                    max_attempts=1,
                    timeout_seconds=15,
                )
                if not intent_violations(rules, baseline, now=now):
                    intents.append(baseline)
                    baselines.add(object_key)

            for profile in matching_profiles:
                if pair_count >= MAX_INVENTORY_OBJECTS:
                    return intents
                header_secret_refs = {profile.session_header: profile.session_secret_ref}
                header_templates = (
                    {profile.session_header: profile.session_header_template}
                    if profile.session_header_template is not None
                    else {}
                )
                for attempt in range(OBJECT_ACCESS_REPEAT_COUNT):
                    scope = [
                        assessment_id,
                        "object_access",
                        *object_key,
                        profile.profile_id,
                        attempt,
                    ]
                    intent = ActionIntent(
                        action_id=deterministic_id("act", *scope),
                        assessment_id=assessment_id,
                        task_id=deterministic_id("tsk", *scope),
                        action_type=ActionType.HTTP_REQUEST,
                        target=target,
                        auth_profile=profile.profile_id,
                        risk_level=RiskLevel.PASSIVE,
                        purpose=f"Object access comparison under {profile.profile_id}",
                        expected_evidence=["http_exchange"],
                        max_attempts=1,
                        timeout_seconds=15,
                        header_secret_refs=header_secret_refs,
                        header_templates=header_templates,
                    )
                    if not intent_violations(rules, intent, now=now):
                        intents.append(intent)
                pair_count += 1
        return intents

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
                expected_evidence=[
                    EvidenceType.BROWSER_TRACE
                    if intent.action_type is ActionType.BROWSER_NAVIGATE
                    else EvidenceType.HTTP_EXCHANGE
                ],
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
        self,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
        state: AssessmentState,
    ) -> bool:
        """Authenticate each permitted, declared profile once, before execution.

        False when the site said "slow down" and the logins go on later.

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
            if result.error_code is ErrorCode.TARGET_UNAVAILABLE and self._hold(assessment_id):
                return False
            self._go_on(assessment_id)
            with self._uow_factory() as unit:
                current = unit.assessments.get_for_update(assessment_id)
                # AUTHORIZED, or DISCOVERY when the domains were mapped first.
                if current is None or current.assessment.state is not state:
                    return True
                existing_sessions = {
                    session.profile_id for session in unit.auth_sessions.list(assessment_id)
                }
                if profile.profile_id in existing_sessions:
                    continue
                session_id = deterministic_id("ses", assessment_id, profile.profile_id)
                unit.auth_sessions.upsert(session_id, result)
                logged_in = result.status is AuthenticationStatus.ESTABLISHED
                blocked = result.status is AuthenticationStatus.BLOCKED
                unit.tasks.create(
                    Task(
                        task_id=login_task_id(assessment_id, profile.profile_id),
                        assessment_id=assessment_id,
                        status=TaskStatus.SUCCEEDED
                        if logged_in
                        else TaskStatus.BLOCKED
                        if blocked
                        else TaskStatus.FAILED,
                        objective=f"Log in as {profile.profile_id}",
                        auth_profile_id=profile.profile_id,
                        risk_level=RiskLevel.LOW,
                        expected_evidence=[EvidenceType.HTTP_EXCHANGE],
                        error_code=None
                        if logged_in
                        else result.error_code or ErrorCode.AUTHENTICATION_FAILURE,
                        limitation=None if logged_in else "Nothing was tested as this user.",
                        created_at=now,
                        updated_at=now,
                    )
                )
                for item in evidence:
                    if unit.evidence.get(item.evidence_id) is None:
                        unit.evidence.create(item)
                self._invalidate_observed(assessment_id)
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "AUTHENTICATION_COMPLETED",
                    {"profile_id": profile.profile_id, "status": result.status.value},
                )
        return True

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
        if report.assessment_id != assessment_id:
            raise RunnerError("worker returned a preflight report for a different assessment")
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get_for_update(assessment_id)
            if (
                current is None
                or current.paused
                or current.assessment.state is not AssessmentState.PREFLIGHT
            ):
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

    def _begin(self, row: AssessmentRow) -> bool:
        """Map the engagement's domains first, if it names any."""

        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
            if rules is not None and rules.discovery is not None:
                self._transition(
                    unit,
                    assessment_id,
                    expected=[AssessmentState.AUTHORIZED],
                    new=AssessmentState.DISCOVERY,
                    now=self._clock(),
                )
                return True
        return self._prepare_execution(row)

    def _map(self, row: AssessmentRow) -> bool:
        """One step of asset mapping. False while a tool run is still going."""

        assessment_id = row.assessment.assessment_id
        with self._uow_factory() as unit:
            current = unit.assessments.get_for_update(assessment_id)
            rules = unit.assessments.get_rules(assessment_id)
            if rules is None:
                raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
            if (
                current is None
                or current.paused
                or current.assessment.state is not AssessmentState.DISCOVERY
            ):
                return False
            if not advance_mapping(unit, current, rules, self._clock()):
                return False
        # Sessions are opened only now: mapping can take longer than they last.
        return self._prepare_execution(row)

    def _prepare_execution(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        state = row.assessment.state
        with self._uow_factory() as unit:
            rules = unit.assessments.get_rules(assessment_id)
        if rules is None:
            raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
        now = self._clock()
        if not self._authenticate_profiles(assessment_id, rules, now, state):
            return False
        intents = build_intents(assessment_id, rules)
        with self._uow_factory() as unit:
            current = unit.assessments.get_for_update(assessment_id)
            if current is None or current.paused or current.assessment.state is not state:
                return False
            self._ensure_intent_tasks(unit, assessment_id, intents, now)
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
            self._walk_chain(
                unit,
                assessment_id,
                (
                    AssessmentState.AUTHENTICATION,
                    AssessmentState.CONTEXT_BUILD,
                    AssessmentState.PLANNING,
                    AssessmentState.EXECUTION,
                ),
                now=now,
            )
        return True

    def _execute(self, row: AssessmentRow) -> bool:
        assessment_id = row.assessment.assessment_id
        now = self._clock()
        completed = False
        pending: ActionIntent | None = None
        claim_updated_at: datetime | None = None
        with self._uow_factory() as unit:
            current = unit.assessments.get_for_update(assessment_id)
            if (
                current is None
                or current.paused
                or current.assessment.state is not AssessmentState.EXECUTION
            ):
                return False
            rules = unit.assessments.get_rules(assessment_id)
            if rules is None:
                raise RunnerError(f"assessment {assessment_id!r} has no engagement rules")
            intents = self._build_intents(unit, assessment_id, rules, now)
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
                completed = self._complete(unit, assessment_id, intents, stored, rules, now)
            else:
                pending = next(
                    intent
                    for intent, execution in zip(intents, stored, strict=True)
                    if execution is None
                )
                pending_task = unit.tasks.get_by_task_id(pending.task_id)
                if pending_task is None:
                    raise RunnerError("execution state reached without a committed task")
                if _claim_is_active(pending_task, pending, now):
                    return False
                claimed_task = unit.tasks.update_status(pending.task_id, TaskStatus.RUNNING)
                claim_updated_at = claimed_task.updated_at

        if completed:
            self._run_model_pass(assessment_id)
            return True
        if pending is None:  # pragma: no cover - defensive, planning always leaves one
            raise RunnerError(
                f"assessment {assessment_id!r} cannot complete with unfinished tasks outside its plan"
            )

        try:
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
            if execution.assessment_id != pending.assessment_id:
                raise RunnerError("worker returned an execution for a different assessment")
            if execution.task_id != pending.task_id:
                raise RunnerError("worker returned an execution for a different task")
            if evidence is not None and (
                evidence.assessment_id != pending.assessment_id
                or evidence.task_id != pending.task_id
            ):
                raise RunnerError("worker returned evidence for a different assessment or task")
            if decision.intent_id != pending.action_id or (
                decision.assessment_id != pending.assessment_id
            ):
                raise RunnerError("worker returned a policy decision for a different action")
        except Exception:
            self._release_claim(
                assessment_id,
                pending.task_id,
                pending.action_id,
                expected_updated_at=claim_updated_at,
            )
            raise

        # A form that reached the site is never sent twice, whatever the answer was.
        may_repeat = (
            execution.http_status is None or pending.risk_level is not RiskLevel.STATE_CHANGING
        )
        if (
            execution.error_code is ErrorCode.TARGET_UNAVAILABLE
            and may_repeat
            and self._hold(assessment_id)
        ):
            self._release_claim(
                assessment_id,
                pending.task_id,
                pending.action_id,
                expected_updated_at=claim_updated_at,
            )
            return False
        self._go_on(assessment_id)

        with self._uow_factory() as unit:
            current = unit.assessments.get_for_update(assessment_id)
            if current is None or current.assessment.state is not AssessmentState.EXECUTION:
                return False
            stored_task = unit.tasks.get_by_task_id(pending.task_id)
            if stored_task is None:
                raise RunnerError("committed task disappeared during execution")
            if unit.executions.get_by_action_id(pending.action_id) is not None:
                return True
            unit.executions.create(execution)
            if evidence is not None and unit.evidence.get(evidence.evidence_id) is None:
                unit.evidence.create(evidence)
                self._invalidate_observed(assessment_id)
                response_bytes = self._record_inventory(unit, evidence, pending, rules, now)
                # The same page was already checked as it came from the target.
                if response_bytes is not None and evidence.type is EvidenceType.HTTP_EXCHANGE:
                    self._record_findings(unit, evidence, pending, response_bytes, rules, now)
            self._record_intent_outcome(
                unit,
                assessment_id,
                pending,
                stored_task.status in TERMINAL_TASK_STATUSES,
                execution,
                evidence,
                decision,
                now,
            )
            if current.paused:
                return True
            # A verified response can reveal new passive targets. Refresh the
            # plan in the same transaction so the assessment cannot complete
            # while a newly observed, in-scope target is still unexecuted.
            current_intents = self._build_intents(unit, assessment_id, rules, now)
            self._ensure_intent_tasks(unit, assessment_id, current_intents, now)
            all_executions = [
                unit.executions.get_by_action_id(intent.action_id) for intent in current_intents
            ]
            completed = self._complete(
                unit, assessment_id, current_intents, all_executions, rules, now
            )
        if completed:
            self._run_model_pass(assessment_id)
        return True

    def _release_claim(
        self,
        assessment_id: str,
        task_id: str,
        action_id: str,
        *,
        expected_updated_at: datetime | None = None,
    ) -> None:
        """Release an in-flight RUNNING claim only if this runner still owns it."""

        try:
            with self._uow_factory() as unit:
                current = unit.assessments.get_for_update(assessment_id)
                if current is None or current.assessment.state is not AssessmentState.EXECUTION:
                    return
                if unit.executions.get_by_action_id(action_id) is not None:
                    return
                stored_task = unit.tasks.get_by_task_id(task_id)
                if stored_task is None or stored_task.status is not TaskStatus.RUNNING:
                    return
                if (
                    expected_updated_at is not None
                    and stored_task.updated_at != expected_updated_at
                ):
                    # Another runner has already reclaimed this task with a newer lease.
                    return
                unit.tasks.update_status(task_id, TaskStatus.PENDING)
        except Exception:
            logger.warning(
                "failed to release task claim %s for assessment %s; lease will expire",
                task_id,
                assessment_id,
                exc_info=True,
            )

    def _run_model_pass(self, assessment_id: str) -> None:
        """Run the optional model-backed hypothesis pass after completion.

        It never runs without a configured provider and never blocks
        completion: a failing provider falls back to the deterministic
        proposals already persisted inside the completion transaction.
        """

        if self._model_provider is None:
            return
        try:
            self.propose_hypotheses(assessment_id, self._model_provider)
        except Exception:
            logger.warning("model hypothesis pass failed for %s", assessment_id, exc_info=True)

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
        intent: ActionIntent,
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
        # The answer to a probe is not discovery: its address is one Kairos made up, and
        # probing that again would never end.
        if intent.risk_level is not RiskLevel.PASSIVE:
            return response_bytes
        # What the browser did on such an address is real, but the page itself is not new.
        address = (evidence.target.url, evidence.context.auth_profile)
        if evidence.type is EvidenceType.HTTP_EXCHANGE and address in self._start_page_copies(
            unit, evidence.assessment_id
        ):
            self._event(
                unit,
                evidence.assessment_id,
                now,
                "INVENTORY_REJECTED",
                {"evidence_id": evidence.evidence_id, "reason": "same answer as the start page"},
            )
            return response_bytes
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

    def _record_findings(
        self,
        unit: Any,
        evidence: Evidence,
        intent: ActionIntent,
        response_bytes: bytes,
        rules: EngagementRules,
        now: datetime,
    ) -> None:
        issues = list(detect_passive_issues(evidence, response_bytes))
        signal = probe_signal(intent)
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
        for finding in issues_to_findings(
            issues,
            assessment_id=evidence.assessment_id,
            scope_certainty=scope_certainty(rules, evidence.target.url),
        ):
            existing = unit.findings.get(finding.finding_id)
            if existing is not None:
                refs = existing.proof.evidence_refs
                # A confirmed proof names exactly what the validator checked.
                if (
                    existing.confidence.status is not ConfidenceStatus.CONFIRMED
                    and evidence.evidence_id not in refs
                ):
                    proof = existing.proof.model_copy(
                        update={"evidence_refs": [*refs, evidence.evidence_id]}
                    )
                    unit.findings.upsert(existing.model_copy(update={"proof": proof}))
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

    def _confirm_findings(
        self,
        unit: Any,
        assessment_id: str,
        intents: list[ActionIntent],
        executions: list[ExecutionResult | None],
        rules: EngagementRules,
        now: datetime,
    ) -> None:
        """Upgrade a probable active finding only with a reproducible control.

        The control exchange is a separate action that differs from the test
        only in the probed parameter value. Both exchanges must be
        integrity-verified and the signal marker must appear only in the test
        response. No agent or caller-supplied verdict is involved.
        """

        by_action = {
            intent.action_id: execution
            for intent, execution in zip(intents, executions, strict=True)
            if execution is not None
        }
        for intent, execution in zip(intents, executions, strict=True):
            if execution is None or execution.status is not ExecutionStatus.SUCCEEDED:
                continue
            signal = probe_signal(intent)
            if signal is None:
                continue
            check_id, canary, parameter = signal
            control_id = control_action_id(
                assessment_id, check_id, intent.target.path, intent.target.method
            )
            control_execution = by_action.get(control_id)
            if (
                control_execution is None
                or control_execution.status is not ExecutionStatus.SUCCEEDED
            ):
                continue
            test_ref = next(iter(execution.evidence_refs), None)
            control_ref = next(iter(control_execution.evidence_refs), None)
            if test_ref is None or control_ref is None:
                continue
            test_evidence = unit.evidence.get(test_ref)
            control_evidence = unit.evidence.get(control_ref)
            if test_evidence is None or control_evidence is None:
                continue
            if (
                test_evidence.artifacts.response_ref is None
                or control_evidence.artifacts.response_ref is None
            ):
                continue
            try:
                artifacts = DifferentialArtifacts(
                    test_request=self._read_object(test_evidence.artifacts.request_ref),
                    test_response=self._read_object(test_evidence.artifacts.response_ref),
                    control_request=self._read_object(control_evidence.artifacts.request_ref),
                    control_response=self._read_object(control_evidence.artifacts.response_ref),
                )
            except (KeyError, OSError, ValueError):
                continue
            marker = active_marker(check_id, canary, artifacts.test_response)
            if marker is None:
                continue
            finding_id = finding_id_for(
                assessment_id,
                check_id,
                test_evidence.target.url,
                parameter,
            )
            finding = unit.findings.get(finding_id)
            if finding is None or finding.confidence.status is ConfidenceStatus.CONFIRMED:
                continue
            control = DifferentialControl(
                candidate_id=finding_id,
                assessment_id=assessment_id,
                check_id=check_id,
                test_evidence_ref=test_ref,
                control_evidence_ref=control_ref,
                marker=marker,
                parameter=parameter,
            )
            result = validate_differential(
                control,
                test_evidence,
                control_evidence,
                artifacts,
            )
            if result.verdict is not ConfidenceStatus.CONFIRMED:
                continue
            assessment = assess_confidence(
                ConfidenceInputs(
                    evidence_refs=len(result.evidence_refs),
                    evidence_verified=True,
                    reproducible=True,
                    differential_proven=True,
                    scope_certainty=scope_certainty(rules, test_evidence.target.url),
                )
            )
            # The validator verdict is persisted as its own append-only row so
            # replay and reports never have to reconstruct it from audit events.
            unit.validations.create(
                ValidationRecord(
                    validation_id=deterministic_id("val", finding_id, result.validator),
                    assessment_id=assessment_id,
                    result=result,
                    created_at=now,
                )
            )
            confirmed = finding.model_copy(
                update={
                    "confidence": FindingConfidence(
                        status=assessment.status, score=assessment.score
                    ),
                    "proof": FindingProof(
                        evidence_refs=result.evidence_refs,
                        reproduction_steps=[
                            f"Replay the stored test request for {test_evidence.target.url} "
                            "through the scope-aware proxy.",
                            f"Replay the paired control request for {control_evidence.target.url}.",
                            "Re-verify both captured response hashes and confirm the signal "
                            "appears only in the test response.",
                        ],
                        verified=True,
                    ),
                }
            )
            unit.findings.upsert(confirmed)
            self._event(
                unit,
                assessment_id,
                now,
                "FINDING_CONFIRMED",
                {
                    "finding_id": finding_id,
                    "validator": result.validator,
                    "evidence_refs": result.evidence_refs,
                    "checks": result.checks,
                },
            )
            logger.info(
                "confirmed finding %s for %s with a differential control",
                finding_id,
                assessment_id,
            )

    def _hypothesis_context(
        self,
        unit: Any,
        assessment_id: str,
        now: datetime,
    ) -> SurfaceContext | None:
        """Build the bounded surface an agent may reason about.

        Only stored, integrity-linked observations are included. There is no
        target I/O and no free-form text from the target beyond page paths and
        field names, cleaned by ``surface_pages``.
        """

        tasks = unit.tasks.list(assessment_id)
        evidence_items = unit.evidence.list(assessment_id)
        if not tasks or not evidence_items:
            return None
        routes = {route.route_id: route for route in unit.routes.list(assessment_id)}
        observed_parameters = unit.parameters.list(assessment_id)
        findings = tuple(unit.findings.list(assessment_id))
        parameters: list[ParameterObservation] = []
        for parameter in observed_parameters:
            route = routes.get(parameter.route_id)
            if route is None or parameter.evidence_ref is None:
                continue
            parameters.append(
                ParameterObservation(
                    url=route.observed_url,
                    name=parameter.name,
                    evidence_ref=parameter.evidence_ref,
                )
            )
        return SurfaceContext(
            assessment_id=assessment_id,
            task_id=tasks[0].task_id,
            observed_at=now,
            pages=surface_pages(
                routes.values(),
                observed_parameters,
                evidence_items,
                findings,
                unit.auth_profiles.list(assessment_id),
            ),
            parameters=tuple(parameters),
            findings=findings,
        )

    def _persist_hypotheses(
        self,
        unit: Any,
        assessment_id: str,
        context: SurfaceContext,
        result: LoopResult,
        now: datetime,
    ) -> int:
        persisted = 0
        new_hypotheses: list[Any] = []
        for hypothesis in result.hypotheses:
            if unit.hypotheses.get(hypothesis.hypothesis_id) is not None:
                continue
            unit.hypotheses.upsert(hypothesis)
            new_hypotheses.append(hypothesis)
            persisted += 1
            self._event(
                unit,
                assessment_id,
                now,
                "HYPOTHESIS_PROPOSED",
                {
                    "hypothesis_id": hypothesis.hypothesis_id,
                    "status": hypothesis.status.value,
                    "evidence_refs": list(hypothesis.evidence_refs),
                    "model_used": result.model_used,
                },
            )
        # An intact file does not make a model's guess probable, so that stays SUSPECTED.
        if new_hypotheses and not result.model_used:
            self._validate_new_hypotheses(unit, assessment_id, new_hypotheses, now)
        self._persist_provenance(unit, context, result, now)
        return persisted

    def _validate_new_hypotheses(
        self,
        unit: Any,
        assessment_id: str,
        hypotheses: list[Any],
        now: datetime,
    ) -> None:
        """Run the deterministic evidence validator over freshly proposed hypotheses.

        An agent's claim is never treated as verification: the validator
        re-hashes the declared evidence bytes and records the verdict as an
        append-only ValidationRecord. A PROBABLE verdict upgrades the
        hypothesis from SUSPECTED; CONFIRMED stays unreachable here because
        only a differential control (``_confirm_findings``) can confirm.
        """

        objects: ObjectStore
        if self._object_reader is not None:
            objects = _ReadOnlyObjectStore(self._object_reader)
        elif self._objects is not None:
            # The validator runs inside an event loop, so it awaits the real store.
            objects = self._objects
        else:
            return
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            # An async caller would need a thread offload; hypotheses stay
            # SUSPECTED and a later run validates them.
            logger.debug("skipping hypothesis validation inside a running event loop")
            return
        validator = DeterministicEvidenceValidator(objects)
        evidence_items = unit.evidence.list(assessment_id)
        for hypothesis in hypotheses:
            declared = [
                item for item in evidence_items if item.evidence_id in hypothesis.evidence_refs
            ]
            try:
                result = asyncio.run(validator.validate(hypothesis, tuple(declared)))
            except Exception:
                logger.warning(
                    "hypothesis validation failed for %s",
                    hypothesis.hypothesis_id,
                    exc_info=True,
                )
                continue
            validation_id = deterministic_id("val", hypothesis.hypothesis_id, result.validator)
            if unit.validations.get(validation_id) is None:
                unit.validations.create(
                    ValidationRecord(
                        validation_id=validation_id,
                        assessment_id=assessment_id,
                        result=result,
                        created_at=now,
                    )
                )
            if result.verdict is ConfidenceStatus.PROBABLE and (
                hypothesis.status is ConfidenceStatus.SUSPECTED
            ):
                upgraded = hypothesis.model_copy(update={"status": ConfidenceStatus.PROBABLE})
                unit.hypotheses.upsert(upgraded)
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "HYPOTHESIS_VALIDATED",
                    {
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "verdict": result.verdict.value,
                        "validator": result.validator,
                        "evidence_refs": list(result.evidence_refs),
                    },
                )

    def _persist_provenance(
        self,
        unit: Any,
        context: SurfaceContext,
        result: LoopResult,
        now: datetime,
    ) -> None:
        """Record the agent run and, when a model answered, the model call.

        Idempotent on deterministic ids so a retried activity cannot duplicate
        provenance rows; replay attributes findings from these records instead
        of stating that provenance is missing.
        """

        response = result.model_response
        agent_role = (
            result.model_request.agent_role.value
            if result.model_request is not None
            else AgentRole.PLANNER.value
        )
        run_id = deterministic_id(
            "run",
            context.assessment_id,
            context.task_id,
            response.response_id if response is not None else "deterministic",
        )
        if unit.agent_runs.get(run_id) is None:
            unit.agent_runs.create(
                AgentRunRecord(
                    run_id=run_id,
                    task_id=context.task_id,
                    agent_role=agent_role,
                    model_profile=(
                        response.model_profile if response is not None else "deterministic"
                    ),
                    status="SUCCEEDED" if result.hypotheses else "FAILED",
                    started_at=context.observed_at,
                    finished_at=now,
                    error_code=None,
                    metadata={
                        "proposals": len(result.hypotheses),
                        "rejected": result.rejected,
                        "model_used": result.model_used,
                        "notes": list(result.notes),
                        **_call_details(result),
                    },
                )
            )
        if response is not None:
            call_id = deterministic_id("call", context.assessment_id, response.response_id)
            if unit.model_calls.get(call_id) is None:
                unit.model_calls.create(
                    ModelCallRecord(
                        call_id=call_id,
                        assessment_id=context.assessment_id,
                        task_id=context.task_id,
                        request_id=response.request_id,
                        response_id=response.response_id,
                        agent_role=agent_role,
                        model_profile=response.model_profile,
                        model_id=response.model_id,
                        input_tokens=response.input_tokens,
                        output_tokens=response.output_tokens,
                        latency_ms=response.latency_ms,
                        outcome=response.outcome.value,
                        created_at=now,
                    )
                )

    def _record_hypotheses(self, unit: Any, assessment_id: str, now: datetime) -> int:
        """Deterministic proposals inside the completion transaction.

        A model-backed pass is deliberately kept outside the transaction and is
        available through ``propose_hypotheses``.
        """

        context = self._hypothesis_context(unit, assessment_id, now)
        if context is None:
            return 0
        result = self._hypothesis_loop.run_sync(context, None)
        return self._persist_hypotheses(unit, assessment_id, context, result, now)

    def propose_hypotheses(
        self,
        assessment_id: str,
        provider: ModelProvider | None = None,
    ) -> int:
        """Run one proposal loop outside any open database transaction.

        The context is read first, the provider is contacted with no lock held,
        and only validated proposals are persisted in a second transaction.
        """

        now = self._clock()
        with self._uow_factory() as unit:
            context = self._hypothesis_context(unit, assessment_id, now)
        if context is None:
            return 0
        provider = provider or self._model_provider
        if provider is not None and self._objects is not None:
            # Stored first, so what the model was told can always be looked up.
            data = context_text(context.pages).encode("utf-8")
            stored = asyncio.run(
                self._objects.put(
                    f"{CONTEXT_PREFIX}{sha256_hex(data)}.json", data, "application/json"
                )
            )
            context = replace(context, context_ref=stored.object_ref)
        result = self._hypothesis_loop.run_sync(context, provider)
        with self._uow_factory() as unit:
            if unit.assessments.get_for_update(assessment_id) is None:
                return 0
            return self._persist_hypotheses(unit, assessment_id, context, result, now)

    def _record_access_findings(
        self,
        unit: Any,
        assessment_id: str,
        rules: EngagementRules,
        now: datetime,
    ) -> None:
        """Compare what each user could read, and record what they should not see.

        Compare only permitted anonymous evidence and evidence from established
        sessions. No target I/O; only stored, hash-verified exchanges are read.
        """

        if self._object_reader is None and self._objects is None:
            return
        permitted = set(rules.permitted_profiles)
        established_profiles = {
            session.profile_id
            for session in unit.auth_sessions.list(assessment_id)
            if session.status is AuthenticationStatus.ESTABLISHED
            and session.profile_id in permitted
        }
        if "anonymous" in permitted:
            established_profiles.add("anonymous")
        evidence_items = [
            evidence
            for evidence in unit.evidence.list(assessment_id)
            if evidence.context.auth_profile in established_profiles
        ]
        objects = self._verified_object_observations(
            unit.objects.list(assessment_id), evidence_items, rules, now
        )
        # What the browser saw tells whose object it is, but only plain answers are compared.
        evidence_items = [
            evidence for evidence in evidence_items if evidence.type is EvidenceType.HTTP_EXCHANGE
        ]
        profiles = {
            profile.profile_id: profile
            for profile in unit.auth_profiles.list(assessment_id)
            if profile.login_type is not LoginType.NONE
        }
        roles = {profile_id: profile.role for profile_id, profile in profiles.items()}
        # A pre-login session id that the worker saw survive a successful login.
        fixations = [
            session_fixation_issue(
                session.profile_id,
                str(profiles[session.profile_id].login_url),
                session.evidence_ids,
            )
            for session in unit.auth_sessions.list(assessment_id)
            if session.session_rotated is False and session.profile_id in profiles
        ]
        read = self._verified_response
        recorded = 0
        for source, issues in (
            ({"check": CHECK_SESSION_FIXATION}, fixations),
            (
                {"skill": "web.authz.object-access"},
                detect_object_access_issues(
                    objects,
                    evidence_items,
                    read_response=read,
                    admins=[name for name, role in roles.items() if is_admin_role(role)],
                ),
            ),
            (
                {"check": CHECK_ADMIN_ACCESS},
                detect_admin_access_issues(evidence_items, roles, read_response=read),
            ),
        ):
            for finding in issues_to_findings(
                issues,
                assessment_id=assessment_id,
                scope_certainty=scope_certainty(rules, issues[0].affected_url) if issues else 0.0,
            ):
                if unit.findings.get(finding.finding_id) is not None:
                    continue
                unit.findings.upsert(finding)
                recorded += 1
                self._event(
                    unit,
                    assessment_id,
                    now,
                    "FINDING_RECORDED",
                    {
                        "finding_id": finding.finding_id,
                        "title": finding.title,
                        "severity": finding.severity.rating.value,
                        "confidence": finding.confidence.status.value,
                        **source,
                        "evidence_refs": list(finding.proof.evidence_refs),
                    },
                )
        if recorded:
            logger.info("recorded %d access finding(s) for %s", recorded, assessment_id)

    def _correlate(self, unit: Any, assessment_id: str, now: datetime) -> None:
        """Root-cause grouping over every stored finding (dedup visibility).

        Finding ids are already deterministic per (check, endpoint, parameter),
        so exact duplicates cannot be stored twice; this pass surfaces
        higher-level duplicate clusters and links them in the audit chain so
        reports can cite one root cause instead of N rows.
        """

        findings = unit.findings.list(assessment_id)
        if len(findings) < 2:
            return
        groups = correlate_findings(
            findings, vulnerability_class_for=lambda finding: finding.classification.cwe
        )
        clusters = [group for group in groups if group.is_duplicate_cluster]
        if not clusters:
            return
        self._event(
            unit,
            assessment_id,
            now,
            "FINDINGS_CORRELATED",
            {
                "finding_count": len(findings),
                "duplicate_clusters": len(clusters),
                "clusters": [
                    {
                        "signature": group.signature,
                        "finding_ids": [item.finding_id for item in group.findings],
                        "cwe": group.findings[0].classification.cwe,
                    }
                    for group in clusters
                ],
            },
        )

    def _complete(
        self,
        unit: Any,
        assessment_id: str,
        intents: list[ActionIntent],
        executions: list[ExecutionResult | None],
        rules: EngagementRules,
        now: datetime,
    ) -> bool:
        if any(execution is None for execution in executions) or len(executions) != len(intents):
            return False
        unfinished = [
            task.task_id
            for task in unit.tasks.list(assessment_id)
            if task.status not in TERMINAL_TASK_STATUSES
        ]
        if unfinished:
            return False
        self._confirm_findings(unit, assessment_id, intents, executions, rules, now)
        self._record_access_findings(unit, assessment_id, rules, now)
        self._record_hypotheses(unit, assessment_id, now)
        self._correlate(unit, assessment_id, now)
        results = [execution for execution in executions if execution is not None]
        visits = [
            execution
            for intent, execution in zip(intents, executions, strict=True)
            if execution is not None and intent.action_type is ActionType.BROWSER_NAVIGATE
        ]
        # The page itself was fetched and checked; only what its scripts do is unknown.
        unopened = [item for item in visits if item.status is not ExecutionStatus.SUCCEEDED]
        unsuccessful = [
            execution
            for execution in results
            if execution.status is not ExecutionStatus.SUCCEEDED and execution not in unopened
        ]
        # A form that was sent without an answer is a known gap, not a failed run.
        unknown = [
            execution
            for execution in unsuccessful
            if execution.error_code is ErrorCode.VALIDATION_INCONCLUSIVE
        ]
        # The site kept saying "slow down". If nothing at all was answered, the scan failed.
        refused = [
            execution
            for execution in unsuccessful
            if execution.error_code is ErrorCode.TARGET_UNAVAILABLE
            and len(unsuccessful) < len(results)
        ]
        unanswered = [
            execution
            for execution in unsuccessful
            if execution.error_code
            in (ErrorCode.NETWORK_FAILURE, ErrorCode.RESOURCE_LIMIT_EXCEEDED)
            and len(unsuccessful) < len(results)
        ]
        # A worker crash is a real failure; a network timeout, budget limit or
        # blocked request is a known limitation of the scan.
        failed = next(
            (
                execution
                for execution in unsuccessful
                if execution not in [*unknown, *refused, *unanswered]
            ),
            None,
        )
        new_state = AssessmentState.FAILED if failed is not None else AssessmentState.COMPLETED
        reason: str | None = None
        gaps = [
            self._left_out(unit, assessment_id, rules, intents, now),
            mapping_gaps(unit.tasks.list(assessment_id), assessment_id),
        ]
        if unopened:
            codes = sorted({item.error_code.value for item in unopened if item.error_code})
            gaps.insert(
                0,
                f"{len(unopened)} page(s) with scripts could not be opened in the browser "
                f"({', '.join(codes)}), so requests made by their scripts are missing",
            )
        if any(item.metadata.get("stopped_early") for item in visits):
            gaps.insert(0, "the browser could not load or try everything on a page")
        if unknown:
            gaps.insert(
                0,
                f"{len(unknown)} form action(s) were sent once, but their result is unknown "
                "and they were not sent again",
            )
        if refused:
            gaps.insert(
                0,
                f"the site asked Kairos to slow down, so {len(refused)} request(s) "
                "got no real answer",
            )
        if unanswered:
            codes = sorted({item.error_code.value for item in unanswered if item.error_code})
            gaps.insert(
                0, f"{len(unanswered)} request(s) got no usable answer ({', '.join(codes)})"
            )
        failed_logins = [
            f"{session.profile_id} ({(session.error_code or session.status).value})"
            for session in unit.auth_sessions.list(assessment_id)
            if session.status is not AuthenticationStatus.ESTABLISHED
        ]
        if failed_logins:
            gaps.insert(
                0,
                f"login failed for {', '.join(failed_logins)}; nothing was tested as that user",
            )
        limits = "; ".join(gap for gap in gaps if gap)
        if failed is None and limits:
            new_state = AssessmentState.COMPLETED_WITH_LIMITATIONS
            reason = limits if len(limits) <= 500 else f"{limits[:497]}..."
        if failed is not None:
            reason = (
                failed.error_code.value
                if failed.error_code is not None
                else "passive discovery execution did not succeed"
            )
        self._walk_chain(
            unit,
            assessment_id,
            (
                AssessmentState.VALIDATION,
                AssessmentState.CORRELATION,
                AssessmentState.REPORTING,
                new_state,
            ),
            reason=reason,
            finished=True,
            now=now,
        )
        self._event(
            unit,
            assessment_id,
            now,
            "ASSESSMENT_FAILED" if failed is not None else "ASSESSMENT_COMPLETED",
            {"state": new_state.value, "reason": reason, "executions": len(results)},
        )
        return True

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
            current = unit.assessments.get_for_update(assessment_id)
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

    def _fail_until_terminal(self, assessment_id: str, reason: str) -> bool:
        """Record a consecutive failure; move the assessment to FAILED after the limit.

        Returns True when the assessment reached a terminal state, so the loop
        stops trying it. The counter resets on any successful advance.
        """

        count = self._failures.get(assessment_id, 0) + 1
        self._failures[assessment_id] = count
        if count < self.MAX_ASSESSMENT_FAILURES:
            return False
        now = self._clock()
        with self._uow_factory() as unit:
            current = unit.assessments.get_for_update(assessment_id)
            if current is None or current.assessment.state in TERMINAL_ASSESSMENT_STATES:
                return True
            self._transition(
                unit,
                assessment_id,
                expected=[current.assessment.state],
                new=AssessmentState.FAILED,
                reason=f"{ErrorCode.WORKER_FAILURE.value}: {reason}",
                now=now,
                finished=True,
            )
            self._event(
                unit,
                assessment_id,
                now,
                "ASSESSMENT_FAILED",
                {"reason": reason, "consecutive_failures": count},
            )
        return True

    def _walk_chain(
        self,
        unit: Any,
        assessment_id: str,
        stops: Sequence[AssessmentState],
        *,
        reason: str | None = None,
        finished: bool = False,
        now: datetime,
    ) -> None:
        """Walk every intermediate lifecycle state before committing the last stop.

        Each hop is validated by the state machine and recorded in the audit
        chain, so AUTHENTICATION/CONTEXT_BUILD/PLANNING/VALIDATION/CORRELATION/
        REPORTING are explicit, auditable phases of one activity instead of
        dead enum members. The work for each phase stays where it was; only
        the state bookkeeping becomes visible.
        """

        for stop in stops:
            current = unit.assessments.get(assessment_id)
            if current is None:
                raise RunnerError(f"assessment {assessment_id!r} does not exist")
            self._transition(
                unit,
                assessment_id,
                expected=[current.assessment.state],
                new=stop,
                reason=reason if stop in TERMINAL_ASSESSMENT_STATES else None,
                now=now,
                finished=finished and stop in TERMINAL_ASSESSMENT_STATES,
            )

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
