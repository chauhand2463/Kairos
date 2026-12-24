"""Hand out and close tool runs (ADR 017), and save what they found (ADR 018).

Only this module decides whether a run was complete; the runner just reports what it saw.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial

from orchestrator.tool_runs import (
    RunOutcome,
    close_next_overdue,
    finish_tool_run,
    queue_tool_run,
)
from policy_engine.gateway import TOOL_BUILDS, TOOL_CAPABILITIES, ToolBuild
from sqlalchemy.exc import SQLAlchemyError

from aihacker_database import GatewayPage, RecordNotFound, UnitOfWork, UnitOfWorkFactory
from aihacker_database.asm_repositories import ToolJobRecord
from api.services.asset_mapping import plan_assets
from api.services.endpoint_mapping import plan_endpoints, refused_off_scope
from api.services.gateway_service import GatewayService, GrantRejected, token_digest
from contracts.asm import canonical_asset_key
from contracts.assessment import EngagementRules
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    AssetKind,
    ErrorCode,
    RunnerOutcome,
    ToolCapability,
    ToolRunStatus,
)
from contracts.interfaces import ObjectStore
from contracts.runner import MAX_TOOL_OUTPUT_BYTES, ToolJob, ToolJobResult

logger = logging.getLogger(__name__)

_ACTOR = "tool-runner"
# The grant outlives the tool so that its last requests can still be recorded.
_GRANT_MARGIN_SECONDS = 60
_REPORT_MARGIN_SECONDS = 180
# A tool that failed or was not the approved build proves nothing. Its raw output
# is still stored. A run that was only cut short saw what it saw.
_TRUSTED = frozenset(
    {
        ToolRunStatus.SUCCEEDED,
        ToolRunStatus.PARTIAL,
        ToolRunStatus.TIMED_OUT,
        ToolRunStatus.CANCELLED,
    }
)


class ToolRunRefused(PermissionError):
    """Policy does not allow this run. The refusal is in the audit chain."""


@dataclass(frozen=True, slots=True)
class ClaimedJob:
    """``token`` is returned once and never stored."""

    job: ToolJob
    token: str = field(repr=False)


def judge(
    job: ToolJob,
    result: ToolJobResult,
    *,
    grant_id: str,
    active: bool,
    error_answers: int = 0,
    unanswered: Sequence[str] | None = None,
    off_scope: int = 0,
) -> RunOutcome:
    """Decide what a finished run is worth. Every doubt lowers the status.

    ``error_answers`` counts the HTTP errors that the gateway recorded for this run.
    ``unanswered`` names the origins behind every gap in the gateway's report. None
    means that they are not all known. ``off_scope`` counts the refused requests of
    a crawl that led out of scope; a crawler cannot see where a redirect goes.
    """

    build = TOOL_BUILDS.get(job.tool_id)
    detail = result.detail or "no detail"
    if build != ToolBuild(result.tool_version, result.image_digest):
        return RunOutcome(
            ToolRunStatus.FAILED,
            ErrorCode.WORKER_FAILURE,
            f"the runner used an unapproved build: {result.tool_version} {result.image_digest}",
        )
    if result.outcome is RunnerOutcome.NOT_STARTED:
        return RunOutcome(
            ToolRunStatus.FAILED, ErrorCode.WORKER_FAILURE, f"the tool did not start: {detail}"
        )

    gaps: list[str] = []
    report = result.gateway_report
    if report is None:
        gaps.append("the gateway session was not closed, so its traffic is unknown")
    elif report.grant_id != grant_id:
        gaps.append("the gateway report belongs to another session")
    elif not report.complete and unanswered is not None:
        more = f" and {len(unanswered) - 5} more" if len(unanswered) > 5 else ""
        gaps.append(
            f"no clear answer from {len(unanswered)} of {len(job.inputs)} origins: "
            f"{', '.join(unanswered[:5])}{more}"
        )
    elif not report.complete:
        denied = max(0, report.denied - off_scope)
        lost = report.failed + report.truncated + report.unrecorded
        if denied or lost or not off_scope:
            gaps.append(
                f"gateway: {denied} denied, {report.failed} failed, "
                f"{report.truncated} cut off, {report.unrecorded} unrecorded"
            )
    # A target without an address, or with an error page, is a finding. A public
    # source like that says nothing, and its tool still ends well with no names.
    if report is not None and TOOL_CAPABILITIES[job.tool_id] is ToolCapability.PASSIVE_SOURCE:
        if report.unresolved or report.refused or error_answers:
            gaps.append(
                f"public sources: {report.unresolved} not found, {report.refused} refused, "
                f"{error_answers} answered with an error"
            )
        elif not report.completed:
            gaps.append("no public source answered")
    gaps += _crawl_gaps(job, result)
    if result.outcome is RunnerOutcome.OUTPUT_LIMIT:
        gaps.append(f"output was cut off at {job.max_output_bytes} bytes")
    if result.records_rejected:
        gaps.append(f"{result.records_rejected} output lines are not valid records")

    ended_well = result.outcome is not RunnerOutcome.TIMED_OUT and (
        result.exit_code == 0 or result.outcome is RunnerOutcome.OUTPUT_LIMIT
    )
    if not active and (gaps or not ended_well):
        return RunOutcome(
            ToolRunStatus.CANCELLED,
            ErrorCode.ASSESSMENT_INTERRUPTED,
            "the assessment stopped during the run",
        )
    if result.outcome is RunnerOutcome.TIMED_OUT:
        return RunOutcome(
            ToolRunStatus.TIMED_OUT,
            ErrorCode.RESOURCE_LIMIT_EXCEEDED,
            "; ".join([f"stopped after {job.timeout_seconds} seconds", *gaps]),
        )
    if not ended_well:
        return RunOutcome(
            ToolRunStatus.FAILED,
            ErrorCode.WORKER_FAILURE,
            "; ".join([f"exit code {result.exit_code}: {detail}", *gaps]),
        )
    if gaps:
        return RunOutcome(ToolRunStatus.PARTIAL, limitation="; ".join(gaps))
    return RunOutcome(ToolRunStatus.SUCCEEDED)


def _crawl_gaps(job: ToolJob, result: ToolJobResult) -> list[str]:
    """What a crawler left out. It ends with exit code 0 whatever stopped it."""

    if job.crawl is None:
        return []
    pages = [record.page for record in result.records if record.page is not None]
    visited = [page for page in pages if not page.too_deep]
    gaps = []
    if all(page.status_code is None for page in visited):
        gaps.append("no page of the site could be read")
    if len(visited) >= job.crawl.max_pages:
        gaps.append(f"the crawl reached its limit of {job.crawl.max_pages} pages")
    if len(visited) < len(pages):
        gaps.append(
            f"{len(pages) - len(visited)} links were not followed: "
            f"they are more than {job.crawl.max_depth} steps from the start"
        )
    return gaps


class ToolRunService:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        gateway: GatewayService,
        objects: ObjectStore,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._gateway = gateway
        self._objects = objects
        self._clock = clock or (lambda: datetime.now(UTC))

    def submit(
        self,
        assessment_id: str,
        task_id: str,
        tool_id: str,
        inputs: Sequence[str],
        *,
        timeout_seconds: int = 600,
        max_output_bytes: int = MAX_TOOL_OUTPUT_BYTES,
    ) -> str:
        """Queue one run and return its id. There is no ``ToolRun`` until it ends."""

        with self._uow_factory() as unit:
            queued = queue_tool_run(
                unit,
                assessment_id,
                task_id,
                tool_id,
                inputs,
                now=self._clock(),
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
            )
        # Raised after commit so that the refusal stays in the audit chain.
        if queued.reasons:
            raise ToolRunRefused("; ".join(queued.reasons))
        return queued.tool_run_id

    def claim(self) -> ClaimedJob | None:
        """Give the oldest job that policy still allows to one runner.

        The heartbeat write is best-effort telemetry: if its table is missing or
        the database is otherwise unavailable, that must not prevent handing out
        a job. A runner that cannot claim makes no progress at all.
        """

        try:
            with self._uow_factory() as unit:
                unit.tool_jobs.record_poll(self._clock())
        except SQLAlchemyError:
            logger.warning("heartbeat write failed; continuing to claim without it")
        self.close_overdue()
        while True:
            now = self._clock()
            with self._uow_factory() as unit:
                record = unit.tool_jobs.next_queued()
                if record is None:
                    return None
                job = record.job
                decision = self._gateway.decide_grant(
                    unit,
                    record.assessment_id,
                    record.task_id,
                    job.tool_id,
                    ttl_seconds=job.timeout_seconds + _GRANT_MARGIN_SECONDS,
                )
                issued = decision.issued
                if issued is not None:
                    unit.tool_jobs.claim(
                        job.tool_run_id,
                        grant_id=issued.grant_id,
                        policy_decision_id=decision.decision_id,
                        now=now,
                        deadline=now
                        + timedelta(seconds=job.timeout_seconds + _REPORT_MARGIN_SECONDS),
                    )
                    return ClaimedJob(job, issued.token)
                reason = "; ".join(decision.reasons)
                finish_tool_run(
                    unit,
                    record,
                    RunOutcome(ToolRunStatus.BLOCKED, _error_code(reason), reason[:1000]),
                    decision_id=decision.decision_id,
                    started_at=now,
                    finished_at=now,
                    now=now,
                )

    def close_overdue(self) -> int:
        """Record a failure for every job whose runner disappeared."""

        closed = 0
        while True:
            with self._uow_factory() as unit:
                if not close_next_overdue(unit, self._clock()):
                    return closed
            closed += 1

    def finish(self, token: str, result: ToolJobResult) -> None:
        """Store a runner's report. Sending the same report again changes nothing."""

        output = result.output()
        digest = hashlib.sha256(output).hexdigest()
        if digest != result.output_sha256:
            raise ValueError("output does not match its SHA-256")
        with self._uow_factory() as unit:
            grant = unit.tool_grants.find(token_digest(token))
            record = None if grant is None else unit.tool_jobs.claimed_by(grant.grant_id)
            if grant is None or record is None or record.job.tool_run_id != result.tool_run_id:
                raise GrantRejected("this grant does not belong to that tool run")
            if record.status == "FINISHED":
                return
            if len(output) > record.job.max_output_bytes:
                raise ValueError("output is larger than the job allows")
            _check_line_count(result, output)
            _check_probes(record.job, result)
            output_ref = None
            if result.outcome is not RunnerOutcome.NOT_STARTED:
                # Stored before the record that points to it (ADR 005).
                stored = asyncio.run(
                    self._objects.put(
                        f"asm/{record.assessment_id}/{result.tool_run_id}/{digest[:16]}/output.jsonl",
                        output,
                        "application/x-ndjson",
                    )
                )
                output_ref = stored.object_ref
            row = unit.assessments.get(record.assessment_id)
            active = (
                row is not None
                and not row.paused
                and row.assessment.state not in TERMINAL_ASSESSMENT_STATES
            )
            unanswered = _unanswered(unit, record, result, grant.grant_id)
            rules = unit.assessments.get_rules(record.assessment_id)
            if rules is None:  # pragma: no cover - rules are created with the assessment
                raise RecordNotFound(f"assessment {record.assessment_id!r} has no engagement rules")
            requests: list[GatewayPage] = []
            if record.job.crawl is not None:
                requests = unit.audit.gateway_pages(record.assessment_id, grant.grant_id)
            outcome = judge(
                record.job,
                result,
                grant_id=grant.grant_id,
                active=active,
                error_answers=unit.audit.gateway_errors(record.assessment_id, grant.grant_id),
                unanswered=unanswered,
                off_scope=refused_off_scope(rules, requests),
            )
            save = None
            if outcome.status in _TRUSTED:
                save = partial(
                    self._save_assets, unit, rules, record, result, outcome, unanswered, requests
                )
            finish_tool_run(
                unit,
                record,
                outcome,
                started_at=result.started_at,
                finished_at=result.finished_at,
                now=self._clock(),
                result=result,
                output_ref=output_ref,
                save=save,
            )

    @staticmethod
    def _save_assets(
        unit: UnitOfWork,
        rules: EngagementRules,
        record: ToolJobRecord,
        result: ToolJobResult,
        outcome: RunOutcome,
        unanswered: Sequence[str] | None,
        requests: Sequence[GatewayPage],
    ) -> dict[str, int]:
        plan = plan_assets(
            rules,
            tool_run_id=record.job.tool_run_id,
            tool_id=record.job.tool_id,
            inputs=record.job.inputs,
            records=result.records,
            probes=result.wildcard_probes,
            complete=outcome.status is ToolRunStatus.SUCCEEDED
            or (outcome.status is ToolRunStatus.PARTIAL and unanswered is not None),
            unanswered=unanswered or (),
            authorized_at=record.claimed_at or record.created_at,
            observed_at=result.finished_at,
        )
        unit.assets.upsert_many(plan.assets.values())
        unit.asset_observations.record_many(plan.observations.values())
        unit.asset_relationships.upsert_many(plan.relationships.values())
        endpoints = plan_endpoints(
            rules,
            assessment_id=record.assessment_id,
            tool_run_id=record.job.tool_run_id,
            records=result.records,
            requests=requests,
            observed_at=result.finished_at,
        )
        unit.web_endpoints.upsert_many(endpoints)
        return {
            "endpoints": len(endpoints),
            "assets": len(plan.assets),
            "observations": len(plan.observations),
            "relationships": len(plan.relationships),
        }


def _unanswered(
    unit: UnitOfWork, record: ToolJobRecord, result: ToolJobResult, grant_id: str
) -> list[str] | None:
    """The origins that httpx asked in vain, if they explain every gap of the run.

    Then all other answers count as usual. Otherwise nobody knows what is missing,
    and silence proves nothing for any origin.
    """

    job, report = record.job, result.gateway_report
    if (
        job.tool_id != "httpx"
        or report is None
        or report.complete
        or report.denied
        or report.unrecorded
        or result.records_rejected
        or result.outcome is not RunnerOutcome.EXITED
        or result.exit_code != 0
    ):
        return None
    questions = unit.audit.gateway_gaps(record.assessment_id, grant_id)
    if len(questions) != report.failed + report.truncated:
        return None
    asked = {canonical_asset_key(AssetKind.WEB_ORIGIN, value) for value in job.inputs}
    silent: set[str] = set()
    for question in questions:
        web = question["web"]
        host = f"[{web['host']}]" if ":" in web["host"] else web["host"]
        silent.add(
            canonical_asset_key(AssetKind.WEB_ORIGIN, f"{web['scheme']}://{host}:{web['port']}")
        )
    return sorted(silent) if silent <= asked else None


def _check_line_count(result: ToolJobResult, output: bytes) -> None:
    """Every line must be accounted for, or a gap could pass as a clean result."""

    lines = output.split(b"\n")
    filled = sum(1 for line in lines if line.strip(b" \t\r\n\x0c"))
    last = result.records[-1].line if result.records else 0
    if len(result.records) + result.records_rejected != filled or last > len(lines):
        raise ValueError("the records do not account for every output line")


def _check_probes(job: ToolJob, result: ToolJobResult) -> None:
    """A probe's answers are not saved as a host, so no real name may pass as one."""

    asked = {host.lower().rstrip(".") for host in job.inputs}
    for probe in result.wildcard_probes:
        if probe.zone not in job.wildcard_zones or probe.host in asked:
            raise ValueError("a wildcard probe does not belong to this job")


def _error_code(reason: str) -> ErrorCode:
    try:
        return ErrorCode(reason.split(":", 1)[0])
    except ValueError:
        return ErrorCode.UNAUTHORIZED_ACTION
