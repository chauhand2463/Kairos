"""Queue, hand out and close tool runs (ADR 017), and save what they found (ADR 018).

A job ends in exactly one ``ToolRun``, whatever happens to its runner. Only this
module decides whether a run was complete; the runner just reports what it saw.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from policy_engine.evaluator import POLICY_VERSION
from policy_engine.gateway import (
    TOOL_BUILDS,
    ToolBuild,
    tool_grant_violations,
    tool_input_violations,
)

from aihacker_database import RecordNotFound, UnitOfWork, UnitOfWorkFactory
from aihacker_database.asm_repositories import ToolJobRecord
from api.services.asset_mapping import AssetPlan, plan_assets
from api.services.gateway_service import GatewayService, GrantRejected, token_digest
from contracts.asm import ToolRun
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    Decision,
    ErrorCode,
    RunnerOutcome,
    ToolRunStatus,
)
from contracts.interfaces import ObjectStore
from contracts.runner import MAX_TOOL_OUTPUT_BYTES, ToolJob, ToolJobResult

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


@dataclass(frozen=True, slots=True)
class _Outcome:
    status: ToolRunStatus
    error_code: ErrorCode | None = None
    limitation: str | None = None


def judge(job: ToolJob, result: ToolJobResult, *, grant_id: str, active: bool) -> _Outcome:
    """Decide what a finished run is worth. Every doubt lowers the status."""

    build = TOOL_BUILDS.get(job.tool_id)
    detail = result.detail or "no detail"
    if build != ToolBuild(result.tool_version, result.image_digest):
        return _Outcome(
            ToolRunStatus.FAILED,
            ErrorCode.WORKER_FAILURE,
            f"the runner used an unapproved build: {result.tool_version} {result.image_digest}",
        )
    if result.outcome is RunnerOutcome.NOT_STARTED:
        return _Outcome(
            ToolRunStatus.FAILED, ErrorCode.WORKER_FAILURE, f"the tool did not start: {detail}"
        )

    gaps: list[str] = []
    report = result.gateway_report
    if report is None:
        gaps.append("the gateway session was not closed, so its traffic is unknown")
    elif report.grant_id != grant_id:
        gaps.append("the gateway report belongs to another session")
    elif not report.complete:
        gaps.append(
            f"gateway: {report.denied} denied, {report.failed} failed, "
            f"{report.truncated} cut off, {report.unrecorded} unrecorded"
        )
    if result.outcome is RunnerOutcome.OUTPUT_LIMIT:
        gaps.append(f"output was cut off at {job.max_output_bytes} bytes")
    if result.records_rejected:
        gaps.append(f"{result.records_rejected} output lines are not valid records")

    ended_well = result.outcome is not RunnerOutcome.TIMED_OUT and (
        result.exit_code == 0 or result.outcome is RunnerOutcome.OUTPUT_LIMIT
    )
    if not active and (gaps or not ended_well):
        return _Outcome(
            ToolRunStatus.CANCELLED,
            ErrorCode.ASSESSMENT_INTERRUPTED,
            "the assessment stopped during the run",
        )
    if result.outcome is RunnerOutcome.TIMED_OUT:
        return _Outcome(
            ToolRunStatus.TIMED_OUT,
            ErrorCode.RESOURCE_LIMIT_EXCEEDED,
            "; ".join([f"stopped after {job.timeout_seconds} seconds", *gaps]),
        )
    if not ended_well:
        return _Outcome(
            ToolRunStatus.FAILED,
            ErrorCode.WORKER_FAILURE,
            "; ".join([f"exit code {result.exit_code}: {detail}", *gaps]),
        )
    if gaps:
        return _Outcome(ToolRunStatus.PARTIAL, limitation="; ".join(gaps))
    return _Outcome(ToolRunStatus.SUCCEEDED)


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

        now = self._clock()
        with self._uow_factory() as unit:
            row = unit.assessments.get(assessment_id)
            rules = unit.assessments.get_rules(assessment_id)
            task = unit.tasks.get(task_id)
            if row is None or rules is None or task is None or task.assessment_id != assessment_id:
                raise RecordNotFound(f"assessment {assessment_id!r} or task {task_id!r} not found")
            violations = tool_grant_violations(rules, tool_id, now=now)
            violations += tool_input_violations(rules, tool_id, inputs, now=now)
            reasons = list(
                dict.fromkeys(f"{item.code.value}: {item.message}" for item in violations)
            )
            rate = int(rules.constraints.max_requests_per_second)
            if rate < 1:
                # Slower than any of these tools can go: its requests would pile up.
                reasons.append(
                    f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: tools need at least "
                    "one request per second"
                )
            tool_run_id = f"trn_{uuid.uuid4().hex}"
            if not reasons:
                job = ToolJob(
                    tool_run_id=tool_run_id,
                    tool_id=tool_id,
                    inputs=list(inputs),
                    requests_per_second=min(rate, 1000),
                    concurrency=min(rules.constraints.max_concurrent_requests, 100),
                    timeout_seconds=timeout_seconds,
                    max_output_bytes=max_output_bytes,
                )
                unit.tool_jobs.create(
                    job,
                    engagement_id=row.assessment.engagement_id,
                    assessment_id=assessment_id,
                    task_id=task_id,
                    now=now,
                )
            unit.audit.append(
                event_type="POLICY_DECISION",
                actor=_ACTOR,
                action="tool_submit",
                timestamp=now,
                assessment_id=assessment_id,
                decision=(Decision.DENY if reasons else Decision.ALLOW).value,
                policy_version=POLICY_VERSION,
                payload={
                    "tool_id": tool_id,
                    "tool_run_id": tool_run_id,
                    "input_count": len(inputs),
                    "reasons": reasons[:20],
                },
            )
        if reasons:
            raise ToolRunRefused("; ".join(reasons[:20]))
        return tool_run_id

    def claim(self) -> ClaimedJob | None:
        """Give the oldest job that policy still allows to one runner."""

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
                self._close(
                    unit,
                    record,
                    _Outcome(ToolRunStatus.BLOCKED, _error_code(reason), reason[:1000]),
                    decision_id=decision.decision_id,
                    started_at=now,
                    finished_at=now,
                )

    def close_overdue(self) -> int:
        """Record a failure for every job whose runner disappeared."""

        closed = 0
        while True:
            now = self._clock()
            with self._uow_factory() as unit:
                record = unit.tool_jobs.next_overdue(now)
                if record is None:
                    return closed
                self._close(
                    unit,
                    record,
                    _Outcome(
                        ToolRunStatus.FAILED,
                        ErrorCode.WORKER_FAILURE,
                        "the runner stopped without reporting a result",
                    ),
                    decision_id=record.policy_decision_id or "",
                    started_at=record.claimed_at or record.created_at,
                    finished_at=now,
                )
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
            self._close(
                unit,
                record,
                judge(record.job, result, grant_id=grant.grant_id, active=active),
                decision_id=record.policy_decision_id or "",
                started_at=result.started_at,
                finished_at=result.finished_at,
                result=result,
                output_ref=output_ref,
            )

    def _close(
        self,
        unit: UnitOfWork,
        record: ToolJobRecord,
        outcome: _Outcome,
        *,
        decision_id: str,
        started_at: datetime,
        finished_at: datetime,
        result: ToolJobResult | None = None,
        output_ref: str | None = None,
    ) -> None:
        job = record.job
        build = TOOL_BUILDS[job.tool_id]
        inputs = "\n".join(job.inputs).encode("utf-8")
        unit.tool_runs.record(
            ToolRun(
                tool_run_id=job.tool_run_id,
                engagement_id=record.engagement_id,
                assessment_id=record.assessment_id,
                task_id=record.task_id,
                policy_decision_id=decision_id,
                tool_id=job.tool_id,
                tool_version=result.tool_version if result else build.version,
                image_digest=result.image_digest if result else build.image_digest,
                options={
                    "input_count": len(job.inputs),
                    "inputs_sha256": hashlib.sha256(inputs).hexdigest(),
                    "requests_per_second": job.requests_per_second,
                    "concurrency": job.concurrency,
                    "timeout_seconds": job.timeout_seconds,
                    "max_output_bytes": job.max_output_bytes,
                },
                status=outcome.status,
                started_at=started_at,
                finished_at=finished_at,
                exit_code=result.exit_code if result else None,
                output_ref=output_ref,
                output_sha256=result.output_sha256 if result and output_ref else None,
                records_parsed=len(result.records) if result else 0,
                records_rejected=result.records_rejected if result else 0,
                output_truncated=result is not None
                and result.outcome is RunnerOutcome.OUTPUT_LIMIT,
                error_code=outcome.error_code,
                limitation=outcome.limitation[:1000] if outcome.limitation else None,
            )
        )
        plan = AssetPlan()
        if result is not None and outcome.status in _TRUSTED:
            plan = self._save_assets(unit, record, result, outcome)
        unit.tool_jobs.finish(job.tool_run_id)
        now = self._clock()
        if record.grant_id is not None:
            unit.tool_grants.revoke(record.grant_id, now=now)
        unit.audit.append(
            event_type="TOOL_RUN_FINISHED",
            actor=_ACTOR,
            action="tool_run",
            timestamp=now,
            assessment_id=record.assessment_id,
            payload={
                "tool_run_id": job.tool_run_id,
                "tool_id": job.tool_id,
                "status": outcome.status.value,
                "output_sha256": result.output_sha256 if result and output_ref else None,
                "grant_id": record.grant_id,
                "assets": len(plan.assets),
                "observations": len(plan.observations),
                "relationships": len(plan.relationships),
            },
        )

    @staticmethod
    def _save_assets(
        unit: UnitOfWork, record: ToolJobRecord, result: ToolJobResult, outcome: _Outcome
    ) -> AssetPlan:
        rules = unit.assessments.get_rules(record.assessment_id)
        if rules is None:  # pragma: no cover - rules are created with the assessment
            raise RecordNotFound(f"assessment {record.assessment_id!r} has no engagement rules")
        plan = plan_assets(
            rules,
            tool_run_id=record.job.tool_run_id,
            tool_id=record.job.tool_id,
            inputs=record.job.inputs,
            records=result.records,
            complete=outcome.status is ToolRunStatus.SUCCEEDED,
            authorized_at=record.claimed_at or record.created_at,
            observed_at=result.finished_at,
        )
        unit.assets.upsert_many(plan.assets.values())
        unit.asset_observations.record_many(plan.observations.values())
        unit.asset_relationships.upsert_many(plan.relationships.values())
        return plan


def _check_line_count(result: ToolJobResult, output: bytes) -> None:
    """Every line must be accounted for, or a gap could pass as a clean result."""

    lines = output.split(b"\n")
    filled = sum(1 for line in lines if line.strip(b" \t\r\n\x0c"))
    last = result.records[-1].line if result.records else 0
    if len(result.records) + result.records_rejected != filled or last > len(lines):
        raise ValueError("the records do not account for every output line")


def _error_code(reason: str) -> ErrorCode:
    try:
        return ErrorCode(reason.split(":", 1)[0])
    except ValueError:
        return ErrorCode.UNAUTHORIZED_ACTION
