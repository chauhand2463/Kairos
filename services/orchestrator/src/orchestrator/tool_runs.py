"""Queue tool runs and close them, inside the caller's transaction (ADR 017, 019).

A job ends in exactly one ``ToolRun``, whatever happens to its runner. The API
closes the jobs a runner reports; the orchestrator closes the ones no runner
reports. Both use the functions here, so the record looks the same.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from policy_engine.evaluator import POLICY_VERSION
from policy_engine.gateway import TOOL_BUILDS, tool_grant_violations, tool_input_violations
from policy_engine.validators import discovery_host_violations

from aihacker_database import RecordNotFound, UnitOfWork
from aihacker_database.asm_repositories import ToolJobRecord
from contracts.asm import ToolRun
from contracts.assessment import EngagementRules
from contracts.enums import Decision, ErrorCode, RunnerOutcome, ToolRunStatus
from contracts.runner import MAX_TOOL_OUTPUT_BYTES, CrawlLimits, ToolJob, ToolJobResult

_ACTOR = "tool-runner"


@dataclass(frozen=True, slots=True)
class QueuedRun:
    """An audited answer to "may this run be queued?". No reasons means yes."""

    tool_run_id: str
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RunOutcome:
    status: ToolRunStatus
    error_code: ErrorCode | None = None
    limitation: str | None = None


def queue_tool_run(
    unit: UnitOfWork,
    assessment_id: str,
    task_id: str,
    tool_id: str,
    inputs: Sequence[str],
    *,
    now: datetime,
    timeout_seconds: int = 600,
    max_output_bytes: int = MAX_TOOL_OUTPUT_BYTES,
    crawl: CrawlLimits | None = None,
) -> QueuedRun:
    """Queue one run if policy allows it. There is no ``ToolRun`` until it ends."""

    row = unit.assessments.get(assessment_id)
    rules = unit.assessments.get_rules(assessment_id)
    task = unit.tasks.get(task_id)
    if row is None or rules is None or task is None or task.assessment_id != assessment_id:
        raise RecordNotFound(f"assessment {assessment_id!r} or task {task_id!r} not found")
    violations = tool_grant_violations(rules, tool_id, now=now)
    violations += tool_input_violations(rules, tool_id, inputs, now=now)
    reasons = list(dict.fromkeys(f"{item.code.value}: {item.message}" for item in violations))
    rate = int(rules.constraints.max_requests_per_second)
    if rate < 1:
        # Slower than any of these tools can go: its requests would pile up.
        reasons.append(
            f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: tools need at least one request per second"
        )
    tool_run_id = f"trn_{uuid.uuid4().hex}"
    decision_id = f"dec_{uuid.uuid4().hex}"
    if not reasons:
        unit.tool_jobs.create(
            ToolJob(
                tool_run_id=tool_run_id,
                tool_id=tool_id,
                inputs=list(inputs),
                requests_per_second=min(rate, 1000),
                concurrency=min(rules.constraints.max_concurrent_requests, 100),
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                wildcard_zones=wildcard_zones(rules, inputs, now=now) if tool_id == "dnsx" else [],
                crawl=crawl,
            ),
            engagement_id=row.assessment.engagement_id,
            assessment_id=assessment_id,
            task_id=task_id,
            policy_decision_id=decision_id,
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
            "decision_id": decision_id,
            "input_count": len(inputs),
            "reasons": reasons[:20],
        },
    )
    return QueuedRun(tool_run_id, tuple(reasons[:20]))


def wildcard_zones(rules: EngagementRules, hosts: Sequence[str], *, now: datetime) -> list[str]:
    """The domains directly above ``hosts`` that the engagement lets us map.

    A wildcard answers for a name only when the name's own parent does, so the
    nearest domain is the only one that matters. Above a root domain nothing may
    be asked, so a root is never compared with a wildcard.
    """

    parents = dict.fromkeys(host.lower().rstrip(".").partition(".")[2] for host in hosts)
    return [
        parent
        for parent in parents
        if parent and not discovery_host_violations(rules, parent, now=now)
    ]


def finish_tool_run(
    unit: UnitOfWork,
    record: ToolJobRecord,
    outcome: RunOutcome,
    *,
    started_at: datetime,
    finished_at: datetime,
    now: datetime,
    decision_id: str | None = None,
    result: ToolJobResult | None = None,
    output_ref: str | None = None,
    save: Callable[[], dict[str, int]] | None = None,
) -> None:
    """Write the final record of a job. ``save`` stores what the run found."""

    job = record.job
    build = TOOL_BUILDS[job.tool_id]
    inputs = "\n".join(job.inputs).encode("utf-8")
    unit.tool_runs.record(
        ToolRun(
            tool_run_id=job.tool_run_id,
            engagement_id=record.engagement_id,
            assessment_id=record.assessment_id,
            task_id=record.task_id,
            policy_decision_id=decision_id or record.policy_decision_id or "",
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
                "wildcard_zone_count": len(job.wildcard_zones),
                **(
                    {"max_depth": job.crawl.max_depth, "max_pages": job.crawl.max_pages}
                    if job.crawl
                    else {}
                ),
            },
            status=outcome.status,
            started_at=started_at,
            finished_at=finished_at,
            exit_code=result.exit_code if result else None,
            output_ref=output_ref,
            output_sha256=result.output_sha256 if result and output_ref else None,
            records_parsed=len(result.records) if result else 0,
            records_rejected=result.records_rejected if result else 0,
            output_truncated=result is not None and result.outcome is RunnerOutcome.OUTPUT_LIMIT,
            error_code=outcome.error_code,
            limitation=outcome.limitation[:1000] if outcome.limitation else None,
        )
    )
    counts = {"assets": 0, "observations": 0, "relationships": 0, "endpoints": 0}
    if save is not None:
        counts = save()
    unit.tool_jobs.finish(job.tool_run_id)
    if record.grant_id is not None:
        unit.tool_grants.revoke(record.grant_id, now=now)
    payload = {
        "tool_run_id": job.tool_run_id,
        "tool_id": job.tool_id,
        "status": outcome.status.value,
        "output_sha256": result.output_sha256 if result and output_ref else None,
        "grant_id": record.grant_id,
        **counts,
    }
    unit.audit.append(
        event_type="TOOL_RUN_FINISHED",
        actor=_ACTOR,
        action="tool_run",
        timestamp=now,
        assessment_id=record.assessment_id,
        payload=payload,
    )
    unit.outbox.append(
        assessment_id=record.assessment_id,
        event_type="TOOL_RUN_FINISHED",
        payload=payload,
        created_at=now,
    )


def close_next_overdue(unit: UnitOfWork, now: datetime) -> bool:
    """Record a failure for one job whose runner disappeared. False: there is none."""

    record = unit.tool_jobs.next_overdue(now)
    if record is None:
        return False
    finish_tool_run(
        unit,
        record,
        RunOutcome(
            ToolRunStatus.FAILED,
            ErrorCode.WORKER_FAILURE,
            "the runner stopped without reporting a result",
        ),
        started_at=record.claimed_at or record.created_at,
        finished_at=now,
        now=now,
    )
    return True


def close_queued(
    unit: UnitOfWork, assessment_id: str, outcome: RunOutcome, *, now: datetime
) -> int:
    """End every job of one assessment that no runner has taken."""

    records = unit.tool_jobs.lock_queued(assessment_id)
    for record in records:
        finish_tool_run(unit, record, outcome, started_at=now, finished_at=now, now=now)
    return len(records)
