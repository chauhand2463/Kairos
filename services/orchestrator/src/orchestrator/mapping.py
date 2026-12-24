"""Map an engagement's domains before the scan (ADR 019): Subfinder, dnsx, httpx, Katana.

``advance_mapping`` does one step and keeps no state of its own. Every stage is a
task, its runs are tool jobs, and each stage reads its inputs from the assets the
last one saved, so a restart continues where it stopped.

A stage that failed or was cut short does not stop the scan. Its task then says
what is unknown, and the assessment cannot end as ``COMPLETED``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final
from urllib.parse import urlsplit

from policy_engine.gateway import tool_input_violations

from aihacker_database import AssessmentRow, UnitOfWork
from aihacker_database.asm_repositories import ToolJobRecord
from contracts.asm import ToolRun
from contracts.assessment import EngagementRules
from contracts.enums import (
    TERMINAL_TASK_STATUSES,
    AssetKind,
    AssetState,
    ErrorCode,
    EvidenceType,
    RiskLevel,
    TaskStatus,
    ToolRunStatus,
)
from contracts.runner import MAX_TOOL_INPUTS, MAX_TOOL_SECONDS, CrawlLimits
from contracts.task import Task
from contracts.validation import normalize_hostname
from orchestrator.tool_runs import RunOutcome, close_next_overdue, close_queued, queue_tool_run

STAGES: Final = ("subfinder", "dnsx", "httpx", "katana")
MAX_MAPPED_NAMES = 5000
# No runner took or finished anything for this long: there is none.
RUNNER_WAIT = timedelta(minutes=10)
# A run that a pause interrupted starts again after it, but not forever.
MAX_ATTEMPTS = 3
_QUERIES_PER_NAME = 3  # A, AAAA and CNAME
_PROBES_PER_ZONE = 2
_MIN_TIMEOUT = 300
_START_SECONDS = 120
# What httpx may wait for one silent origin, as the runner tells it.
_ORIGIN_SECONDS = 60
MAX_CRAWLED_SITES = 50
MAX_SITE_PAGES = 500
CRAWL_DEPTH = 5
# Fewer sites with some depth say more than all sites with a front page each.
_MIN_SITE_PAGES = 20
_MIN_SITE_SECONDS = 60


@dataclass(slots=True)
class _Plan:
    objective: str
    inputs: list[str] = field(default_factory=list)
    skipped: int = 0
    batch_size: int = MAX_TOOL_INPUTS
    # Seconds a run may take, for each of its inputs.
    seconds_per_input: float = 0.0
    # Replaces the time that ``seconds_per_input`` would give a run.
    timeout_seconds: int | None = None
    crawl: CrawlLimits | None = None


@dataclass(frozen=True, slots=True)
class _Allowance:
    """What mapping may still use: half of what is left, so the scan gets its share."""

    requests: int
    seconds: int
    rate: int
    workers: int


def mapping_task_id(assessment_id: str, tool_id: str) -> str:
    digest = hashlib.sha256(f"{assessment_id}\n{tool_id}".encode()).hexdigest()
    return f"tsk_map_{tool_id}_{digest[:20]}"


def advance_mapping(
    unit: UnitOfWork, row: AssessmentRow, rules: EngagementRules, now: datetime
) -> bool:
    """Do one step for an active assessment. True once every stage has ended."""

    assessment_id = row.assessment.assessment_id
    for tool_id in STAGES:
        task = unit.tasks.get(mapping_task_id(assessment_id, tool_id))
        if task is None:
            _start(unit, row, rules, tool_id, now)
            return False
        if task.status not in TERMINAL_TASK_STATUSES:
            _continue(unit, row, task, tool_id, now)
            return False
    return True


def mapping_gaps(tasks: Iterable[Task], assessment_id: str) -> str | None:
    """Why mapping is incomplete, or None when it is complete or was not asked for."""

    by_id = {task.task_id: task for task in tasks}
    gaps = []
    for tool_id in STAGES:
        task = by_id.get(mapping_task_id(assessment_id, tool_id))
        if task is not None and task.status is not TaskStatus.SUCCEEDED:
            gaps.append(f"{tool_id}: {task.limitation or task.status.value}")
    return "asset mapping is incomplete: " + "; ".join(gaps) if gaps else None


def stop_mapping(unit: UnitOfWork, assessment_id: str, now: datetime) -> None:
    """The assessment ended early: leave no job or stage without an outcome."""

    reason = "the assessment was cancelled"
    close_queued(
        unit,
        assessment_id,
        RunOutcome(ToolRunStatus.CANCELLED, ErrorCode.ASSESSMENT_INTERRUPTED, reason),
        now=now,
    )
    for tool_id in STAGES:
        task = unit.tasks.get(mapping_task_id(assessment_id, tool_id))
        if task is not None and task.status not in TERMINAL_TASK_STATUSES:
            _end(unit, task, TaskStatus.CANCELLED, now, limitation=reason)


def _start(
    unit: UnitOfWork, row: AssessmentRow, rules: EngagementRules, tool_id: str, now: datetime
) -> None:
    assessment_id = row.assessment.assessment_id
    allowance = _allowance(row, rules, now)
    if tool_id == "subfinder":
        plan = _passive_plan(rules)
    elif tool_id == "dnsx":
        plan = _dns_plan(unit, assessment_id, rules, allowance, now)
    elif tool_id == "httpx":
        plan = _web_plan(unit, assessment_id, rules, allowance, now)
    else:
        plan = _crawl_plan(unit, assessment_id, rules, allowance, now)
    limitation = None
    if plan.skipped:
        limitation = (
            f"{plan.skipped} of {plan.skipped + len(plan.inputs)} inputs were not checked: "
            "the request, time or size limit of asset mapping was reached"
        )
    task = _create_task(
        unit, assessment_id, tool_id, TaskStatus.RUNNING, plan.objective, now, limitation=limitation
    )
    for start in range(0, len(plan.inputs), plan.batch_size):
        batch = plan.inputs[start : start + plan.batch_size]
        seconds = _START_SECONDS + plan.seconds_per_input * len(batch)
        queued = queue_tool_run(
            unit,
            assessment_id,
            task.task_id,
            tool_id,
            batch,
            now=now,
            timeout_seconds=plan.timeout_seconds
            or int(min(MAX_TOOL_SECONDS, max(_MIN_TIMEOUT, seconds))),
            crawl=plan.crawl,
        )
        if queued.reasons:
            # The same rules refuse every batch.
            _end(
                unit,
                task,
                TaskStatus.BLOCKED,
                now,
                error_code=_error_code(queued.reasons[0]),
                limitation="; ".join(queued.reasons),
            )
            return
    if not plan.inputs:
        _judge(unit, task, [], now)


def _continue(
    unit: UnitOfWork, row: AssessmentRow, task: Task, tool_id: str, now: datetime
) -> None:
    assessment_id = row.assessment.assessment_id
    while close_next_overdue(unit, now):
        pass
    jobs = [job for job in unit.tool_jobs.list(assessment_id) if job.task_id == task.task_id]
    if any(job.status == "QUEUED" for job in jobs) and _no_runner(unit, row, jobs, now):
        _give_up(unit, assessment_id, task, tool_id, now)
        return
    runs = {run.tool_run_id: run for run in unit.tool_runs.list(assessment_id)}
    attempts: dict[tuple[str, ...], list[ToolJobRecord]] = {}
    for job in jobs:
        attempts.setdefault(tuple(job.job.inputs), []).append(job)
    waiting = False
    final: list[ToolRun] = []
    for same in attempts.values():
        run = runs.get(same[-1].job.tool_run_id)
        if run is None:
            waiting = True
        elif run.status is ToolRunStatus.CANCELLED and len(same) < MAX_ATTEMPTS:
            last = same[-1].job
            again = queue_tool_run(
                unit,
                assessment_id,
                task.task_id,
                tool_id,
                last.inputs,
                now=now,
                timeout_seconds=last.timeout_seconds,
                crawl=last.crawl,
            )
            if again.reasons:
                final.append(run)
            else:
                waiting = True
        else:
            final.append(run)
    if not waiting:
        _judge(unit, task, final, now)


def _judge(unit: UnitOfWork, task: Task, runs: Sequence[ToolRun], now: datetime) -> None:
    gaps = [task.limitation] if task.limitation else []
    bad = [run for run in runs if run.status is not ToolRunStatus.SUCCEEDED]
    gaps += dict.fromkeys(f"{run.status.value}: {run.limitation}" for run in bad)
    if not gaps:
        _end(unit, task, TaskStatus.SUCCEEDED, now)
        return
    code = next((run.error_code for run in bad if run.error_code), None)
    if code is None:
        code = ErrorCode.WORKER_FAILURE if bad else ErrorCode.RESOURCE_LIMIT_EXCEEDED
    _end(unit, task, TaskStatus.FAILED, now, error_code=code, limitation="; ".join(gaps))


def _no_runner(
    unit: UnitOfWork, row: AssessmentRow, jobs: Sequence[ToolJobRecord], now: datetime
) -> bool:
    """True when the queue stands still, rather than being busy with other jobs."""

    if unit.tool_jobs.runner_is_busy():
        return False
    # ``updated_at`` covers a pause: runners take nothing from a paused assessment.
    since = [row.assessment.updated_at, max(job.created_at for job in jobs)]
    seen = unit.tool_jobs.runner_seen_at()
    if seen is not None:
        since.append(seen)
    return now - max(since) >= RUNNER_WAIT


def _give_up(unit: UnitOfWork, assessment_id: str, task: Task, tool_id: str, now: datetime) -> None:
    minutes = int(RUNNER_WAIT.total_seconds() // 60)
    reason = f"no tool runner took a job for {minutes} minutes"
    close_queued(
        unit,
        assessment_id,
        RunOutcome(ToolRunStatus.FAILED, ErrorCode.WORKER_FAILURE, reason),
        now=now,
    )
    _end(unit, task, TaskStatus.FAILED, now, error_code=ErrorCode.WORKER_FAILURE, limitation=reason)
    # The other stages would wait as long for nothing.
    for later in STAGES[STAGES.index(tool_id) + 1 :]:
        _create_task(
            unit,
            assessment_id,
            later,
            TaskStatus.FAILED,
            f"Not started: {later}",
            now,
            error_code=ErrorCode.WORKER_FAILURE,
            limitation="not started: no tool runner is available",
        )


def _allowance(row: AssessmentRow, rules: EngagementRules, now: datetime) -> _Allowance:
    limits = rules.constraints
    rate = max(1, min(1000, int(limits.max_requests_per_second)))
    started_at = row.started_at or row.assessment.created_at
    seconds = limits.max_total_duration_seconds - (now - started_at).total_seconds()
    left = min(float(limits.max_total_requests - row.requests_used), seconds * rate)
    return _Allowance(
        requests=max(0, int(left // 2)),
        seconds=max(0, int(seconds // 2)),
        rate=rate,
        workers=max(1, min(limits.max_concurrent_requests, 100, rate)),
    )


def _passive_plan(rules: EngagementRules) -> _Plan:
    roots = list(rules.discovery.root_domains) if rules.discovery else []
    return _Plan(
        f"Find names below {_few(roots)} in public sources",
        inputs=roots,
        # Public sources answer slowly, and at different speeds.
        seconds_per_input=float(_MIN_TIMEOUT),
        batch_size=max(1, (MAX_TOOL_SECONDS - _START_SECONDS) // _MIN_TIMEOUT),
    )


def _dns_plan(
    unit: UnitOfWork,
    assessment_id: str,
    rules: EngagementRules,
    allowance: _Allowance,
    now: datetime,
) -> _Plan:
    known = list(rules.discovery.root_domains) if rules.discovery else []
    for origin in rules.target.origins:
        try:
            known.append(normalize_hostname(urlsplit(origin).hostname or ""))
        except ValueError:
            continue  # an address or a wildcard is not a name to look up
    found = unit.assets.reported_by(assessment_id, "subfinder", AssetKind.HOSTNAME)
    # Short names first: they are the ones people know, if not all can be checked.
    found.sort(key=lambda name: (name.count("."), name))
    names = [
        name
        for name in dict.fromkeys([*known, *found])
        if not tool_input_violations(rules, "dnsx", [name], now=now)
    ]
    chosen: list[str] = []
    zones: set[str] = set()
    cost = 0
    for name in names[:MAX_MAPPED_NAMES]:
        zone = name.partition(".")[2]
        cost += _QUERIES_PER_NAME * (1 if zone in zones else 1 + _PROBES_PER_ZONE)
        if cost > allowance.requests:
            break
        zones.add(zone)
        chosen.append(name)
    # Twice the time the rate limit needs, with every name in a zone of its own.
    seconds = 2 * _QUERIES_PER_NAME * (1 + _PROBES_PER_ZONE) / allowance.rate
    return _Plan(
        f"Look up {len(chosen)} names in DNS and check for wildcards",
        inputs=chosen,
        skipped=len(names) - len(chosen),
        seconds_per_input=seconds,
        batch_size=_batch_size(seconds),
    )


def _web_plan(
    unit: UnitOfWork,
    assessment_id: str,
    rules: EngagementRules,
    allowance: _Allowance,
    now: datetime,
) -> _Plan:
    """Only origins the operator authorized. Finding a host never adds one."""

    patterns = [urlsplit(origin) for origin in rules.target.origins if "*" in origin]
    origins = [origin for origin in rules.target.origins if "*" not in origin]
    # A host that only a wildcard answers for would show the same page again.
    live = unit.assets.reported_by(
        assessment_id, "dnsx", AssetKind.HOSTNAME, state=AssetState.RESOLVED
    )
    origins += [
        f"{pattern.scheme}://{host}:{pattern.netloc.rpartition(':')[2]}"
        for host in live
        for pattern in patterns
    ]
    allowed = [
        origin
        for origin in dict.fromkeys(origins)
        if not tool_input_violations(rules, "httpx", [origin], now=now)
    ]
    chosen = allowed[: min(MAX_MAPPED_NAMES, allowance.requests)]
    seconds = max(1 / allowance.rate, _ORIGIN_SECONDS / allowance.workers)
    return _Plan(
        f"Visit {len(chosen)} authorized web origins",
        inputs=chosen,
        skipped=len(allowed) - len(chosen),
        seconds_per_input=seconds,
        batch_size=_batch_size(seconds),
    )


def _crawl_plan(
    unit: UnitOfWork,
    assessment_id: str,
    rules: EngagementRules,
    allowance: _Allowance,
    now: datetime,
) -> _Plan:
    """One run for each site that answered, so every site has limits of its own."""

    live = [
        origin
        for origin in unit.assets.reported_by(
            assessment_id, "httpx", AssetKind.WEB_ORIGIN, state=AssetState.HTTP_LIVE
        )
        if not tool_input_violations(rules, "katana", [origin], now=now)
    ]
    # What the operator named comes first, then short names.
    named = set(rules.target.origins)
    live.sort(key=lambda origin: (origin not in named, origin.count("."), origin))
    room = min(
        MAX_CRAWLED_SITES,
        allowance.requests // _MIN_SITE_PAGES,
        allowance.seconds // _MIN_SITE_SECONDS,
    )
    chosen = live[:room]
    if not chosen:
        return _Plan("Crawl no web origin", skipped=len(live))
    pages = min(MAX_SITE_PAGES, allowance.requests // len(chosen))
    # Twice the time the rate limit needs, but never the time kept for the scan.
    seconds = min(_START_SECONDS + 2 * pages // allowance.rate, allowance.seconds // len(chosen))
    return _Plan(
        f"Crawl {len(chosen)} live web origins, up to {pages} pages each",
        inputs=chosen,
        skipped=len(live) - len(chosen),
        batch_size=1,
        timeout_seconds=min(MAX_TOOL_SECONDS, seconds),
        crawl=CrawlLimits(
            allowed_paths=list(rules.target.allowed_paths),
            excluded_paths=list(rules.target.excluded_paths),
            max_depth=CRAWL_DEPTH,
            max_pages=pages,
        ),
    )


def _batch_size(seconds_per_input: float) -> int:
    fits = int((MAX_TOOL_SECONDS - _START_SECONDS) / seconds_per_input)
    return max(1, min(MAX_TOOL_INPUTS, fits))


def _few(names: Sequence[str]) -> str:
    shown = ", ".join(names[:3])
    return f"{shown} and {len(names) - 3} more" if len(names) > 3 else shown


def _create_task(
    unit: UnitOfWork,
    assessment_id: str,
    tool_id: str,
    status: TaskStatus,
    objective: str,
    now: datetime,
    *,
    error_code: ErrorCode | None = None,
    limitation: str | None = None,
) -> Task:
    task = Task(
        task_id=mapping_task_id(assessment_id, tool_id),
        assessment_id=assessment_id,
        status=status,
        objective=objective[:2000],
        auth_profile_id="anonymous",
        risk_level=RiskLevel.PASSIVE if tool_id == "subfinder" else RiskLevel.LOW,
        max_runtime_seconds=MAX_TOOL_SECONDS,
        expected_evidence=[EvidenceType.TOOL_OUTPUT],
        error_code=error_code,
        limitation=limitation,
        created_at=now,
        updated_at=now,
    )
    unit.tasks.create(task)
    _announce(unit, task, "NONE", status, now, limitation)
    return task


def _end(
    unit: UnitOfWork,
    task: Task,
    status: TaskStatus,
    now: datetime,
    *,
    error_code: ErrorCode | None = None,
    limitation: str | None = None,
) -> None:
    limitation = limitation[:1000] if limitation else None
    unit.tasks.update_status(task.task_id, status, error_code=error_code, limitation=limitation)
    _announce(unit, task, task.status.value, status, now, limitation)


def _announce(
    unit: UnitOfWork,
    task: Task,
    before: str,
    after: TaskStatus,
    now: datetime,
    limitation: str | None,
) -> None:
    payload = {
        "task_id": task.task_id,
        "from": before,
        "to": after.value,
        "limitation": limitation,
    }
    unit.audit.append(
        event_type="TASK_STATUS_CHANGED",
        actor="runner",
        action="task_status_changed",
        timestamp=now,
        assessment_id=task.assessment_id,
        payload=payload,
    )
    unit.outbox.append(
        assessment_id=task.assessment_id,
        event_type="TASK_STATUS_CHANGED",
        payload=payload,
        created_at=now,
    )


def _error_code(reason: str) -> ErrorCode:
    try:
        return ErrorCode(reason.partition(":")[0])
    except ValueError:
        return ErrorCode.UNAUTHORIZED_ACTION
