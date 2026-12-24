"""Repositories for attack-surface mapping (ADR 015).

Tool runs and observations are append-only facts; replaying the same record is
a no-op and replaying a different one under the same id is an error. Assets and
relationships hold current state, merged so that a late or uninformative report
never erases something better known.

Every upsert locks its row until the transaction ends, and the shared id order of
``upsert_many`` avoids deadlocks. A writer with many assets or relationships must
therefore pass them in one call.
"""

from __future__ import annotations

import builtins
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from sqlalchemy import ColumnElement, Select, case, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import InstrumentedAttribute, Session

from aihacker_database import models
from contracts.asm import Asset, AssetObservation, AssetRelationship, ToolRun, WebEndpoint
from contracts.base import ContractModel
from contracts.enums import (
    AssetKind,
    AssetState,
    EndpointSource,
    ErrorCode,
    RelationshipBasis,
    RelationshipType,
    ScopeStatus,
    ToolCapability,
    ToolRunStatus,
)
from contracts.runner import ToolJob

# Below PostgreSQL's limit of 65535 parameters per statement.
_BATCH = 1000
_BASIS_STRENGTH = {
    RelationshipBasis.HYPOTHESIS: 0,
    RelationshipBasis.INFERRED: 1,
    RelationshipBasis.DERIVED: 2,
    RelationshipBasis.OBSERVED: 3,
}


def _columns(contract: ContractModel, *exclude: str) -> dict[str, Any]:
    """Contract fields as column values, with enums reduced to plain strings."""

    values = contract.model_dump(mode="python", exclude={"schema_version", *exclude})
    return {
        key: value.value if isinstance(value, StrEnum) else value for key, value in values.items()
    }


@dataclass(frozen=True, slots=True)
class ToolGrantRecord:
    """Permission for one tool run to use the gateway."""

    grant_id: str
    engagement_id: str
    assessment_id: str
    task_id: str
    tool_id: str
    capability: ToolCapability
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None


@dataclass(frozen=True, slots=True)
class ToolJobRecord:
    """A queued, claimed or finished job with the ids its ``ToolRun`` needs."""

    job: ToolJob
    engagement_id: str
    assessment_id: str
    task_id: str
    status: str
    created_at: datetime
    claimed_at: datetime | None
    grant_id: str | None
    policy_decision_id: str | None


class RecordConflict(RuntimeError):
    """Raised when an append-only id is reused for different content."""


def _tool_run_contract(row: models.ToolRun) -> ToolRun:
    return ToolRun(
        tool_run_id=row.tool_run_id,
        engagement_id=row.engagement_id,
        assessment_id=row.assessment_id,
        task_id=row.task_id,
        policy_decision_id=row.policy_decision_id,
        tool_id=row.tool_id,
        tool_version=row.tool_version,
        image_digest=row.image_digest,
        options=dict(row.options),
        status=ToolRunStatus(row.status),
        started_at=row.started_at,
        finished_at=row.finished_at,
        exit_code=row.exit_code,
        output_ref=row.output_ref,
        output_sha256=row.output_sha256,
        records_parsed=row.records_parsed,
        records_rejected=row.records_rejected,
        output_truncated=row.output_truncated,
        error_code=ErrorCode(row.error_code) if row.error_code else None,
        limitation=row.limitation,
    )


def _asset_contract(row: models.Asset) -> Asset:
    return Asset(
        asset_id=row.asset_id,
        engagement_id=row.engagement_id,
        kind=AssetKind(row.kind),
        canonical_key=row.canonical_key,
        state=AssetState(row.state),
        scope_status=ScopeStatus(row.scope_status),
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
    )


def _observation_contract(row: models.AssetObservation) -> AssetObservation:
    return AssetObservation(
        observation_id=row.observation_id,
        engagement_id=row.engagement_id,
        asset_id=row.asset_id,
        tool_run_id=row.tool_run_id,
        source=row.source,
        observed_at=row.observed_at,
        raw_value=row.raw_value,
        attributes=dict(row.attributes),
        confidence=row.confidence,
    )


class ToolGrantRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, grant: ToolGrantRecord, *, token_sha256: str) -> None:
        self._session.add(
            models.ToolGrant(
                grant_id=grant.grant_id,
                token_sha256=token_sha256,
                engagement_id=grant.engagement_id,
                assessment_id=grant.assessment_id,
                task_id=grant.task_id,
                tool_id=grant.tool_id,
                capability=grant.capability.value,
                created_at=grant.created_at,
                expires_at=grant.expires_at,
            )
        )
        self._session.flush()

    def find(self, token_sha256: str) -> ToolGrantRecord | None:
        row = self._session.scalar(
            select(models.ToolGrant).where(models.ToolGrant.token_sha256 == token_sha256)
        )
        if row is None:
            return None
        return ToolGrantRecord(
            grant_id=row.grant_id,
            engagement_id=row.engagement_id,
            assessment_id=row.assessment_id,
            task_id=row.task_id,
            tool_id=row.tool_id,
            capability=ToolCapability(row.capability),
            created_at=row.created_at,
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
        )

    def revoke(self, grant_id: str, *, now: datetime) -> None:
        self._session.execute(
            update(models.ToolGrant)
            .where(models.ToolGrant.grant_id == grant_id, models.ToolGrant.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    def reserve_rate(self, assessment_id: str, *, rate: float, max_wait: float) -> float | None:
        """Reserve the next request slot and return how long to wait for it.

        The token bucket may go negative; the debt is the queue. ``None`` means
        the queue is longer than ``max_wait`` and nothing was reserved.
        """

        savepoint = self._session.begin_nested()
        tokens = float(
            self._session.execute(
                text(
                    """
                    INSERT INTO proxy_rate_tokens AS bucket (bucket_key, tokens, updated_at)
                    VALUES (
                        :key,
                        CAST(:capacity AS double precision) - 1,
                        clock_timestamp()
                    )
                    ON CONFLICT (bucket_key) DO UPDATE SET
                        tokens = LEAST(
                            CAST(:capacity AS double precision),
                            bucket.tokens + GREATEST(0, EXTRACT(EPOCH FROM
                                clock_timestamp() - bucket.updated_at))
                                * CAST(:rate AS double precision)
                        ) - 1,
                        updated_at = clock_timestamp()
                    RETURNING tokens
                    """
                ),
                {"key": f"gateway:{assessment_id}", "capacity": max(1.0, rate), "rate": rate},
            ).scalar_one()
        )
        wait = max(0.0, -tokens) / rate
        if wait > max_wait:
            savepoint.rollback()
            return None
        savepoint.commit()
        return wait


class ToolJobRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(
        self,
        job: ToolJob,
        *,
        engagement_id: str,
        assessment_id: str,
        task_id: str,
        policy_decision_id: str,
        now: datetime,
    ) -> None:
        self._session.add(
            models.ToolJob(
                tool_run_id=job.tool_run_id,
                engagement_id=engagement_id,
                assessment_id=assessment_id,
                task_id=task_id,
                job=job.model_dump(mode="json"),
                status="QUEUED",
                created_at=now,
                policy_decision_id=policy_decision_id,
            )
        )
        self._session.flush()

    def next_queued(self) -> ToolJobRecord | None:
        """Lock the oldest queued job; another runner skips it and takes the next.

        A job of a paused assessment waits for the operator.
        """

        paused = select(models.Assessment.assessment_id).where(models.Assessment.paused)
        return self._one(
            select(models.ToolJob)
            .where(models.ToolJob.status == "QUEUED", models.ToolJob.assessment_id.not_in(paused))
            .order_by(models.ToolJob.created_at, models.ToolJob.tool_run_id)
        )

    def list(self, assessment_id: str) -> builtins.list[ToolJobRecord]:
        rows = self._session.scalars(
            select(models.ToolJob)
            .where(models.ToolJob.assessment_id == assessment_id)
            .order_by(models.ToolJob.created_at, models.ToolJob.tool_run_id)
        )
        return [_tool_job_record(row) for row in rows]

    def lock_queued(self, assessment_id: str) -> builtins.list[ToolJobRecord]:
        """Lock the jobs of one assessment that no runner has taken yet."""

        rows = self._session.scalars(
            select(models.ToolJob)
            .where(models.ToolJob.assessment_id == assessment_id, models.ToolJob.status == "QUEUED")
            .order_by(models.ToolJob.created_at, models.ToolJob.tool_run_id)
            .with_for_update(skip_locked=True)
        )
        return [_tool_job_record(row) for row in rows]

    def runner_seen_at(self) -> datetime | None:
        """When a runner last took or ended any job. None: never, as far as we know."""

        taken = self._session.scalar(select(func.max(models.ToolJob.claimed_at)))
        ended = self._session.scalar(
            select(func.max(models.ToolRun.finished_at))
            .join(models.ToolJob, models.ToolJob.tool_run_id == models.ToolRun.tool_run_id)
            .where(models.ToolJob.claimed_at.is_not(None))
        )
        return max((moment for moment in (taken, ended) if moment is not None), default=None)

    def record_poll(self, now: datetime) -> None:
        """Remember that a runner asked for work. Written at most every ten seconds.

        Plain parameterised SQL instead of SQLAlchemy's PostgreSQL upsert
        construct: the dialect renders every bound parameter with an explicit
        ``::`` cast (``$1::INTEGER``), which some driver/PostgreSQL combinations
        reject as a syntax error. Plain parameters let PostgreSQL infer types
        from the column context.
        """

        self._session.execute(
            text(
                "INSERT INTO tool_runner_heartbeat (id, seen_at) VALUES (:id, :now) "
                "ON CONFLICT (id) DO UPDATE SET seen_at = :now "
                "WHERE tool_runner_heartbeat.seen_at < :now - interval '10 seconds'"
            ),
            {"id": 1, "now": now},
        )

    def runner_is_online(self, now: datetime) -> bool:
        """True while a runner works, or asked for work within two minutes.

        Docker may wait up to a minute before it starts a runner again. This is a
        hint for people; whether mapping gives up depends on jobs taken.
        """

        polled = self._session.scalar(select(models.ToolRunnerHeartbeat.seen_at))
        recent = polled is not None and now - polled <= timedelta(minutes=2)
        return recent or self.runner_is_busy()

    def runner_is_busy(self) -> bool:
        return (
            self._session.scalar(
                select(models.ToolJob.tool_run_id)
                .where(models.ToolJob.status == "CLAIMED")
                .limit(1)
            )
            is not None
        )

    def next_overdue(self, now: datetime) -> ToolJobRecord | None:
        """Lock a claimed job whose runner should have reported by now."""

        return self._one(
            select(models.ToolJob)
            .where(models.ToolJob.status == "CLAIMED", models.ToolJob.deadline_at <= now)
            .order_by(models.ToolJob.deadline_at)
        )

    def claimed_by(self, grant_id: str) -> ToolJobRecord | None:
        """Lock the job this grant was issued for, whatever its status."""

        row = self._session.scalar(
            select(models.ToolJob).where(models.ToolJob.grant_id == grant_id).with_for_update()
        )
        return None if row is None else _tool_job_record(row)

    def claim(
        self,
        tool_run_id: str,
        *,
        grant_id: str,
        policy_decision_id: str,
        now: datetime,
        deadline: datetime,
    ) -> None:
        row = self._session.get_one(models.ToolJob, tool_run_id)
        row.status = "CLAIMED"
        row.grant_id = grant_id
        row.policy_decision_id = policy_decision_id
        row.claimed_at = now
        row.deadline_at = deadline
        self._session.flush()

    def finish(self, tool_run_id: str) -> None:
        self._session.get_one(models.ToolJob, tool_run_id).status = "FINISHED"
        self._session.flush()

    def _one(self, statement: Select[models.ToolJob]) -> ToolJobRecord | None:
        row = self._session.scalar(statement.limit(1).with_for_update(skip_locked=True))
        return None if row is None else _tool_job_record(row)


def _tool_job_record(row: models.ToolJob) -> ToolJobRecord:
    return ToolJobRecord(
        job=ToolJob.model_validate(row.job),
        engagement_id=row.engagement_id,
        assessment_id=row.assessment_id,
        task_id=row.task_id,
        status=row.status,
        created_at=row.created_at,
        claimed_at=row.claimed_at,
        grant_id=row.grant_id,
        policy_decision_id=row.policy_decision_id,
    )


class ToolRunRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def record(self, run: ToolRun) -> ToolRun:
        self._session.execute(
            insert(models.ToolRun)
            .values(**_columns(run))
            .on_conflict_do_nothing(index_elements=[models.ToolRun.tool_run_id])
        )
        row = self._session.get_one(models.ToolRun, run.tool_run_id)
        stored = _tool_run_contract(row)
        if stored != run:
            raise RecordConflict(f"tool run {run.tool_run_id!r} already has different content")
        return stored

    def get(self, engagement_id: str, tool_run_id: str) -> ToolRun | None:
        row = self._session.get(models.ToolRun, tool_run_id)
        if row is None or row.engagement_id != engagement_id:
            return None
        return _tool_run_contract(row)

    def list(self, assessment_id: str) -> builtins.list[ToolRun]:
        rows = self._session.scalars(
            select(models.ToolRun)
            .where(models.ToolRun.assessment_id == assessment_id)
            .order_by(models.ToolRun.started_at, models.ToolRun.tool_run_id)
        )
        return [_tool_run_contract(row) for row in rows]


class AssetRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(self, asset: Asset) -> Asset:
        """Create the asset or merge a new sighting into it."""

        self.upsert_many([asset])
        row = self._session.get_one(models.Asset, asset.asset_id, populate_existing=True)
        return _asset_contract(row)

    def upsert_many(self, assets: Iterable[Asset]) -> None:
        """Create assets or merge new sightings into them, in id order.

        ``CANDIDATE`` and ``UNKNOWN`` mean "this report does not say", so they
        never replace a known value. State and scope each remember when they were
        last reported, and a report older than that does not replace them.
        """

        table = models.Asset
        for batch in _batches({asset.asset_id: asset for asset in assets}):
            statement = insert(table).values(
                [
                    {
                        **_columns(asset),
                        "state_observed_at": None
                        if asset.state is AssetState.CANDIDATE
                        else asset.last_seen_at,
                        "scope_checked_at": None
                        if asset.scope_status is ScopeStatus.UNKNOWN
                        else asset.last_seen_at,
                    }
                    for asset in batch
                ]
            )
            new = statement.excluded
            # A null time in the new report means "does not say" and compares as false.
            state_wins = new.state_observed_at >= func.coalesce(
                table.state_observed_at, new.state_observed_at
            )
            scope_wins = new.scope_checked_at >= func.coalesce(
                table.scope_checked_at, new.scope_checked_at
            )
            self._session.execute(
                statement.on_conflict_do_update(
                    index_elements=[table.asset_id],
                    set_={
                        "first_seen_at": func.least(table.first_seen_at, new.first_seen_at),
                        "last_seen_at": func.greatest(table.last_seen_at, new.last_seen_at),
                        "state": case((state_wins, new.state), else_=table.state),
                        "state_observed_at": case(
                            (state_wins, new.state_observed_at), else_=table.state_observed_at
                        ),
                        "scope_status": case(
                            (scope_wins, new.scope_status), else_=table.scope_status
                        ),
                        "scope_checked_at": case(
                            (scope_wins, new.scope_checked_at), else_=table.scope_checked_at
                        ),
                    },
                )
            )

    def get(self, engagement_id: str, asset_id: str) -> Asset | None:
        row = self._session.get(models.Asset, asset_id)
        if row is None or row.engagement_id != engagement_id:
            return None
        return _asset_contract(row)

    def list(
        self,
        engagement_id: str,
        *,
        kind: AssetKind | None = None,
        scope_status: ScopeStatus | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> builtins.list[Asset]:
        rows = self._session.scalars(
            select(models.Asset)
            .where(*_asset_filters(engagement_id, kind, scope_status))
            .order_by(models.Asset.kind, models.Asset.canonical_key, models.Asset.asset_id)
            .limit(limit)
            .offset(offset)
        )
        return [_asset_contract(row) for row in rows]

    def reported_by(
        self,
        assessment_id: str,
        tool_id: str,
        kind: AssetKind,
        *,
        state: AssetState | None = None,
    ) -> builtins.list[str]:
        """In-scope assets that this assessment's runs of one tool reported."""

        statement = (
            select(models.Asset.canonical_key)
            .join(
                models.AssetObservation, models.AssetObservation.asset_id == models.Asset.asset_id
            )
            .join(models.ToolRun, models.ToolRun.tool_run_id == models.AssetObservation.tool_run_id)
            .where(
                models.ToolRun.assessment_id == assessment_id,
                models.ToolRun.tool_id == tool_id,
                models.Asset.kind == kind.value,
                models.Asset.scope_status == ScopeStatus.IN_SCOPE.value,
            )
            .distinct()
            .order_by(models.Asset.canonical_key)
        )
        if state is not None:
            statement = statement.where(models.Asset.state == state.value)
        return builtins.list(self._session.scalars(statement))

    def summary(
        self, engagement_id: str
    ) -> builtins.list[tuple[AssetKind, AssetState, ScopeStatus, int]]:
        columns = (models.Asset.kind, models.Asset.state, models.Asset.scope_status)
        rows = self._session.execute(
            select(*columns, func.count())
            .where(models.Asset.engagement_id == engagement_id)
            .group_by(*columns)
            .order_by(*columns)
        )
        return [
            (AssetKind(kind), AssetState(state), ScopeStatus(scope), int(count))
            for kind, state, scope, count in rows
        ]

    def count(
        self,
        engagement_id: str,
        *,
        kind: AssetKind | None = None,
        scope_status: ScopeStatus | None = None,
    ) -> int:
        statement = (
            select(func.count())
            .select_from(models.Asset)
            .where(*_asset_filters(engagement_id, kind, scope_status))
        )
        return int(self._session.scalar(statement) or 0)


def _strength(
    basis: ColumnElement[str] | InstrumentedAttribute[str],
) -> ColumnElement[int]:
    return case({key.value: value for key, value in _BASIS_STRENGTH.items()}, value=basis)


def _batches[T](items: dict[str, T]) -> Iterator[builtins.list[T]]:
    """Split into statements, in id order so that writers cannot deadlock."""

    ordered = [items[key] for key in sorted(items)]
    for start in range(0, len(ordered), _BATCH):
        yield ordered[start : start + _BATCH]


def _asset_filters(
    engagement_id: str, kind: AssetKind | None, scope_status: ScopeStatus | None
) -> builtins.list[ColumnElement[bool]]:
    filters = [models.Asset.engagement_id == engagement_id]
    if kind is not None:
        filters.append(models.Asset.kind == kind.value)
    if scope_status is not None:
        filters.append(models.Asset.scope_status == scope_status.value)
    return filters


class AssetObservationRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def record(self, observation: AssetObservation) -> AssetObservation:
        """Append one observation. Its tool run must have stored, hashed output."""

        self._require_output(observation.tool_run_id)
        # A missing or foreign-engagement run is rejected by the foreign key.
        self._session.execute(
            insert(models.AssetObservation)
            .values(**_columns(observation))
            .on_conflict_do_nothing(index_elements=[models.AssetObservation.observation_id])
        )
        row = self._session.get_one(models.AssetObservation, observation.observation_id)
        stored = _observation_contract(row)
        if stored != observation:
            raise RecordConflict(
                f"observation {observation.observation_id!r} already has different content"
            )
        return stored

    def record_many(self, observations: Iterable[AssetObservation]) -> None:
        """``record`` for all observations of a run, in a few statements."""

        for batch in _batches({item.observation_id: item for item in observations}):
            for tool_run_id in {item.tool_run_id for item in batch}:
                self._require_output(tool_run_id)
            inserted = set(
                self._session.scalars(
                    insert(models.AssetObservation)
                    .values([_columns(item) for item in batch])
                    .on_conflict_do_nothing(index_elements=[models.AssetObservation.observation_id])
                    .returning(models.AssetObservation.observation_id)
                )
            )
            for item in batch:
                if item.observation_id not in inserted:
                    # Already there: ``record`` checks that the stored one is the same.
                    self.record(item)

    def _require_output(self, tool_run_id: str) -> None:
        run = self._session.get(models.ToolRun, tool_run_id)
        if run is not None and run.output_ref is None:
            raise ValueError(f"tool run {tool_run_id!r} stored no output to observe from")

    def list(
        self, engagement_id: str, asset_id: str, *, limit: int = 100, offset: int = 0
    ) -> builtins.list[AssetObservation]:
        """Return one asset's history, newest first."""

        rows = self._session.scalars(
            select(models.AssetObservation)
            .where(
                models.AssetObservation.engagement_id == engagement_id,
                models.AssetObservation.asset_id == asset_id,
            )
            .order_by(
                models.AssetObservation.observed_at.desc(),
                models.AssetObservation.observation_id,
            )
            .limit(limit)
            .offset(offset)
        )
        return [_observation_contract(row) for row in rows]

    def technologies(self, assessment_id: str) -> builtins.list[tuple[str, str | None, str]]:
        """Name, version and origin of everything the runs of one assessment recognised."""

        observation = models.AssetObservation
        version = observation.attributes["version"].astext
        origin = observation.attributes["origin"].astext
        rows = self._session.execute(
            select(models.Asset.canonical_key, version, origin)
            .join(observation, observation.asset_id == models.Asset.asset_id)
            .join(models.ToolRun, models.ToolRun.tool_run_id == observation.tool_run_id)
            .where(
                models.ToolRun.assessment_id == assessment_id,
                models.Asset.kind == AssetKind.TECHNOLOGY.value,
                origin.is_not(None),
            )
            .distinct()
            .order_by(models.Asset.canonical_key, version, origin)
        )
        return [(name, found, where) for name, found, where in rows]


def _endpoint_contract(row: models.WebEndpoint) -> WebEndpoint:
    return WebEndpoint(
        endpoint_id=row.endpoint_id,
        engagement_id=row.engagement_id,
        assessment_id=row.assessment_id,
        asset_id=row.asset_id,
        tool_run_id=row.tool_run_id,
        line=row.line,
        origin=row.origin,
        method=row.method,
        path=row.path,
        source=EndpointSource(row.source),
        linked_from=row.linked_from,
        parameters=sorted(row.parameters),
        status_code=row.status_code,
        scope_status=ScopeStatus(row.scope_status),
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
    )


class WebEndpointRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert_many(self, endpoints: Iterable[WebEndpoint]) -> None:
        """Create endpoints, or replace what an earlier run of the crawl reported.

        A run that saw less, because it was cut short, removes no answer and no
        parameter that another run saw.
        """

        table = models.WebEndpoint
        for batch in _batches({item.endpoint_id: item for item in endpoints}):
            statement = insert(table).values([_columns(item) for item in batch])
            new = statement.excluded
            names = func.jsonb_array_elements(table.parameters.op("||")(new.parameters))
            merged = select(
                func.jsonb_agg(names.column_valued("name").distinct())
            ).scalar_subquery()
            self._session.execute(
                statement.on_conflict_do_update(
                    index_elements=[table.endpoint_id],
                    set_={
                        "tool_run_id": new.tool_run_id,
                        "line": new.line,
                        "source": new.source,
                        "linked_from": new.linked_from,
                        "parameters": func.coalesce(merged, new.parameters),
                        "status_code": func.coalesce(new.status_code, table.status_code),
                        "scope_status": new.scope_status,
                        "first_seen_at": func.least(table.first_seen_at, new.first_seen_at),
                        "last_seen_at": func.greatest(table.last_seen_at, new.last_seen_at),
                    },
                )
            )

    def list(
        self, assessment_id: str, *, limit: int = 100, offset: int = 0
    ) -> builtins.list[WebEndpoint]:
        table = models.WebEndpoint
        rows = self._session.scalars(
            select(table)
            .where(table.assessment_id == assessment_id)
            .order_by(table.origin, table.path, table.method, table.endpoint_id)
            .limit(limit)
            .offset(offset)
        )
        return [_endpoint_contract(row) for row in rows]

    def count(self, assessment_id: str) -> int:
        statement = (
            select(func.count())
            .select_from(models.WebEndpoint)
            .where(models.WebEndpoint.assessment_id == assessment_id)
        )
        return int(self._session.scalar(statement) or 0)


class AssetRelationshipRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert(self, relationship: AssetRelationship) -> AssetRelationship:
        """Create the relationship or merge a new report into it."""

        self.upsert_many([relationship])
        row = self._session.get_one(
            models.AssetRelationship, relationship.relationship_id, populate_existing=True
        )
        return self._contracts([row])[0]

    def upsert_many(self, relationships: Iterable[AssetRelationship]) -> None:
        """Create relationships or merge new reports into them, in id order.

        A stronger basis replaces a weaker one. A weaker report changes nothing,
        so a guess can never refresh or relabel an observed fact.
        """

        table = models.AssetRelationship
        link = models.AssetRelationshipObservation
        for batch in _batches({item.relationship_id: item for item in relationships}):
            statement = insert(table).values([_columns(item, "observation_refs") for item in batch])
            new = statement.excluded
            stronger = _strength(new.basis) > _strength(table.basis)
            accepted = set(
                self._session.scalars(
                    statement.on_conflict_do_update(
                        index_elements=[table.relationship_id],
                        set_={
                            "basis": new.basis,
                            "confidence": case(
                                (
                                    or_(stronger, new.last_seen_at >= table.last_seen_at),
                                    new.confidence,
                                ),
                                else_=table.confidence,
                            ),
                            "first_seen_at": case(
                                (stronger, new.first_seen_at),
                                else_=func.least(table.first_seen_at, new.first_seen_at),
                            ),
                            "last_seen_at": case(
                                (stronger, new.last_seen_at),
                                else_=func.greatest(table.last_seen_at, new.last_seen_at),
                            ),
                        },
                        where=_strength(new.basis) >= _strength(table.basis),
                    ).returning(table.relationship_id)
                )
            )
            references = [
                {
                    "relationship_id": item.relationship_id,
                    "observation_id": reference,
                    "engagement_id": item.engagement_id,
                }
                for item in batch
                if item.relationship_id in accepted
                for reference in sorted(set(item.observation_refs))
            ]
            for start in range(0, len(references), _BATCH):
                self._session.execute(
                    insert(link).values(references[start : start + _BATCH]).on_conflict_do_nothing()
                )

    def list(
        self,
        engagement_id: str,
        *,
        asset_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> builtins.list[AssetRelationship]:
        """Return relationships, optionally only those touching one asset."""

        table = models.AssetRelationship
        statement = select(table).where(table.engagement_id == engagement_id)
        if asset_id is not None:
            statement = statement.where(
                (table.from_asset_id == asset_id) | (table.to_asset_id == asset_id)
            )
        rows = self._session.scalars(
            statement.order_by(table.relationship_id).limit(limit).offset(offset)
        ).all()
        return self._contracts(rows)

    def _contracts(
        self, rows: Iterable[models.AssetRelationship]
    ) -> builtins.list[AssetRelationship]:
        rows = builtins.list(rows)
        link = models.AssetRelationshipObservation
        references: dict[str, builtins.list[str]] = {row.relationship_id: [] for row in rows}
        for relationship_id, observation_id in self._session.execute(
            select(link.relationship_id, link.observation_id)
            .where(link.relationship_id.in_(references))
            .order_by(link.observation_id)
        ):
            references[relationship_id].append(observation_id)
        return [
            AssetRelationship(
                relationship_id=row.relationship_id,
                engagement_id=row.engagement_id,
                type=RelationshipType(row.type),
                from_asset_id=row.from_asset_id,
                to_asset_id=row.to_asset_id,
                basis=RelationshipBasis(row.basis),
                confidence=row.confidence,
                observation_refs=references[row.relationship_id],
                first_seen_at=row.first_seen_at,
                last_seen_at=row.last_seen_at,
            )
            for row in rows
        ]
