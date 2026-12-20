"""Attack-surface tables and repositories against real PostgreSQL (ADR 015)."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from aihacker_database import (
    Base,
    RecordConflict,
    UnitOfWork,
    UnitOfWorkFactory,
    make_session_factory,
)
from contracts.asm import (
    Asset,
    AssetObservation,
    AssetRelationship,
    ToolRun,
    asset_id_for,
    relationship_id_for,
)
from contracts.enums import (
    AssetKind,
    AssetState,
    ErrorCode,
    RelationshipBasis,
    RelationshipType,
    ScopeStatus,
    ToolRunStatus,
)
from tests.integration.migration_helpers import alembic_config, run_migrations

pytestmark = pytest.mark.integration

T0 = datetime(2026, 12, 20, 12, 0, 0, 123456, tzinfo=UTC)
ASM_TABLES = {
    "assets",
    "tool_runs",
    "asset_observations",
    "asset_relationships",
    "asset_relationship_observations",
}


def _at(minutes: int) -> datetime:
    return T0 + timedelta(minutes=minutes)


def _seed(engine: Engine, number: int) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO assessments (assessment_id, name, state, engagement_id) "
                "VALUES (:a, 'asm', 'RUNNING', :e)"
            ),
            {"a": f"asmt_{number}", "e": f"eng_{number}"},
        )
        connection.execute(
            text(
                "INSERT INTO tasks (task_id, assessment_id, status, objective, auth_profile_id, "
                "risk_level, dependencies, max_iterations, max_runtime_seconds, expected_evidence) "
                "VALUES (:t, :a, 'QUEUED', 'asm', 'anonymous', 'LOW', '[]', 8, 300, '[]')"
            ),
            {"t": f"task_{number}", "a": f"asmt_{number}"},
        )


@pytest.fixture
def factory(migrated_engine: Engine) -> UnitOfWorkFactory:
    _seed(migrated_engine, 1)
    _seed(migrated_engine, 2)
    return UnitOfWorkFactory(make_session_factory(migrated_engine))


def _asset(
    value: str = "app.example.test",
    *,
    kind: AssetKind = AssetKind.HOSTNAME,
    engagement: str = "eng_1",
    state: AssetState = AssetState.CANDIDATE,
    scope: ScopeStatus = ScopeStatus.UNKNOWN,
    seen: datetime = T0,
) -> Asset:
    return Asset(
        asset_id=asset_id_for(engagement, kind, value),
        engagement_id=engagement,
        kind=kind,
        canonical_key=value,
        state=state,
        scope_status=scope,
        first_seen_at=seen,
        last_seen_at=seen,
    )


def _run(run_id: str = "trun_1", **changes: object) -> ToolRun:
    values: dict[str, object] = {
        "tool_run_id": run_id,
        "engagement_id": "eng_1",
        "assessment_id": "asmt_1",
        "task_id": "task_1",
        "policy_decision_id": "dec_1",
        "tool_id": "dnsx",
        "tool_version": "1.2.2",
        "image_digest": "sha256:" + "a" * 64,
        "options": {"record_type": "a", "rate_limit": 10, "retry": True},
        "status": ToolRunStatus.SUCCEEDED,
        "started_at": T0,
        "finished_at": _at(1),
        "exit_code": 0,
        "output_ref": "object://tool-runs/out.jsonl",
        "output_sha256": "b" * 64,
        "records_parsed": 1,
    }
    return ToolRun.model_validate(values | changes)


def _observation(observation_id: str = "obs_1", **changes: object) -> AssetObservation:
    values: dict[str, object] = {
        "observation_id": observation_id,
        "engagement_id": "eng_1",
        "asset_id": _asset().asset_id,
        "tool_run_id": "trun_1",
        "source": "dnsx",
        "observed_at": T0,
        "raw_value": "App.Example.Test.",
        "attributes": {"a": ["203.0.113.10"], "ttl": 300, "nested": {"x": None}},
        "confidence": 0.95,
    }
    return AssetObservation.model_validate(values | changes)


def _relationship(
    *,
    basis: RelationshipBasis = RelationshipBasis.OBSERVED,
    refs: list[str] | None = None,
    confidence: float = 0.9,
    seen: datetime = T0,
    engagement: str = "eng_1",
) -> AssetRelationship:
    source = _asset().asset_id
    target = _asset("203.0.113.10", kind=AssetKind.IP_ADDRESS).asset_id
    return AssetRelationship(
        relationship_id=relationship_id_for(
            engagement, RelationshipType.RESOLVES_TO, source, target
        ),
        engagement_id=engagement,
        type=RelationshipType.RESOLVES_TO,
        from_asset_id=source,
        to_asset_id=target,
        basis=basis,
        confidence=confidence,
        observation_refs=["obs_1"] if refs is None else refs,
        first_seen_at=seen,
        last_seen_at=seen,
    )


def _populate(unit: UnitOfWork) -> None:
    unit.assets.upsert(_asset())
    unit.assets.upsert(_asset("203.0.113.10", kind=AssetKind.IP_ADDRESS))
    unit.tool_runs.record(_run())
    unit.asset_observations.record(_observation())
    unit.asset_relationships.upsert(_relationship())


def test_records_round_trip_through_a_new_transaction(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        _populate(unit)
    with factory() as unit:
        assert unit.assets.get("eng_1", _asset().asset_id) == _asset()
        assert unit.tool_runs.get("eng_1", "trun_1") == _run()
        assert unit.tool_runs.list("asmt_1") == [_run()]
        assert unit.asset_observations.list("eng_1", _asset().asset_id) == [_observation()]
        assert unit.asset_relationships.list("eng_1") == [_relationship()]
        assert unit.asset_relationships.list("eng_1", asset_id=_asset().asset_id) == [
            _relationship()
        ]
        assert unit.asset_relationships.list("eng_1", asset_id="ast_other") == []


def test_replaying_a_run_creates_no_duplicates(factory: UnitOfWorkFactory) -> None:
    for _ in range(2):
        with factory() as unit:
            _populate(unit)
    with factory() as unit:
        assert unit.assets.count("eng_1") == 2
        assert len(unit.tool_runs.list("asmt_1")) == 1
        assert len(unit.asset_observations.list("eng_1", _asset().asset_id)) == 1
        assert unit.asset_relationships.list("eng_1") == [_relationship()]


def test_reusing_an_append_only_id_for_other_content_is_an_error(
    factory: UnitOfWorkFactory,
) -> None:
    with factory() as unit:
        _populate(unit)
    with pytest.raises(RecordConflict), factory() as unit:
        unit.tool_runs.record(_run(tool_version="9.9.9"))
    with pytest.raises(RecordConflict), factory() as unit:
        unit.asset_observations.record(_observation(raw_value="changed"))


def test_assets_filter_and_paginate(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        unit.assets.upsert(_asset("b.example.test", scope=ScopeStatus.IN_SCOPE))
        unit.assets.upsert(_asset("a.example.test", scope=ScopeStatus.OUT_OF_SCOPE))
        unit.assets.upsert(_asset("nginx", kind=AssetKind.TECHNOLOGY))
        hosts = unit.assets.list("eng_1", kind=AssetKind.HOSTNAME)
        assert [asset.canonical_key for asset in hosts] == ["a.example.test", "b.example.test"]
        assert unit.assets.list("eng_1", limit=1, offset=1) == [hosts[1]]
        assert unit.assets.list("eng_1", scope_status=ScopeStatus.IN_SCOPE) == [hosts[1]]
        assert unit.assets.count("eng_1", scope_status=ScopeStatus.IN_SCOPE) == 1
        assert unit.assets.count("eng_1") == 3


def test_an_uninformative_sighting_keeps_known_state_and_scope(
    factory: UnitOfWorkFactory,
) -> None:
    with factory() as unit:
        unit.assets.upsert(_asset(state=AssetState.RESOLVED, scope=ScopeStatus.OUT_OF_SCOPE))
        merged = unit.assets.upsert(_asset(seen=_at(10)))
    assert merged.state is AssetState.RESOLVED
    assert merged.scope_status is ScopeStatus.OUT_OF_SCOPE
    assert (merged.first_seen_at, merged.last_seen_at) == (T0, _at(10))


def test_state_and_scope_follow_their_own_latest_report(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        unit.assets.upsert(
            _asset(state=AssetState.RESOLVED, scope=ScopeStatus.IN_SCOPE, seen=_at(5))
        )
        # A late, older report widens first_seen but changes nothing else.
        late = unit.assets.upsert(
            _asset(state=AssetState.UNRESOLVED, scope=ScopeStatus.OUT_OF_SCOPE, seen=T0)
        )
        assert (late.state, late.scope_status) == (AssetState.RESOLVED, ScopeStatus.IN_SCOPE)
        assert (late.first_seen_at, late.last_seen_at) == (T0, _at(5))
        # A bare sighting at +10 must not hide the scope verdict made at +7.
        unit.assets.upsert(_asset(seen=_at(10)))
        verdict = unit.assets.upsert(_asset(scope=ScopeStatus.OUT_OF_SCOPE, seen=_at(7)))
    assert verdict.scope_status is ScopeStatus.OUT_OF_SCOPE
    assert verdict.state is AssetState.RESOLVED
    assert verdict.last_seen_at == _at(10)


def test_concurrent_first_sightings_merge(factory: UnitOfWorkFactory) -> None:
    barrier = Barrier(4)

    def sight(minute: int) -> None:
        with factory() as unit:
            barrier.wait(timeout=10)
            unit.assets.upsert(_asset(seen=_at(minute)))

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(sight, range(4)))
    with factory() as unit:
        asset = unit.assets.get("eng_1", _asset().asset_id)
        assert asset is not None
        assert unit.assets.count("eng_1") == 1
        assert (asset.first_seen_at, asset.last_seen_at) == (T0, _at(3))


def test_relationship_evidence_accumulates(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        _populate(unit)
        unit.asset_observations.record(_observation("obs_2", observed_at=_at(5)))
        merged = unit.asset_relationships.upsert(
            _relationship(refs=["obs_2"], confidence=0.5, seen=_at(5))
        )
        history = unit.asset_observations.list("eng_1", _asset().asset_id)
    assert merged.observation_refs == ["obs_1", "obs_2"]
    assert merged.confidence == 0.5
    assert (merged.first_seen_at, merged.last_seen_at) == (T0, _at(5))
    assert [item.observation_id for item in history] == ["obs_2", "obs_1"]


def test_a_guess_never_changes_an_observed_relationship(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        _populate(unit)
        merged = unit.asset_relationships.upsert(
            _relationship(basis=RelationshipBasis.HYPOTHESIS, refs=[], confidence=1.0, seen=_at(60))
        )
    assert merged == _relationship()


def test_an_observation_replaces_a_guess(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        unit.assets.upsert(_asset())
        unit.assets.upsert(_asset("203.0.113.10", kind=AssetKind.IP_ADDRESS))
        unit.tool_runs.record(_run())
        unit.asset_observations.record(_observation())
        unit.asset_relationships.upsert(
            _relationship(basis=RelationshipBasis.INFERRED, refs=[], confidence=0.1)
        )
        observed = _relationship(seen=_at(5))
        assert unit.asset_relationships.upsert(observed) == observed


def test_observations_require_a_run_with_stored_output(factory: UnitOfWorkFactory) -> None:
    blocked = _run(
        status=ToolRunStatus.BLOCKED,
        exit_code=None,
        output_ref=None,
        output_sha256=None,
        records_parsed=0,
        error_code=next(iter(ErrorCode)),
        limitation="policy denied the run",
    )
    with factory() as unit:
        unit.assets.upsert(_asset())
        assert unit.tool_runs.record(blocked) == blocked
    with pytest.raises(ValueError, match="stored no output"), factory() as unit:
        unit.asset_observations.record(_observation())


def test_reads_do_not_cross_engagements(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        _populate(unit)
        assert unit.assets.get("eng_2", _asset().asset_id) is None
        assert unit.assets.list("eng_2") == []
        assert unit.tool_runs.get("eng_2", "trun_1") is None
        assert unit.asset_observations.list("eng_2", _asset().asset_id) == []
        assert unit.asset_relationships.list("eng_2") == []


@pytest.mark.parametrize(
    "write",
    [
        lambda unit: unit.tool_runs.record(_run("trun_x", engagement_id="eng_2")),
        lambda unit: unit.asset_observations.record(_observation("obs_x", engagement_id="eng_2")),
        lambda unit: unit.asset_relationships.upsert(_relationship(engagement="eng_2", refs=["x"])),
    ],
    ids=["tool_run", "observation", "relationship"],
)
def test_the_database_rejects_links_across_engagements(
    factory: UnitOfWorkFactory, write: Callable[[UnitOfWork], object]
) -> None:
    with factory() as unit:
        _populate(unit)
    with pytest.raises(IntegrityError, match="foreign key"), factory() as unit:
        write(unit)


def test_a_relationship_cannot_cite_a_missing_observation(factory: UnitOfWorkFactory) -> None:
    with factory() as unit:
        _populate(unit)
    with pytest.raises(IntegrityError, match="foreign key"), factory() as unit:
        unit.asset_relationships.upsert(_relationship(refs=["obs_missing"]))


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE tool_runs SET limitation = 'x'",
        "DELETE FROM tool_runs",
        "UPDATE asset_observations SET raw_value = 'x'",
        "DELETE FROM asset_observations",
        "UPDATE asset_relationship_observations SET observation_id = 'x'",
        "DELETE FROM asset_relationship_observations",
    ],
)
def test_history_is_append_only(
    migrated_engine: Engine, factory: UnitOfWorkFactory, statement: str
) -> None:
    with factory() as unit:
        _populate(unit)
    with pytest.raises(DBAPIError, match="append-only"), migrated_engine.begin() as connection:
        connection.execute(text(statement))


@pytest.mark.parametrize(
    ("assignment", "constraint"),
    [
        ("NULL, 'object://x', repeat('b', 64), 0, false, NULL", "success_is_complete"),
        ("1, 'object://x', repeat('b', 64), 0, false, NULL", "success_is_complete"),
        ("0, NULL, NULL, 0, false, NULL", "success_is_complete"),
        ("0, 'object://x', repeat('b', 64), 1, false, NULL", "success_is_complete"),
        ("0, 'object://x', repeat('b', 64), 0, true, NULL", "success_is_complete"),
        ("0, 'object://x', NULL, 0, false, NULL", "output_is_hashed"),
    ],
)
def test_the_database_rejects_an_incomplete_success(
    migrated_engine: Engine, factory: UnitOfWorkFactory, assignment: str, constraint: str
) -> None:
    with pytest.raises(IntegrityError, match=constraint), migrated_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO tool_runs (tool_run_id, engagement_id, assessment_id, task_id, "  # noqa: S608
                "policy_decision_id, tool_id, tool_version, image_digest, options, status, "
                "started_at, finished_at, records_parsed, exit_code, output_ref, output_sha256, "
                "records_rejected, output_truncated, limitation) VALUES ('trun_raw', 'eng_1', "
                "'asmt_1', 'task_1', 'dec_1', 'dnsx', '1.0.0', 'sha256:x', '{}', 'SUCCEEDED', "
                f"now(), now(), 0, {assignment})"
            )
        )


def test_migration_matches_the_models(migrated_engine: Engine) -> None:
    with migrated_engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        differences = compare_metadata(context, Base.metadata)
    assert [item for item in differences if any(name in repr(item) for name in ASM_TABLES)] == []


def test_downgrade_refuses_to_discard_assets(
    migrated_engine: Engine, factory: UnitOfWorkFactory
) -> None:
    with factory() as unit:
        unit.assets.upsert(_asset())
    with pytest.raises(DBAPIError, match="assets is not empty"):
        run_migrations(migrated_engine, "downgrade")
    with factory() as unit:
        assert unit.assets.count("eng_1") == 1


def test_upgrade_refuses_assets_it_cannot_convert(migrated_engine: Engine) -> None:
    _seed(migrated_engine, 1)
    config = alembic_config()
    with migrated_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "j1k2l3m4n5o6")
        connection.execute(
            text(
                "INSERT INTO assets (asset_id, assessment_id, kind, value) "
                "VALUES ('old', 'asmt_1', 'host', 'app.example.test')"
            )
        )
    with pytest.raises(DBAPIError, match="assets is not empty"):
        run_migrations(migrated_engine, "upgrade")
