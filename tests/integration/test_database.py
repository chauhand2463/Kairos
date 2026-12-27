"""Database schema, migration and append-only trigger tests (PostgreSQL)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import cast

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from aihacker_database.repositories import AuthProfileRepository
from contracts.assessment import AuthProfile, LoginType
from tests.integration.migration_helpers import run_migrations

pytestmark = pytest.mark.integration

EXPECTED_TABLES = {
    "assessments",
    "scope_entries",
    "auth_profiles",
    "assets",
    "asset_observations",
    "asset_relationships",
    "web_endpoints",
    "asset_relationship_observations",
    "tool_runs",
    "tool_grants",
    "tool_jobs",
    "tool_runner_heartbeat",
    "routes",
    "route_parameters",
    "forms",
    "tasks",
    "agent_runs",
    "action_intents",
    "executions",
    "skills",
    "skill_versions",
    "skill_sources",
    "cve_records",
    "cve_products",
    "cve_product_ranges",
    "evidence",
    "hypotheses",
    "findings",
    "finding_evidence",
    "model_calls",
    "audit_events",
    "report_artifacts",
    "outbox",
    "objects",
    "validation_results",
    "proxy_exchanges",
    "proxy_rate_tokens",
    "proxy_concurrency",
    "proxy_global_concurrency",
}


def _table_names(engine: Engine) -> set[str]:
    with engine.connect() as connection:
        rows = connection.execute(
            text("SELECT tablename FROM pg_tables WHERE schemaname = current_schema()")
        )
        return {row[0] for row in rows}


def test_postgres_proxy_limiter_enforces_limits_across_calls(migrated_engine: Engine) -> None:
    from workers.proxy_limits import PostgresProxyLimiter, RateLimitExceeded

    limiter = PostgresProxyLimiter(migrated_engine)
    release = limiter.acquire(
        assessment_id="asmt_limiter",
        target_host="target.example.test",
        rps=10.0,
        concurrency=1,
        global_concurrency=1,
    )
    with pytest.raises(RateLimitExceeded, match="concurrency"):
        limiter.acquire(
            assessment_id="asmt_limiter",
            target_host="target.example.test",
            rps=10.0,
            concurrency=1,
            global_concurrency=1,
        )
    release()
    second = limiter.acquire(
        assessment_id="asmt_limiter",
        target_host="other.example.test",
        rps=10.0,
        concurrency=1,
        global_concurrency=1,
    )
    second()


def test_postgres_proxy_limiter_enforces_global_concurrency(migrated_engine: Engine) -> None:
    from workers.proxy_limits import PostgresProxyLimiter, RateLimitExceeded

    limiter = PostgresProxyLimiter(migrated_engine)
    first = limiter.acquire(
        assessment_id="asmt_global_a",
        target_host="a.example.test",
        rps=2.0,
        concurrency=5,
        global_concurrency=1,
    )
    with pytest.raises(RateLimitExceeded):
        limiter.acquire(
            assessment_id="asmt_global_b",
            target_host="b.example.test",
            rps=2.0,
            concurrency=5,
            global_concurrency=1,
        )
    first()


def test_schema_contains_all_blueprint_tables(migrated_engine: Engine) -> None:
    names = _table_names(migrated_engine)
    assert names >= EXPECTED_TABLES
    assert "alembic_version" in names


def test_pgvector_extension_is_enabled(migrated_engine: Engine) -> None:
    with migrated_engine.connect() as connection:
        installed = connection.execute(
            text("SELECT extname FROM pg_extension WHERE extname = 'vector'")
        ).scalar_one_or_none()
    assert installed == "vector"


def test_upgrade_downgrade_upgrade_cycle(migrated_engine: Engine) -> None:
    run_migrations(migrated_engine, "downgrade")
    remaining = _table_names(migrated_engine)
    assert "audit_events" not in remaining
    assert "evidence" not in remaining
    run_migrations(migrated_engine, "upgrade")
    assert _table_names(migrated_engine) >= EXPECTED_TABLES


def test_record_poll_only_refreshes_stale_heartbeat(migrated_engine: Engine) -> None:
    """record_poll writes the runner heartbeat id=1 at most every ten seconds.

    The upsert refreshes ``seen_at`` only when the stored value is older than ten
    seconds; a recent poll is a no-op.
    """

    from aihacker_database.asm_repositories import ToolJobRepository

    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    with Session(migrated_engine) as session:
        repo = ToolJobRepository(session)

        repo.record_poll(t0)
        session.commit()
        assert _heartbeat_seen_at(session) == t0

        repo.record_poll(t0 + timedelta(seconds=5))
        session.commit()
        assert _heartbeat_seen_at(session) == t0

        repo.record_poll(t0 + timedelta(seconds=11))
        session.commit()
        assert _heartbeat_seen_at(session) == t0 + timedelta(seconds=11)


def _heartbeat_seen_at(session: Session) -> datetime:
    return cast(
        "datetime",
        session.execute(
            text("SELECT seen_at FROM tool_runner_heartbeat WHERE id = 1")
        ).scalar_one(),
    )


def _seed_assessment_and_task(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO assessments (assessment_id, name, state, engagement_id)
                VALUES ('asmt_db', 'db test', 'AUTHORIZED', 'eng_db')
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO tasks (
                    task_id, assessment_id, status, objective, auth_profile_id,
                    risk_level, dependencies, max_iterations, max_runtime_seconds,
                    expected_evidence
                ) VALUES (
                    'task_db', 'asmt_db', 'QUEUED', 'db test', 'user_a',
                    'LOW', '[]'::jsonb, 8, 300, '["HTTP_EXCHANGE"]'::jsonb
                )
                """
            )
        )


def _seed_audit(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO audit_events (
                    seq, event_id, assessment_id, event_type, actor, action,
                    payload, prev_hash, hash
                ) VALUES (
                    1, 'audit_db', 'asmt_db', 'TEST_EVENT', 'pytest', 'seed',
                    '{}'::jsonb, repeat('0', 64), repeat('a', 64)
                )
                """
            )
        )


def _seed_report_artifact(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO report_artifacts (
                    report_id, assessment_id, format, object_ref, sha256, version
                ) VALUES (
                    'rpt_db', 'asmt_db', 'JSON', 'object://reports/rpt_db',
                    repeat('a', 64), 1
                )
                """
            )
        )


def _seed_evidence(engine: Engine) -> None:
    now = datetime.now(UTC)
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO evidence (
                    evidence_id, assessment_id, task_id, type, target, context,
                    artifacts, integrity, observed_at
                ) VALUES (
                    'ev_db', 'asmt_db', 'task_db', 'HTTP_EXCHANGE',
                    '{"url": "https://shop.example.test:443/", "method": "GET"}'::jsonb,
                    '{"auth_profile": "user_a"}'::jsonb,
                    '{"request_ref": "object://req"}'::jsonb,
                    '{"algorithm": "sha256", "request_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'::jsonb,
                    :observed_at
                )
                """
            ),
            {"observed_at": now},
        )


@pytest.mark.parametrize("table", ["audit_events", "evidence", "report_artifacts"])
def test_append_only_tables_reject_update(migrated_engine: Engine, table: str) -> None:
    _seed_assessment_and_task(migrated_engine)
    if table == "audit_events":
        _seed_audit(migrated_engine)
        statement = "UPDATE audit_events SET actor = 'tampered' WHERE event_id = 'audit_db'"
    elif table == "evidence":
        _seed_evidence(migrated_engine)
        statement = (
            "UPDATE evidence SET redacted_ref = 'object://tampered' WHERE evidence_id = 'ev_db'"
        )
    else:
        _seed_report_artifact(migrated_engine)
        statement = (
            "UPDATE report_artifacts SET sha256 = repeat('b', 64) WHERE report_id = 'rpt_db'"
        )

    with pytest.raises(DBAPIError, match="append-only"), migrated_engine.begin() as connection:
        connection.execute(text(statement))


@pytest.mark.parametrize("table", ["audit_events", "evidence", "report_artifacts"])
def test_append_only_tables_reject_delete(migrated_engine: Engine, table: str) -> None:
    _seed_assessment_and_task(migrated_engine)
    if table == "audit_events":
        _seed_audit(migrated_engine)
        statement = "DELETE FROM audit_events WHERE event_id = 'audit_db'"
    elif table == "evidence":
        _seed_evidence(migrated_engine)
        statement = "DELETE FROM evidence WHERE evidence_id = 'ev_db'"
    else:
        _seed_report_artifact(migrated_engine)
        statement = "DELETE FROM report_artifacts WHERE report_id = 'rpt_db'"

    with pytest.raises(DBAPIError, match="append-only"), migrated_engine.begin() as connection:
        connection.execute(text(statement))


def test_outbox_sequence_is_unique_per_assessment(migrated_engine: Engine) -> None:
    _seed_assessment_and_task(migrated_engine)
    with migrated_engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO outbox (
                    event_id, assessment_id, seq, type, schema_version, payload
                ) VALUES (
                    'outbox_1', 'asmt_db', 1, 'TASK_QUEUED', '1.0', '{}'::jsonb
                )
                """
            )
        )
    with pytest.raises(DBAPIError), migrated_engine.begin() as connection:
        connection.execute(
            text(
                """
                    INSERT INTO outbox (
                        event_id, assessment_id, seq, type, schema_version, payload
                    ) VALUES (
                        'outbox_2', 'asmt_db', 1, 'TASK_QUEUED', '1.0', '{}'::jsonb
                    )
                    """
            )
        )


def test_objects_are_unique_per_owner(migrated_engine: Engine) -> None:
    _seed_assessment_and_task(migrated_engine)
    insert = text(
        """
        INSERT INTO objects (
            object_id, assessment_id, object_type, object_value, owning_profile
        ) VALUES (:object_id, 'asmt_db', 'order', 'ord_001', 'user_a')
        """
    )
    with migrated_engine.begin() as connection:
        connection.execute(insert, {"object_id": "obj_1"})
    with pytest.raises(DBAPIError), migrated_engine.begin() as connection:
        connection.execute(insert, {"object_id": "obj_2"})


def _seed_assessment(migrated_engine: Engine, assessment_id: str) -> None:
    with migrated_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO assessments (assessment_id, name, state, engagement_id) "
                "VALUES (:assessment_id, 'regress', 'AUTHORIZED', 'eng_regress')"
            ),
            {"assessment_id": assessment_id},
        )


def test_auth_profile_get_uses_mapped_primary_key_order(migrated_engine: Engine) -> None:
    """Regression test for AuthProfileRepository.get() composite-key ordering.

    models.AuthProfile declares profile_id first and assessment_id second in its
    composite primary key, so Session.get() must be called with
    (profile_id, assessment_id). The ids are deliberately distinct so a reversed
    lookup cannot accidentally return the right row.
    """
    assessment_id = "asmt_regress_42"
    other_assessment_id = "asmt_regress_99"
    profile_id = "prof_user_a"  # deliberately distinct from assessment_id

    _seed_assessment(migrated_engine, assessment_id)
    _seed_assessment(migrated_engine, other_assessment_id)

    session = Session(migrated_engine)
    try:
        repo = AuthProfileRepository(session)

        profile = AuthProfile(
            profile_id=profile_id,
            assessment_id=assessment_id,
            name="Alice",
            role="user",
            login_type=LoginType.NONE,
        )
        created = repo.create(profile)
        assert created.profile_id == profile_id
        assert created.assessment_id == assessment_id

        # Retrieve via the public method with distinct ids.
        fetched = repo.get(assessment_id, profile_id)
        assert fetched is not None
        assert fetched.profile_id == profile_id
        assert fetched.assessment_id == assessment_id
        assert fetched.name == "Alice"

        # A nonexistent profile returns None.
        assert repo.get(assessment_id, "prof_does_not_exist") is None

        # Same profile label under a different assessment must not shadow this one.
        other_profile = AuthProfile(
            profile_id=profile_id,
            assessment_id=other_assessment_id,
            name="Bob",
            role="user",
            login_type=LoginType.NONE,
        )
        repo.create(other_profile)
        fetched_again = repo.get(assessment_id, profile_id)
        assert fetched_again is not None
        assert fetched_again.name == "Alice"
        assert fetched_again.assessment_id == assessment_id
    finally:
        session.close()


def test_auth_profile_get_returns_none_for_missing_assessment(migrated_engine: Engine) -> None:
    """get() returns None when the parent assessment (and profile) does not exist."""
    session = Session(migrated_engine)
    try:
        repo = AuthProfileRepository(session)
        assert repo.get("asmt_absent", "prof_absent") is None
    finally:
        session.close()
