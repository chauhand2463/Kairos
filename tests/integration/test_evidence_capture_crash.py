"""Crash between evidence object promotion and metadata commit (ADR 005)."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest
from evidence.object_store import LocalContentObjectStore
from sqlalchemy import Engine, text

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]

_CHILD_SCRIPT = textwrap.dedent(
    """
    import asyncio
    import os
    from datetime import UTC, datetime
    from pathlib import Path

    from sqlalchemy import create_engine, event

    from aihacker_database import UnitOfWorkFactory, make_session_factory
    from contracts.enums import EvidenceType
    from contracts.evidence import (
        Evidence,
        EvidenceArtifacts,
        EvidenceContext,
        EvidenceIntegrity,
        EvidenceTarget,
    )
    from evidence.object_store import LocalContentObjectStore

    schema = os.environ["CRASH_SCHEMA"]
    engine = create_engine(os.environ["AIHACKER_TEST_DATABASE_URL"], future=True)

    @event.listens_for(engine, "connect")
    def _set_search_path(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute(f'SET search_path TO "{schema}"')
        cursor.close()

    factory = UnitOfWorkFactory(make_session_factory(engine))
    store = LocalContentObjectStore(Path(os.environ["CRASH_OBJECT_ROOT"]))
    now = datetime.now(UTC)
    request = b'{"method": "GET"}'
    response = b'{"status": 200}'
    async def _write_objects():
        request_obj = await store.put("raw/crash/request.json", request, "application/json")
        response_obj = await store.put("raw/crash/response.json", response, "application/json")
        return request_obj, response_obj

    request_obj, response_obj = asyncio.run(_write_objects())
    evidence = Evidence(
        evidence_id="evd_crash_001",
        assessment_id="asmt_crash",
        task_id="task_crash",
        type=EvidenceType.HTTP_EXCHANGE,
        target=EvidenceTarget(url="https://shop.example.test/api/", method="GET"),
        context=EvidenceContext(auth_profile="user_a"),
        artifacts=EvidenceArtifacts(
            request_ref=request_obj.object_ref,
            response_ref=response_obj.object_ref,
        ),
        integrity=EvidenceIntegrity(
            request_hash=request_obj.sha256,
            response_hash=response_obj.sha256,
        ),
        observed_at=now,
    )
    with factory() as unit:
        unit.evidence.create(evidence)
        unit.audit.append(
            event_type="EVIDENCE_CAPTURED",
            actor="crash-test",
            action="evidence_captured",
            timestamp=now,
            assessment_id="asmt_crash",
            payload={"evidence_id": evidence.evidence_id},
        )
        # Die with the metadata transaction open and flushed but never committed.
        os._exit(99)
    """
)


def _seed_crash_parents(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO assessments (assessment_id, name, state, engagement_id)
                VALUES ('asmt_crash', 'crash test', 'AUTHORIZED', 'eng_crash')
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
                    'task_crash', 'asmt_crash', 'QUEUED', 'crash test', 'user_a',
                    'LOW', '[]'::jsonb, 8, 300, '["HTTP_EXCHANGE"]'::jsonb
                )
                """
            )
        )


def _child_env(database_url: str, schema: str, object_root: Path) -> dict[str, str]:
    env: dict[str, Any] = dict(os.environ)
    env["AIHACKER_TEST_DATABASE_URL"] = database_url
    env["CRASH_SCHEMA"] = schema
    env["CRASH_OBJECT_ROOT"] = str(object_root)
    return {key: str(value) for key, value in env.items()}


def test_killed_process_leaves_no_half_committed_evidence(
    migrated_engine: Engine, database_url: str, tmp_path: Path
) -> None:
    _seed_crash_parents(migrated_engine)
    with migrated_engine.connect() as connection:
        schema = str(connection.execute(text("SELECT current_schema()")).scalar_one())

    completed = subprocess.run(  # noqa: S603 - fixed argv, test-owned script
        [sys.executable, "-c", _CHILD_SCRIPT],
        cwd=REPO_ROOT,
        env=_child_env(database_url, schema, tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 99, completed.stderr

    with migrated_engine.connect() as connection:
        evidence_rows = connection.execute(
            text("SELECT count(*) FROM evidence WHERE assessment_id = 'asmt_crash'")
        ).scalar_one()
        audit_rows = connection.execute(
            text("SELECT count(*) FROM audit_events WHERE assessment_id = 'asmt_crash'")
        ).scalar_one()
    assert evidence_rows == 0
    assert audit_rows == 0

    # The promoted objects are complete and hash-verifiable, but unreferenced by
    # any evidence row, so they are invisible as evidence.
    store = LocalContentObjectStore(tmp_path)
    request_bytes = asyncio.run(store.get("raw/crash/request.json"))
    response_bytes = asyncio.run(store.get("raw/crash/response.json"))
    assert request_bytes == b'{"method": "GET"}'
    assert response_bytes == b'{"status": 200}'
    leftovers = [
        path for path in tmp_path.rglob("*") if path.is_file() and path.name.startswith(".tmp.")
    ]
    assert leftovers == []
