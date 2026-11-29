"""PostgreSQL integration fixtures.

Each test gets an isolated schema in the configured database. Set
``AIHACKER_TEST_DATABASE_URL`` to a disposable PostgreSQL database, e.g.
``postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker``.
Tests skip when the variable is absent.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, event, text

from tests.integration.migration_helpers import run_migrations


@pytest.fixture(scope="session")
def database_url() -> str:
    url = os.environ.get("AIHACKER_TEST_DATABASE_URL")
    if not url:
        pytest.skip("AIHACKER_TEST_DATABASE_URL is not set")
    return url


@pytest.fixture
def migrated_engine(database_url: str) -> Iterator[Engine]:
    schema = f"test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(database_url, future=True)
    with admin.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))

    engine = create_engine(database_url, future=True)

    @event.listens_for(engine, "connect")
    def _set_search_path(dbapi_connection: object, _record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute(f'SET search_path TO "{schema}"')
        cursor.close()

    run_migrations(engine, "upgrade")
    try:
        yield engine
    finally:
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()
