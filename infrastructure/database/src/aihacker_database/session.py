"""Engine and session construction from an explicit database URL."""

from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

DEV_DATABASE_URL = "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker"


def database_url_from_env() -> str:
    """The database URL from ``AIHACKER_DATABASE_URL``; the dev password only with KAIROS_ENV=dev."""

    url = os.environ.get("AIHACKER_DATABASE_URL")
    if url:
        return url
    if os.environ.get("KAIROS_ENV") == "dev":
        return DEV_DATABASE_URL
    raise ValueError("AIHACKER_DATABASE_URL is required; KAIROS_ENV=dev allows the local default")


def make_engine(url: str) -> Engine:
    return create_engine(url, pool_pre_ping=True, future=True)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)
