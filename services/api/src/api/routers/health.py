"""Public health endpoint."""

from __future__ import annotations

from typing import Annotated

import httpx
from fastapi import APIRouter, Depends
from sqlalchemy import text

from aihacker_database import UnitOfWorkFactory
from api.deps import get_settings, get_uow_factory
from api.settings import Settings
from contracts.api_models import SystemHealth
from contracts.enums import TERMINAL_ASSESSMENT_STATES

router = APIRouter(tags=["health"])


@router.get("/health", response_model=SystemHealth)
def health(
    settings: Annotated[Settings, Depends(get_settings)],
    uow_factory: Annotated[UnitOfWorkFactory, Depends(get_uow_factory)],
) -> SystemHealth:
    database_ok = False
    chain_valid = False
    audit_event_count = 0
    active_assessments = 0
    try:
        with uow_factory() as unit:
            unit.session.execute(text("SELECT 1"))
            chain_valid, audit_event_count, _, _ = unit.audit.verify()
            rows = unit.assessments.list(limit=1000)
            active_assessments = sum(
                1 for row in rows if row.assessment.state not in TERMINAL_ASSESSMENT_STATES
            )
            database_ok = True
    except Exception:
        database_ok = False

    object_store_ok = settings.object_root.exists()
    egress_proxy_ok = False
    try:
        response = httpx.get(
            f"{settings.worker_url.rstrip('/')}/health",
            timeout=settings.health_timeout_seconds,
        )
        egress_proxy_ok = response.status_code == 200
    except httpx.HTTPError:
        egress_proxy_ok = False

    ok = database_ok and object_store_ok and chain_valid
    return SystemHealth(
        status="ok" if ok else "degraded",
        database_ok=database_ok,
        object_store_ok=object_store_ok,
        egress_proxy_ok=egress_proxy_ok,
        workflow_engine=settings.workflow_engine,
        audit_chain_valid=chain_valid,
        audit_event_count=audit_event_count,
        active_assessments=active_assessments,
        version=settings.version,
    )
