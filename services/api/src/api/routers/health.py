"""Public health, liveness and readiness endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text

from aihacker_database import UnitOfWorkFactory
from api.deps import get_settings, get_uow_factory
from api.settings import Settings
from contracts.api_models import LivenessReport, ReadinessReport, SystemHealth
from contracts.enums import TERMINAL_ASSESSMENT_STATES

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=LivenessReport)
def liveness(settings: Annotated[Settings, Depends(get_settings)]) -> LivenessReport:
    """Process liveness only; safe for a load balancer probe."""

    return LivenessReport(version=settings.version)


@router.get("/health", response_model=SystemHealth)
def health(
    settings: Annotated[Settings, Depends(get_settings)],
    uow_factory: Annotated[UnitOfWorkFactory, Depends(get_uow_factory)],
) -> SystemHealth:
    database_ok = False
    chain_valid = False
    audit_event_count = 0
    active_assessments = 0
    tool_runner_online: bool | None = None
    try:
        with uow_factory() as unit:
            unit.session.execute(text("SELECT 1"))
            chain_valid, audit_event_count, _, _ = unit.audit.verify()
            rows = unit.assessments.list(limit=1000)
            active_assessments = sum(
                1 for row in rows if row.assessment.state not in TERMINAL_ASSESSMENT_STATES
            )
            tool_runner_online = unit.tool_jobs.runner_is_online(datetime.now(UTC))
            database_ok = True
    except Exception:
        database_ok = False

    object_store_ok = settings.object_root.exists()
    egress_proxy_ok = _egress_proxy_ok(settings)

    ok = database_ok and object_store_ok and chain_valid
    return SystemHealth(
        status="ok" if ok else "degraded",
        database_ok=database_ok,
        object_store_ok=object_store_ok,
        egress_proxy_ok=egress_proxy_ok,
        workflow_engine=settings.workflow_engine,
        audit_chain_valid=chain_valid,
        tool_runner_online=tool_runner_online,
        audit_event_count=audit_event_count,
        active_assessments=active_assessments,
        version=settings.version,
    )


@router.get("/readyz", response_model=ReadinessReport)
def readiness(
    settings: Annotated[Settings, Depends(get_settings)],
    uow_factory: Annotated[UnitOfWorkFactory, Depends(get_uow_factory)],
) -> JSONResponse:
    """Readiness for traffic: a failure returns 503, never a clean 200."""

    checks: dict[str, bool] = {}
    try:
        with uow_factory() as unit:
            unit.session.execute(text("SELECT 1"))
            chain_valid, _, _, _ = unit.audit.verify()
        checks["database"] = True
        checks["audit_chain"] = bool(chain_valid)
    except Exception:
        checks["database"] = False
        checks["audit_chain"] = False
    checks["object_store"] = settings.object_root.exists()
    checks["egress_proxy"] = _egress_proxy_ok(settings)

    ready = all(checks.values())
    report = ReadinessReport(
        status="ready" if ready else "not_ready",
        ready=ready,
        checks=checks,
        version=settings.version,
    )
    return JSONResponse(
        status_code=200 if ready else 503,
        content=report.model_dump(mode="json"),
    )


def _egress_proxy_ok(settings: Settings) -> bool:
    try:
        response = httpx.get(
            f"{settings.worker_url.rstrip('/')}/health",
            timeout=settings.health_timeout_seconds,
        )
    except httpx.HTTPError:
        return False
    return response.status_code == 200
