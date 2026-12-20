"""Proxy-to-API endpoints.

The egress proxy connects to the control plane only through these endpoints:
it never touches PostgreSQL directly. The proxy sends audit events, outbox
events, and traffic records here, and fetches engagement rules for policy
evaluation. All endpoints are authenticated with ``X-Kairos-Proxy-Token``
(the control-plane API token).
"""

from __future__ import annotations

import hmac
from datetime import datetime
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Header, HTTPException, status

from api.deps import get_settings, get_uow_factory
from api.settings import Settings

router = APIRouter(prefix="/proxy", tags=["proxy"])

SettingsDep = Annotated[Settings, Depends(get_settings)]
UowDep = Annotated[Any, Depends(get_uow_factory)]


def _proxy_api_authorized(
    settings: SettingsDep,
    x_kairos_proxy_token: Annotated[str | None, Header(alias="X-Kairos-Proxy-Token")] = None,
) -> None:
    """Authenticate proxy-to-API calls with the API token."""
    expected = settings.api_token
    if not expected or x_kairos_proxy_token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="unauthorized",
        )
    if not hmac.compare_digest(expected, x_kairos_proxy_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="unauthorized",
        )


router = APIRouter(
    prefix="/proxy",
    tags=["proxy"],
    dependencies=[Depends(_proxy_api_authorized)],
)


@router.post("/audit")
def proxy_audit(event: dict[str, Any], uow: UowDep) -> dict[str, str]:
    """Receive an audit event from the egress proxy."""
    timestamp = datetime.fromisoformat(event["timestamp"])
    with uow as unit:
        unit.audit.append(
            event_type=event["event_type"],
            actor=event["actor"],
            action=event["action"],
            timestamp=timestamp,
            assessment_id=event.get("assessment_id"),
            decision=event.get("decision"),
            policy_version=event.get("policy_version"),
            payload=event.get("payload", {}),
        )
    return {"status": "accepted"}


@router.post("/outbox")
def proxy_outbox(event: dict[str, Any], uow: UowDep) -> dict[str, str]:
    """Receive an outbox event from the egress proxy."""
    created_at = datetime.fromisoformat(event["created_at"])
    with uow as unit:
        unit.outbox.append(
            assessment_id=event["assessment_id"],
            event_type=event["event_type"],
            payload=event["payload"],
            created_at=created_at,
        )
    return {"status": "accepted"}


@router.post("/traffic")
def proxy_traffic(event: dict[str, Any], uow: UowDep) -> dict[str, str]:
    """Receive a traffic exchange record from the egress proxy."""
    created_at = datetime.fromisoformat(event["created_at"])
    with uow as unit:
        unit.proxy_exchanges.create(
            exchange_id=event["exchange_id"],
            assessment_id=event["assessment_id"],
            action_id=event.get("action_id"),
            method=event["method"],
            url=event["url"],
            status_code=event.get("status_code"),
            response_time_ms=event.get("response_time_ms"),
            request_headers=event.get("request_headers", {}),
            request_body_b64=event.get("request_body_b64"),
            response_headers=event.get("response_headers", {}),
            response_body_b64=event.get("response_body_b64"),
            resolved_ips=event.get("resolved_ips", []),
            decision=event["decision"],
            error_code=event.get("error_code"),
            created_at=created_at,
        )
    return {"status": "accepted"}


@router.get("/rules/{assessment_id}")
def proxy_rules(assessment_id: str, uow: UowDep) -> dict[str, Any]:
    """Fetch engagement rules for the egress proxy's policy evaluation."""
    with uow as unit:
        rules = unit.assessments.get_rules(assessment_id)
    if rules is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"assessment {assessment_id!r} has no engagement rules",
        )
    return cast(dict[str, Any], rules.model_dump(mode="json"))


@router.post("/assessments/{assessment_id}/requests")
def proxy_increment_requests(
    assessment_id: str, body: dict[str, Any], uow: UowDep
) -> dict[str, Any]:
    """Increment the request budget for an assessment (called by the proxy)."""
    max_total = body.get("max_total")
    if max_total is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="max_total is required",
        )
    with uow as unit:
        consumed = unit.assessments.increment_requests(assessment_id, max_total=max_total)
    if consumed is None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="request budget exhausted",
        )
    return {"consumed": consumed}
