"""Proxy traffic and proxy-to-API endpoints.

The egress proxy has no database access: it reports audit events, outbox
events, and traffic exchanges here, and fetches assessment rules and state for
its policy evaluation. Operators read captured traffic from the same router
via the Application API. Operator reads use the operator bearer token; proxy
service endpoints require the dedicated proxy token and reject the operator
token. The proxy token cannot reach any non-proxy API route.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import json
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from policy_engine.redaction import redact_headers, redact_text

from aihacker_database import UnitOfWorkFactory
from api.auth import require_api_token, require_proxy_token
from api.deps import get_uow_factory
from contracts.enums import Decision
from contracts.proxy import (
    ProxyAuditEvent,
    ProxyExchange,
    ProxyOutboxEvent,
    ProxyTrafficList,
)

router = APIRouter(
    prefix="/proxy",
    tags=["proxy"],
)

UowDep = Annotated[UnitOfWorkFactory, Depends(get_uow_factory)]


def _exchange_from_row(row: Any) -> ProxyExchange:
    return ProxyExchange(
        exchange_id=row.exchange_id,
        assessment_id=row.assessment_id,
        action_id=row.action_id,
        method=row.method,
        url=row.url,
        status_code=row.status_code,
        response_time_ms=row.response_time_ms,
        request_headers=row.request_headers,
        request_body_b64=row.request_body_b64,
        response_headers=row.response_headers,
        response_body_b64=row.response_body_b64,
        resolved_ips=row.resolved_ips,
        decision=Decision(row.decision),
        error_code=row.error_code,
        created_at=row.created_at,
    )


def _har_entry(exchange: ProxyExchange) -> dict[str, Any]:
    """Convert one exchange to a HAR 1.2 entry."""
    request_body: str | None = None
    if exchange.request_body_b64:
        request_body = base64.b64decode(exchange.request_body_b64).decode("utf-8", errors="replace")
    response_body: str | None = None
    if exchange.response_body_b64:
        response_body = base64.b64decode(exchange.response_body_b64).decode(
            "utf-8", errors="replace"
        )
    return {
        "_kp_pageref": "kairos_page_1",
        "startedDateTime": exchange.created_at.isoformat(),
        "time": exchange.response_time_ms or 0,
        "request": {
            "method": exchange.method,
            "url": exchange.url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": k, "value": v} for k, v in exchange.request_headers.items()],
            "queryString": [],
            "headersSize": -1,
            "bodySize": len(request_body or ""),
            "postData": (
                {"mimeType": "application/json", "text": request_body}
                if request_body is not None
                else None
            ),
        },
        "response": {
            "status": exchange.status_code or 0,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": k, "value": v} for k, v in exchange.response_headers.items()],
            "headersSize": -1,
            "bodySize": len(response_body or ""),
            "content": {
                "size": len(response_body or ""),
                "mimeType": exchange.response_headers.get(
                    "content-type", "application/octet-stream"
                ),
                "text": response_body,
            },
            "redirectURL": "",
        },
        "cache": {},
        "timings": {
            "send": 0,
            "receive": 0,
            "wait": exchange.response_time_ms or 0,
        },
        "_kp_decision": exchange.decision,
        "_kp_error": exchange.error_code or "",
        "_kp_resolved_ips": exchange.resolved_ips,
    }


def _redact_body(body_b64: str | None) -> str | None:
    """Redact secrets from a base64-encoded request/response body before storage.

    Stored traffic is read by operators through this same API, so bodies must
    never carry plaintext credentials, tokens or PII. All other bytes stay as they
    are, so an image is still the same image afterwards.
    """

    if body_b64 is None:
        return None
    try:
        raw = base64.b64decode(body_b64)
    except (binascii.Error, ValueError):
        return None  # unreadable, so nobody can tell whether it holds a secret
    text = redact_text(raw.decode("utf-8", errors="surrogateescape"))
    return base64.b64encode(text.encode("utf-8", errors="surrogateescape")).decode("ascii")


# ------------------------------------------------------------------ operator reads


@router.get(
    "/traffic",
    response_model=ProxyTrafficList,
    dependencies=[Depends(require_api_token)],
)
def list_proxy_traffic(
    uow: UowDep,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    assessment_id: str | None = Query(None),
    method: str | None = Query(None),
    status_code: int | None = Query(None),
    decision: str | None = Query(None),
    search: str | None = Query(None),
) -> ProxyTrafficList:
    """List captured proxy exchanges with filtering (Burp Suite-style history)."""
    with uow() as unit:
        rows, total = unit.proxy_exchanges.list(
            assessment_id=assessment_id,
            method=method,
            status_code=status_code,
            decision=decision,
            search=search,
            limit=limit,
            offset=offset,
        )
    return ProxyTrafficList(
        items=[_exchange_from_row(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/traffic/export.har", dependencies=[Depends(require_api_token)])
def export_proxy_traffic_har(
    uow: UowDep,
    limit: int = Query(1000, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    assessment_id: str | None = Query(None),
) -> Response:
    """Export captured traffic as a gzipped HAR 1.2 file (importable by Burp/ZAP)."""
    with uow() as unit:
        rows, _total = unit.proxy_exchanges.list(
            assessment_id=assessment_id,
            limit=limit,
            offset=offset,
        )
    entries = [_har_entry(_exchange_from_row(row)) for row in rows]
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "KAIROS Egress Proxy", "version": "0.1.0"},
            "pages": [
                {
                    "id": "kairos_page_1",
                    "title": "KAIROS Proxy Traffic",
                    "startedDateTime": datetime.now(UTC).isoformat(),
                }
            ],
            "entries": entries,
        }
    }
    body = gzip.compress(json.dumps(har, indent=2).encode("utf-8"))
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Encoding": "gzip",
            "Content-Disposition": 'attachment; filename="kairos-proxy-traffic.har.gz"',
            "X-Kairos-HAR-Format": "1.2",
        },
    )


@router.get(
    "/traffic/{exchange_id}",
    response_model=ProxyExchange,
    dependencies=[Depends(require_api_token)],
)
def get_proxy_traffic(exchange_id: str, uow: UowDep) -> ProxyExchange:
    """Return the full request/response for one captured exchange."""
    with uow() as unit:
        row = unit.proxy_exchanges.get(exchange_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"proxy exchange {exchange_id!r} not found",
        )
    return _exchange_from_row(row)


# ------------------------------------------------------------------ proxy-to-API writes


@router.post("/audit", dependencies=[Depends(require_proxy_token)])
def proxy_audit(event: ProxyAuditEvent, uow: UowDep) -> dict[str, str]:
    """Receive an audit event from the egress proxy."""
    with uow() as unit:
        unit.audit.append(
            event_type=event.event_type,
            actor=event.actor,
            action=event.action,
            timestamp=event.timestamp,
            assessment_id=event.assessment_id,
            decision=event.decision,
            policy_version=event.policy_version,
            payload=event.payload,
        )
    return {"status": "accepted"}


@router.post("/outbox", dependencies=[Depends(require_proxy_token)])
def proxy_outbox(event: ProxyOutboxEvent, uow: UowDep) -> dict[str, str]:
    """Receive an outbox event from the egress proxy."""
    with uow() as unit:
        unit.outbox.append(
            assessment_id=event.assessment_id,
            event_type=event.event_type,
            payload=event.payload,
            created_at=event.created_at,
        )
    return {"status": "accepted"}


@router.post("/traffic", dependencies=[Depends(require_proxy_token)])
def proxy_traffic(event: dict[str, Any], uow: UowDep) -> dict[str, str]:
    """Receive a traffic exchange record from the egress proxy."""
    created_at = datetime.fromisoformat(event["created_at"])
    with uow() as unit:
        unit.proxy_exchanges.create(
            exchange_id=event["exchange_id"],
            assessment_id=event["assessment_id"],
            action_id=event.get("action_id"),
            method=event["method"],
            url=event["url"],
            status_code=event.get("status_code"),
            response_time_ms=event.get("response_time_ms"),
            request_headers=redact_headers(event.get("request_headers", {})),
            request_body_b64=_redact_body(event.get("request_body_b64")),
            response_headers=redact_headers(event.get("response_headers", {})),
            response_body_b64=_redact_body(event.get("response_body_b64")),
            resolved_ips=event.get("resolved_ips", []),
            decision=event["decision"],
            error_code=event.get("error_code"),
            created_at=created_at,
        )
    return {"status": "accepted"}


@router.get("/rules/{assessment_id}", dependencies=[Depends(require_proxy_token)])
def proxy_rules(assessment_id: str, uow: UowDep) -> dict[str, Any]:
    """Fetch engagement rules for the egress proxy's policy evaluation."""
    with uow() as unit:
        rules = unit.assessments.get_rules(assessment_id)
    if rules is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"assessment {assessment_id!r} has no engagement rules",
        )
    return rules.model_dump(mode="json")


@router.get(
    "/assessments/{assessment_id}/auth-profiles/{profile_id}",
    dependencies=[Depends(require_proxy_token)],
)
def proxy_auth_profile(assessment_id: str, profile_id: str, uow: UowDep) -> dict[str, Any]:
    """The recorded login of one profile. It holds secret references, never values."""
    with uow() as unit:
        profile = unit.auth_profiles.get(assessment_id, profile_id)
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"assessment {assessment_id!r} has no profile {profile_id!r}",
        )
    return profile.model_dump(mode="json")


@router.get(
    "/assessments/{assessment_id}/state",
    dependencies=[Depends(require_proxy_token)],
)
def proxy_assessment_state(assessment_id: str, uow: UowDep) -> dict[str, Any]:
    """Fetch assessment state and usage counters for the proxy's policy evaluation."""
    with uow() as unit:
        row = unit.assessments.get(assessment_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"assessment {assessment_id!r} does not exist",
        )
    return {
        "state": row.assessment.state.value,
        "paused": row.paused,
        "requests_used": row.requests_used,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "created_at": row.assessment.created_at.isoformat(),
    }


@router.post(
    "/assessments/{assessment_id}/requests",
    dependencies=[Depends(require_proxy_token)],
)
def proxy_increment_requests(
    assessment_id: str, body: dict[str, Any], uow: UowDep
) -> dict[str, Any]:
    """Take one request from the budget (called by the proxy before it sends).

    ``single_use`` marks a state-changing action. It may be sent once in its life,
    even when the first answer was lost, so a second request for it gets 409.
    """
    max_total = body.get("max_total")
    if max_total is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="max_total is required",
        )
    with uow() as unit:
        if body.get("single_use"):
            claimed = unit.assessments.claim_send(assessment_id, str(body.get("action_id")))
            if claimed is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="action was never recorded"
                )
            if not claimed:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail="action was already sent"
                )
        consumed = unit.assessments.increment_requests(assessment_id, max_total=max_total)
        if consumed is None:
            # Raised inside the transaction: an action that may not go out is not "sent".
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="request budget exhausted",
            )
    return {"consumed": consumed}
