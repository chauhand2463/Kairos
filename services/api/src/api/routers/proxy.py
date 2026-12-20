"""Proxy traffic endpoints.

The Application API forwards proxy-traffic requests to the database layer
(the only source of truth for captured exchanges). This keeps the TUI talking
to a single service (the API) instead of reaching into the worker network.
"""

from __future__ import annotations

import base64
import gzip
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, cast

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response

from api.deps import get_settings, get_worker_token
from api.settings import Settings
from contracts.enums import Decision
from contracts.proxy import ProxyExchange, ProxyTrafficList

router = APIRouter()

SettingsDep = Annotated[Settings, Depends(get_settings)]
WorkerTokenDep = Annotated[str | None, Depends(get_worker_token)]


def _har_entry(exchange: ProxyExchange) -> dict[str, Any]:
    """Convert one exchange to a HAR 1.2 entry."""
    request_body = None
    if exchange.request_body_b64:
        try:
            request_body = base64.b64decode(exchange.request_body_b64).decode(
                "utf-8", errors="replace"
            )
        except Exception:
            request_body = None

    response_body = None
    if exchange.response_body_b64:
        try:
            response_body = base64.b64decode(exchange.response_body_b64).decode(
                "utf-8", errors="replace"
            )
        except Exception:
            response_body = None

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


@router.get("/proxy/traffic")
def proxy_traffic(
    settings: SettingsDep,
    worker_token: WorkerTokenDep,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    assessment_id: str | None = Query(None),
    method: str | None = Query(None),
    status_code: int | None = Query(None),
    decision: str | None = Query(None),
    search: str | None = Query(None),
) -> dict[str, Any]:
    """List captured proxy exchanges with filtering (Burp Suite-style history).

    Query parameters:
    - ``limit`` / ``offset``: pagination
    - ``assessment_id``: filter by assessment
    - ``method``: filter by HTTP method (GET, POST, etc.)
    - ``status_code``: filter by HTTP status (200, 403, etc.)
    - ``decision``: filter by policy decision (ALLOW, DENY)
    - ``search``: substring match on URL or method
    """
    from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory

    try:
        engine = make_engine(settings.database_url)
        uow_factory = UnitOfWorkFactory(make_session_factory(engine))
        with uow_factory() as unit:
            rows, total = unit.proxy_exchanges.list(
                assessment_id=assessment_id,
                method=method,
                status_code=status_code,
                decision=decision,
                search=search,
                limit=limit,
                offset=offset,
            )
    except Exception:
        # Database unavailable — return empty traffic list instead of erroring.
        # Operators can still use the TUI; traffic will appear once the proxy
        # and database are healthy.
        return ProxyTrafficList(items=[], total=0, limit=limit, offset=offset).model_dump(
            mode="json"
        )

    items = [
        ProxyExchange(
            exchange_id=r.exchange_id,
            assessment_id=r.assessment_id,
            action_id=r.action_id,
            method=r.method,
            url=r.url,
            status_code=r.status_code,
            request_headers=r.request_headers,
            request_body_b64=r.request_body_b64,
            response_headers=r.response_headers,
            response_body_b64=r.response_body_b64,
            resolved_ips=r.resolved_ips,
            decision=Decision(r.decision),
            error_code=r.error_code,
            created_at=r.created_at,
        )
        for r in rows
    ]
    return ProxyTrafficList(items=items, total=total, limit=limit, offset=offset).model_dump(
        mode="json"
    )


@router.get("/proxy/traffic/{exchange_id}")
def proxy_traffic_detail(
    exchange_id: str,
    settings: SettingsDep,
    worker_token: WorkerTokenDep,
) -> dict[str, Any]:
    """Return the full request/response for one captured exchange."""
    from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory

    try:
        engine = make_engine(settings.database_url)
        uow_factory = UnitOfWorkFactory(make_session_factory(engine))
        with uow_factory() as unit:
            row = unit.proxy_exchanges.get(exchange_id)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="database unavailable",
        ) from None
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"proxy exchange {exchange_id!r} not found",
        )
    return ProxyExchange(
        exchange_id=row.exchange_id,
        assessment_id=row.assessment_id,
        action_id=row.action_id,
        method=row.method,
        url=row.url,
        status_code=row.status_code,
        request_headers=row.request_headers,
        request_body_b64=row.request_body_b64,
        response_headers=row.response_headers,
        response_body_b64=row.response_body_b64,
        resolved_ips=row.resolved_ips,
        decision=Decision(row.decision),
        error_code=row.error_code,
        created_at=row.created_at,
    ).model_dump(mode="json")


@router.get("/proxy/traffic/export.har")
def proxy_traffic_export_har(
    settings: SettingsDep,
    worker_token: WorkerTokenDep,
    limit: int = Query(1000, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    assessment_id: str | None = Query(None),
) -> Response:
    """Export captured traffic as a HAR 1.2 file (importable by Burp/ZAP)."""
    from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory

    engine = make_engine(settings.database_url)
    uow_factory = UnitOfWorkFactory(make_session_factory(engine))
    with uow_factory() as unit:
        rows, _total = unit.proxy_exchanges.list(
            assessment_id=assessment_id,
            limit=limit,
            offset=offset,
        )
    entries = [
        _har_entry(
            ProxyExchange(
                exchange_id=r.exchange_id,
                assessment_id=r.assessment_id,
                action_id=r.action_id,
                method=r.method,
                url=r.url,
                status_code=r.status_code,
                request_headers=r.request_headers,
                request_body_b64=r.request_body_b64,
                response_headers=r.response_headers,
                response_body_b64=r.response_body_b64,
                resolved_ips=r.resolved_ips,
                decision=Decision(r.decision),
                error_code=r.error_code,
                created_at=r.created_at,
            )
        )
        for r in rows
    ]
    har = {
        "log": {
            "version": "1.2",
            "creator": {
                "name": "KAIROS Egress Proxy",
                "version": "0.1.0",
            },
            "browser": {
                "name": "kairos",
                "version": "0.1.0",
            },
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
    body = json.dumps(har, indent=2).encode("utf-8")
    compressed = gzip.compress(body)
    return Response(
        content=compressed,
        media_type="application/json",
        headers={
            "Content-Encoding": "gzip",
            "Content-Disposition": 'attachment; filename="kairos-proxy-traffic.har.gz"',
            "X-Kairos-HAR-Format": "1.2",
        },
    )


@router.post("/proxy/traffic/{exchange_id}/replay")
def proxy_traffic_replay(
    exchange_id: str,
    settings: SettingsDep,
    worker_token: WorkerTokenDep,
) -> dict[str, Any]:
    """Replay one captured request through the egress proxy (Burp Repeater-style)."""
    from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory

    engine = make_engine(settings.database_url)
    uow_factory = UnitOfWorkFactory(make_session_factory(engine))
    with uow_factory() as unit:
        row = unit.proxy_exchanges.get(exchange_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"proxy exchange {exchange_id!r} not found",
        )

    # Rebuild a ForwardRequest from the stored exchange
    from urllib.parse import urlsplit

    from contracts.action import ActionIntent, Target

    parts = urlsplit(row.url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path or "/"

    intent = ActionIntent(
        action_id=f"replay_{uuid.uuid4().hex[:16]}",
        assessment_id=row.assessment_id,
        task_id=f"replay_task_{uuid.uuid4().hex[:16]}",
        action_type="HTTP_REQUEST",
        target=Target(origin=origin, path=path, method=row.method),
        auth_profile="replay",
        risk_level="LOW",
        purpose="Manual replay from proxy traffic",
        expected_evidence=["http_exchange"],
        max_attempts=1,
        timeout_seconds=15,
    )

    # Forward to the egress proxy
    proxy_url = settings.proxy_url.rstrip("/")
    headers: dict[str, str] = {}
    if worker_token:
        headers["X-Kairos-Worker-Token"] = worker_token
    try:
        with httpx.Client(timeout=settings.health_timeout_seconds * 10) as client:
            resp = client.post(
                f"{proxy_url}/forward",
                json={
                    "assessment_id": row.assessment_id,
                    "intent": intent.model_dump(mode="json"),
                    "headers": row.request_headers,
                    "body_b64": row.request_body_b64,
                },
                headers=headers,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"egress proxy unreachable: {type(exc).__name__}",
        ) from exc

    if resp.status_code >= 400:
        raise HTTPException(
            status_code=resp.status_code,
            detail=resp.text,
        )

    return cast(dict[str, Any], resp.json())
