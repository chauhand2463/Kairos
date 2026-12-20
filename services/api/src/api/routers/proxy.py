"""Proxy traffic endpoints.

The Application API forwards proxy-traffic requests to the egress proxy
(the only process that connects to labs). This keeps the TUI talking to a
single service (the API) instead of reaching into the worker network.
"""

from __future__ import annotations

from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, status

from api.deps import get_settings, get_worker_token
from api.settings import Settings
from contracts.proxy import ProxyExchange, ProxyTrafficList

router = APIRouter()

SettingsDep = Annotated[Settings, Depends(get_settings)]
WorkerTokenDep = Annotated[str | None, Depends(get_worker_token)]


def _proxy_client() -> httpx.Client:
    return httpx.Client(timeout=10.0)


@router.get("/proxy/traffic")
def proxy_traffic(
    settings: SettingsDep,
    worker_token: WorkerTokenDep,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """List captured proxy exchanges (Burp Suite-style HTTP history)."""
    headers: dict[str, str] = {}
    if worker_token:
        headers["X-Kairos-Worker-Token"] = worker_token
    try:
        with _proxy_client() as client:
            response = client.get(
                f"{settings.proxy_url.rstrip('/')}/proxy/traffic",
                params={"limit": limit, "offset": offset},
                headers=headers,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"egress proxy unreachable: {type(exc).__name__}",
        ) from exc
    if response.status_code >= 400:
        raise HTTPException(
            status_code=response.status_code,
            detail=response.text,
        )
    try:
        payload = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="egress proxy returned invalid JSON",
        ) from exc
    return ProxyTrafficList.model_validate(payload).model_dump(mode="json")


@router.get("/proxy/traffic/{exchange_id}")
def proxy_traffic_detail(
    exchange_id: str,
    settings: SettingsDep,
    worker_token: WorkerTokenDep,
) -> dict[str, Any]:
    """Return the full request/response for one captured exchange."""
    headers: dict[str, str] = {}
    if worker_token:
        headers["X-Kairos-Worker-Token"] = worker_token
    try:
        with _proxy_client() as client:
            response = client.get(
                f"{settings.proxy_url.rstrip('/')}/proxy/traffic/{exchange_id}",
                headers=headers,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"egress proxy unreachable: {type(exc).__name__}",
        ) from exc
    if response.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"proxy exchange {exchange_id!r} not found",
        )
    if response.status_code >= 400:
        raise HTTPException(
            status_code=response.status_code,
            detail=response.text,
        )
    try:
        payload = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="egress proxy returned invalid JSON",
        ) from exc
    return ProxyExchange.model_validate(payload).model_dump(mode="json")
