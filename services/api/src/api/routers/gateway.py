"""Endpoints only the tool gateway may call (ADR 016).

The gateway has its own credential. It is not the API token, so a compromised
gateway cannot start assessments or read evidence.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, status
from starlette.requests import HTTPConnection

from api.deps import get_gateway_service, get_settings
from api.middleware import GATEWAY_TOKEN_HEADER, is_gateway_token
from api.services.gateway_service import GatewayService, GrantRejected
from contracts.gateway import GatewayQuestion, GatewayResult, GatewaySession, GatewayVerdict


def _authorized(connection: HTTPConnection) -> None:
    token = connection.headers.get(GATEWAY_TOKEN_HEADER)
    if not is_gateway_token(token, get_settings(connection)):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="unauthorized")


router = APIRouter(prefix="/gateway", tags=["gateway"], dependencies=[Depends(_authorized)])
ServiceDep = Annotated[GatewayService, Depends(get_gateway_service)]
GrantHeader = Annotated[str, Header(alias="X-Kairos-Tool-Grant", min_length=20, max_length=200)]


def _forbidden(exc: GrantRejected) -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, detail=str(exc))


@router.get("/session")
def session(service: ServiceDep, x_kairos_tool_grant: GrantHeader) -> GatewaySession:
    try:
        return service.session(x_kairos_tool_grant)
    except GrantRejected as exc:
        raise _forbidden(exc) from exc


@router.post("/decisions")
def decide(
    question: GatewayQuestion, service: ServiceDep, x_kairos_tool_grant: GrantHeader
) -> GatewayVerdict:
    try:
        return service.decide(x_kairos_tool_grant, question)
    except GrantRejected as exc:
        raise _forbidden(exc) from exc


@router.post("/results", status_code=status.HTTP_204_NO_CONTENT)
def record(result: GatewayResult, service: ServiceDep, x_kairos_tool_grant: GrantHeader) -> None:
    try:
        service.record(x_kairos_tool_grant, result)
    except GrantRejected as exc:
        raise _forbidden(exc) from exc
