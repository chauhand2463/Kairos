"""Endpoints only the tool gateway may call (ADR 016, ADR 017).

The gateway has its own credential. It is not the API token, so a compromised
gateway cannot start assessments or read evidence. The gateway also relays the
tool runner, which adds a credential of its own.
"""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from starlette.requests import HTTPConnection

from api.deps import get_gateway_service, get_settings, get_tool_run_service
from api.middleware import GATEWAY_TOKEN_HEADER, is_gateway_token
from api.services.gateway_service import GatewayService, GrantRejected
from api.services.tool_run_service import ToolRunService
from contracts.gateway import GatewayQuestion, GatewayResult, GatewaySession, GatewayVerdict
from contracts.runner import ToolJob, ToolJobResult


def _authorized(connection: HTTPConnection) -> None:
    token = connection.headers.get(GATEWAY_TOKEN_HEADER)
    if not is_gateway_token(token, get_settings(connection)):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="unauthorized")


def _authorized_runner(
    connection: HTTPConnection,
    x_kairos_runner_token: Annotated[str, Header(max_length=200)] = "",
) -> None:
    expected = get_settings(connection).runner_token
    if not expected or not hmac.compare_digest(
        expected.encode("utf-8"), x_kairos_runner_token.encode("utf-8")
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="unauthorized")


router = APIRouter(prefix="/gateway", tags=["gateway"], dependencies=[Depends(_authorized)])
ServiceDep = Annotated[GatewayService, Depends(get_gateway_service)]
RunServiceDep = Annotated[ToolRunService, Depends(get_tool_run_service)]
RunnerAuth = Depends(_authorized_runner)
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


@router.post("/runner/claim", dependencies=[RunnerAuth], response_model=ToolJob | None)
def claim(service: RunServiceDep, response: Response) -> ToolJob | Response:
    """Hand out the next job. Its grant travels in a header, never in the body."""

    claimed = service.claim()
    if claimed is None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    response.headers["X-Kairos-Tool-Grant"] = claimed.token
    return claimed.job


@router.post("/runner/results", dependencies=[RunnerAuth], status_code=status.HTTP_204_NO_CONTENT)
def finish(result: ToolJobResult, service: RunServiceDep, x_kairos_tool_grant: GrantHeader) -> None:
    try:
        service.finish(x_kairos_tool_grant, result)
    except GrantRejected as exc:
        raise _forbidden(exc) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
