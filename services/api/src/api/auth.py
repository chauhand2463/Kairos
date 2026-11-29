"""Token authentication for the local Application API."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Depends, HTTPException, Request, WebSocket, status

from api.deps import get_settings
from api.settings import Settings
from contracts.api_models import ApiError


def api_error(
    status_code: int, code: str, message: str, *, details: dict[str, str] | None = None
) -> HTTPException:
    """Build an HTTPException whose detail is the shared ApiError contract."""

    error = ApiError(code=code, message=message, details=dict(details or {}))
    return HTTPException(status_code=status_code, detail=error.model_dump(mode="json"))


def token_from_header(request: Request) -> str | None:
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    return header[7:].strip() or None


def token_from_query(websocket: WebSocket) -> str | None:
    return websocket.query_params.get("token") or None


def token_matches(settings: Settings, candidate: str | None) -> bool:
    """Constant-time token comparison; unconfigured tokens deny all requests."""

    if not candidate or not settings.api_token:
        return False
    return hmac.compare_digest(candidate, settings.api_token)


def require_api_token(
    request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> None:
    """Dependency for every non-public HTTP endpoint."""

    if not token_matches(settings, token_from_header(request)):
        raise api_error(status.HTTP_401_UNAUTHORIZED, "UNAUTHORIZED", "valid API token required")


def require_ws_token(
    websocket: WebSocket, settings: Annotated[Settings, Depends(get_settings)]
) -> None:
    """WebSocket variant; the token is passed in the query string."""

    if not token_matches(settings, token_from_query(websocket)):
        raise api_error(status.HTTP_401_UNAUTHORIZED, "UNAUTHORIZED", "valid API token required")
