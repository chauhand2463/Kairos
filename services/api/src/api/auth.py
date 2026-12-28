"""Token authentication for the local Application API."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from starlette.requests import HTTPConnection

from api.deps import get_settings
from api.settings import Settings
from contracts.api_models import ApiError


def api_error(
    status_code: int, code: str, message: str, *, details: dict[str, str] | None = None
) -> HTTPException:
    """Build an HTTPException whose detail is the shared ApiError contract."""

    error = ApiError(code=code, message=message, details=dict(details or {}))
    return HTTPException(status_code=status_code, detail=error.model_dump(mode="json"))


def token_from_header(connection: HTTPConnection) -> str | None:
    """Read the token of a request or WebSocket. Never from the URL: URLs are logged."""

    header = connection.headers.get("Authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    return header[7:].strip() or None


def _matches(expected: str | None, candidate: str | None) -> bool:
    """Constant-time token comparison; an unconfigured token denies all requests."""

    if not candidate or not expected:
        return False
    return hmac.compare_digest(candidate.encode(), expected.encode())


def token_matches(settings: Settings, candidate: str | None) -> bool:
    return _matches(settings.api_token, candidate)


def require_api_token(
    request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> None:
    """Dependency for every non-public HTTP endpoint."""

    if not token_matches(settings, token_from_header(request)):
        raise api_error(status.HTTP_401_UNAUTHORIZED, "UNAUTHORIZED", "valid API token required")


def require_proxy_token(
    request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> None:
    """Only the egress proxy's own token. The operator token does not open these routes."""

    if not _matches(settings.proxy_api_token, token_from_header(request)):
        raise api_error(
            status.HTTP_401_UNAUTHORIZED, "UNAUTHORIZED", "proxy API token required"
        )
