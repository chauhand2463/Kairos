"""Shared API error mapping so every app instance returns the same contract."""

from __future__ import annotations

import logging
from typing import Final

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from aihacker_database import InvalidTransition, RecordNotFound
from contracts.api_models import ApiError

_LOGGER: Final = logging.getLogger(__name__)


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=ApiError(code=code, message=message).model_dump(mode="json"),
    )


def install_error_handlers(app: FastAPI, *, logger: logging.Logger | None = None) -> None:
    """Install the shared ApiError handlers on an API or unit-test app."""

    log = logger or _LOGGER

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict) and {"code", "message"} <= detail.keys():
            return JSONResponse(status_code=exc.status_code, content=detail)
        return error_response(exc.status_code, "HTTP_ERROR", str(detail))

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        # Raw validation input may contain credentials; never echo it.
        return error_response(422, "VALIDATION_ERROR", "request failed contract validation")

    @app.exception_handler(RecordNotFound)
    async def not_found_handler(_request: Request, exc: RecordNotFound) -> JSONResponse:
        return error_response(404, "NOT_FOUND", str(exc))

    @app.exception_handler(InvalidTransition)
    async def transition_handler(_request: Request, exc: InvalidTransition) -> JSONResponse:
        return error_response(409, "INVALID_TRANSITION", str(exc))

    @app.exception_handler(ValueError)
    async def value_error_handler(_request: Request, exc: ValueError) -> JSONResponse:
        return error_response(422, "VALUE_ERROR", str(exc))

    @app.exception_handler(Exception)
    async def unexpected_handler(_request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled API error: %s", type(exc).__name__)
        return error_response(500, "INTERNAL_ERROR", "internal error")
