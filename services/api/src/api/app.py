"""FastAPI application factory for the local Application API."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import cast

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.engine import Engine

from api.deps import build_runtime
from api.errors import install_error_handlers
from api.event_hub import EventHub
from api.routers import assessments, audit, events, evidence, health
from api.settings import Settings

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the API with shared runtime resources attached to app.state."""

    resolved = settings or Settings.from_env()
    runtime = build_runtime(resolved)
    engine = cast("Engine", runtime["engine"])

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        hub = cast("EventHub", app.state.event_hub)
        await hub.start()
        try:
            yield
        finally:
            await hub.stop()
            engine.dispose()

    app = FastAPI(
        title="KAIROS Application API",
        version=resolved.version,
        description="Local, token-authenticated control plane for black-box assessments.",
        lifespan=lifespan,
    )
    app.state.settings = resolved
    for key, value in runtime.items():
        setattr(app.state, key, value)

    if resolved.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved.cors_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )

    app.include_router(health.router)
    app.include_router(assessments.router)
    app.include_router(events.router)
    app.include_router(evidence.router)
    app.include_router(audit.router)

    install_error_handlers(app, logger=logger)
    return app
