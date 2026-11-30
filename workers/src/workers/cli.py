"""CLI entry points for the worker and egress proxy."""

from __future__ import annotations

import uvicorn

from workers.control import create_worker_app
from workers.egress_proxy import create_proxy_app
from workers.settings import WorkerSettings


def worker_main() -> None:
    settings = WorkerSettings.from_env()
    uvicorn.run(
        create_worker_app(settings),
        host=settings.host,
        port=settings.worker_port,
        log_level="info",
    )


def proxy_main() -> None:
    settings = WorkerSettings.from_env()
    uvicorn.run(
        create_proxy_app(settings),
        host=settings.proxy_host,
        port=settings.proxy_port,
        log_level="info",
    )
