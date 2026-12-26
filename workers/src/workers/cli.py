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


def browser_worker_main() -> None:
    """Run the browser worker.

    Requires the ``browser`` optional dependency (playwright) and a configured
    browser backend (Obscura CDP or Playwright Chromium). Without a backend the
    worker cannot connect and exits with an error rather than faking results.
    """

    import logging

    import anyio

    from workers.browser import BackendUnavailable, BrowserWorker

    logging.basicConfig(level=logging.INFO)

    async def run() -> None:
        worker = BrowserWorker()
        try:
            await worker.start()
        except BackendUnavailable as exc:
            raise SystemExit(f"browser worker cannot start: {exc}") from exc
        finally:
            await worker.stop()

    anyio.run(run)
