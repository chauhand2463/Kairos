"""CLI entry point for the local durable runner."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from evidence.object_store import LocalContentObjectStore

from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory
from orchestrator.ai_context import StoredContextResolver
from orchestrator.model_provider import DEFAULT_MODEL_TASK_KIND, build_configured_model_provider
from orchestrator.runner import Phase1Runner
from orchestrator.settings import RunnerSettings
from orchestrator.tracing import LangfuseTracer
from orchestrator.worker_client import WorkerClient


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kairos-runner")
    parser.add_argument("--once", action="store_true", help="process one polling pass and exit")
    args = parser.parse_args(argv)
    settings = RunnerSettings.from_env()
    engine = make_engine(settings.database_url)
    factory = UnitOfWorkFactory(make_session_factory(engine))
    worker = WorkerClient(
        settings.worker_url,
        settings.worker_token,
        timeout=settings.worker_timeout_seconds,
        signing_key=settings.token_signing_key,
        proxy_token_ttl_seconds=settings.proxy_token_ttl_seconds,
    )
    objects = LocalContentObjectStore(settings.object_root)
    runner = Phase1Runner(
        factory,
        worker,
        object_store=objects,
        model_provider=build_configured_model_provider(
            task_kind=DEFAULT_MODEL_TASK_KIND, context_resolver=StoredContextResolver(objects)
        ),
        tracer=LangfuseTracer.from_env(),
    )
    if args.once:
        print(f"advanced={runner.run_once()}")
        return 0
    runner.run_forever(poll_seconds=settings.poll_seconds)
    return 0
