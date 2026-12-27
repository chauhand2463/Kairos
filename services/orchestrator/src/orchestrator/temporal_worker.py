"""Temporal workflow worker and durable workflow reconciler CLI."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor

from evidence.object_store import LocalContentObjectStore
from temporalio.client import Client
from temporalio.worker import Worker

from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory
from contracts.enums import AssessmentState
from orchestrator.ai_context import StoredContextResolver
from orchestrator.model_provider import (
    DEFAULT_MODEL_TASK_KIND,
    build_configured_model_provider,
)
from orchestrator.runner import Phase1Runner
from orchestrator.settings import RunnerSettings
from orchestrator.temporal_activities import AssessmentActivities
from orchestrator.temporal_workflow import DEFAULT_POLL_SECONDS, AssessmentWorkflow
from orchestrator.tracing import LangfuseTracer
from orchestrator.worker_client import WorkerClient
from orchestrator.workflow_engine import ensure_assessment_workflow

logger = logging.getLogger(__name__)

_STARTABLE_STATES = frozenset(
    {
        AssessmentState.PREFLIGHT,
        AssessmentState.AUTHORIZED,
        AssessmentState.DISCOVERY,
        AssessmentState.EXECUTION,
    }
)


async def reconcile_once(
    client: Client,
    uow_factory: UnitOfWorkFactory,
    *,
    task_queue: str,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    limit: int = 200,
) -> int:
    """Start missing workflows for every started, non-terminal assessment."""

    with uow_factory() as unit:
        rows = unit.assessments.list_active(limit=limit)
    started = 0
    for row in rows:
        if row.assessment.state not in _STARTABLE_STATES:
            continue
        await ensure_assessment_workflow(
            client,
            row.assessment.assessment_id,
            task_queue=task_queue,
            poll_seconds=poll_seconds,
            db_paused=row.paused,
        )
        started += 1
    return started


async def reconcile_loop(
    client: Client,
    uow_factory: UnitOfWorkFactory,
    *,
    task_queue: str,
    poll_seconds: float,
    interval_seconds: float,
) -> None:
    while True:
        try:
            await reconcile_once(
                client,
                uow_factory,
                task_queue=task_queue,
                poll_seconds=poll_seconds,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("temporal reconciler pass failed", exc_info=True)
        await asyncio.sleep(interval_seconds)


def _build_runner(settings: RunnerSettings) -> tuple[UnitOfWorkFactory, Phase1Runner]:
    engine = make_engine(settings.database_url)
    factory = UnitOfWorkFactory(make_session_factory(engine))
    worker_client = WorkerClient(
        settings.worker_url,
        settings.worker_token,
        timeout=settings.worker_timeout_seconds,
        signing_key=settings.token_signing_key,
        proxy_token_ttl_seconds=settings.proxy_token_ttl_seconds,
    )
    objects = LocalContentObjectStore(settings.object_root)
    runner = Phase1Runner(
        factory,
        worker_client,
        object_store=objects,
        model_provider=build_configured_model_provider(
            task_kind=DEFAULT_MODEL_TASK_KIND, context_resolver=StoredContextResolver(objects)
        ),
        tracer=LangfuseTracer.from_env(),
    )
    return factory, runner


async def run_temporal_worker(settings: RunnerSettings) -> None:
    if not settings.temporal_address:
        raise RuntimeError("KAIROS_TEMPORAL_ADDRESS is required for the Temporal worker")
    factory, runner = _build_runner(settings)
    activities = AssessmentActivities(runner, factory)
    client = await Client.connect(
        settings.temporal_address,
        namespace=settings.temporal_namespace,
    )
    reconciler = asyncio.create_task(
        reconcile_loop(
            client,
            factory,
            task_queue=settings.temporal_task_queue,
            poll_seconds=DEFAULT_POLL_SECONDS,
            interval_seconds=settings.reconcile_seconds,
        ),
        name="kairos-temporal-reconciler",
    )
    executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="kairos-activity")
    worker = Worker(
        client,
        task_queue=settings.temporal_task_queue,
        workflows=[AssessmentWorkflow],
        activities=[activities.advance_assessment, activities.record_cancellation],
        activity_executor=executor,
    )
    try:
        await worker.run()
    finally:
        reconciler.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await reconciler
        executor.shutdown(wait=False, cancel_futures=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kairos-workflow-worker")
    parser.add_argument(
        "--reconcile-once",
        action="store_true",
        help="start workflows for active assessments once and exit",
    )
    args = parser.parse_args(argv)
    settings = RunnerSettings.from_env()
    if args.reconcile_once:
        if not settings.temporal_address:
            print("KAIROS_TEMPORAL_ADDRESS is required")
            return 2
        factory, _ = _build_runner(settings)

        async def _once() -> int:
            client = await Client.connect(
                settings.temporal_address or "",
                namespace=settings.temporal_namespace,
            )
            return await reconcile_once(
                client,
                factory,
                task_queue=settings.temporal_task_queue,
                poll_seconds=DEFAULT_POLL_SECONDS,
            )

        count = asyncio.run(_once())
        print(f"reconciled={count}")
        return 0
    logging.basicConfig(level=logging.INFO)
    try:
        asyncio.run(run_temporal_worker(settings))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
