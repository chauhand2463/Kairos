"""FastAPI dependencies backed by application state."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from evidence.object_store import LocalContentObjectStore
from policy_engine.secrets import EncryptedLocalSecretStore
from starlette.requests import HTTPConnection

from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory
from api.settings import Settings
from contracts.interfaces import ObjectStore

if TYPE_CHECKING:
    from api.event_hub import EventHub
    from api.services.assessment_service import AssessmentService
    from api.services.gateway_service import GatewayService
    from api.services.report_service import ReportService
    from api.services.tool_run_service import ToolRunService


def get_settings(connection: HTTPConnection) -> Settings:
    return cast("Settings", connection.app.state.settings)


def get_uow_factory(connection: HTTPConnection) -> UnitOfWorkFactory:
    return cast("UnitOfWorkFactory", connection.app.state.uow_factory)


def get_object_store(connection: HTTPConnection) -> ObjectStore:
    return cast("ObjectStore", connection.app.state.object_store)


def get_secret_store(connection: HTTPConnection) -> EncryptedLocalSecretStore:
    return cast("EncryptedLocalSecretStore", connection.app.state.secret_store)


def get_event_hub(connection: HTTPConnection) -> EventHub:
    return cast("EventHub", connection.app.state.event_hub)


def get_assessment_service(connection: HTTPConnection) -> AssessmentService:
    return cast("AssessmentService", connection.app.state.assessment_service)


def get_worker_token(connection: HTTPConnection) -> str | None:
    return cast("Settings", connection.app.state.settings).worker_token


def get_report_service(connection: HTTPConnection) -> ReportService:
    return cast("ReportService", connection.app.state.report_service)


def get_gateway_service(connection: HTTPConnection) -> GatewayService:
    return cast("GatewayService", connection.app.state.gateway_service)


def get_tool_run_service(connection: HTTPConnection) -> ToolRunService:
    return cast("ToolRunService", connection.app.state.tool_run_service)


def build_runtime(settings: Settings) -> dict[str, object]:
    """Create shared runtime resources once, when the app starts."""

    from api.event_hub import EventHub
    from api.services.assessment_service import AssessmentService
    from api.services.gateway_service import GatewayService
    from api.services.report_service import ReportService
    from api.services.tool_run_service import ToolRunService
    from contracts.interfaces import WorkflowEngine

    engine = make_engine(settings.database_url)
    session_factory = make_session_factory(engine)
    uow_factory = UnitOfWorkFactory(session_factory)
    object_store = LocalContentObjectStore(settings.object_root)
    secret_store = EncryptedLocalSecretStore(settings.vault_path, settings.vault_key_path)
    event_hub = EventHub(uow_factory, settings.event_poll_interval)
    workflow_engine: WorkflowEngine | None = None
    if settings.workflow_engine == "temporal":
        from orchestrator.workflow_engine import TemporalWorkflowEngine

        workflow_engine = TemporalWorkflowEngine(
            settings.temporal_address or "",
            namespace=settings.temporal_namespace,
            task_queue=settings.temporal_task_queue,
            poll_seconds=settings.temporal_poll_seconds,
            timeout_seconds=settings.temporal_timeout_seconds,
        )
    service = AssessmentService(
        uow_factory,
        secret_store,
        object_store,
        workflow_engine=workflow_engine,
        settings=settings,
        lab_networks=settings.lab_networks,
    )
    report_service = ReportService(uow_factory, object_store)
    gateway_service = GatewayService(uow_factory)
    return {
        "engine": engine,
        "uow_factory": uow_factory,
        "object_store": object_store,
        "secret_store": secret_store,
        "event_hub": event_hub,
        "workflow_engine": workflow_engine,
        "assessment_service": service,
        "report_service": report_service,
        "gateway_service": gateway_service,
        "tool_run_service": ToolRunService(uow_factory, gateway_service, object_store),
    }
