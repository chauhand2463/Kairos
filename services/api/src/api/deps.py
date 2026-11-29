"""FastAPI dependencies backed by application state."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from evidence.object_store import LocalContentObjectStore
from fastapi import Request
from policy_engine.secrets import EncryptedLocalSecretStore

from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory
from api.settings import Settings
from contracts.interfaces import ObjectStore

if TYPE_CHECKING:
    from api.event_hub import EventHub
    from api.services.assessment_service import AssessmentService


def get_settings(request: Request) -> Settings:
    return cast("Settings", request.app.state.settings)


def get_uow_factory(request: Request) -> UnitOfWorkFactory:
    return cast("UnitOfWorkFactory", request.app.state.uow_factory)


def get_object_store(request: Request) -> ObjectStore:
    return cast("ObjectStore", request.app.state.object_store)


def get_secret_store(request: Request) -> EncryptedLocalSecretStore:
    return cast("EncryptedLocalSecretStore", request.app.state.secret_store)


def get_event_hub(request: Request) -> EventHub:
    return cast("EventHub", request.app.state.event_hub)


def get_assessment_service(request: Request) -> AssessmentService:
    return cast("AssessmentService", request.app.state.assessment_service)


def build_runtime(settings: Settings) -> dict[str, object]:
    """Create shared runtime resources once, when the app starts."""

    from api.event_hub import EventHub
    from api.services.assessment_service import AssessmentService

    engine = make_engine(settings.database_url)
    session_factory = make_session_factory(engine)
    uow_factory = UnitOfWorkFactory(session_factory)
    object_store = LocalContentObjectStore(settings.object_root)
    secret_store = EncryptedLocalSecretStore(settings.vault_path, settings.vault_key_path)
    event_hub = EventHub(uow_factory, settings.event_poll_interval)
    service = AssessmentService(uow_factory, secret_store, object_store)
    return {
        "engine": engine,
        "uow_factory": uow_factory,
        "object_store": object_store,
        "secret_store": secret_store,
        "event_hub": event_hub,
        "assessment_service": service,
    }
