"""Unit tests for API token authentication."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from api.auth import require_api_token, token_matches
from api.deps import get_settings
from api.errors import install_error_handlers
from api.settings import Settings
from fastapi import Depends, FastAPI, WebSocket
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict


class _ValidationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


def _settings(token: str | None = "unit-token") -> Settings:
    return Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        api_token=token,
        token_file=Path("unused-token"),
        vault_path=Path("unused-vault"),
        vault_key_path=Path("unused-key"),
        object_root=Path("unused-objects"),
        worker_url="http://127.0.0.1:9",
        worker_token=None,
    )


def _app(settings: Settings) -> FastAPI:
    app = FastAPI()
    app.state.settings = settings
    app.dependency_overrides[get_settings] = lambda: settings
    install_error_handlers(app)

    @app.get("/protected", dependencies=[Depends(require_api_token)])
    def protected() -> dict[str, str]:
        return {"ok": "true"}

    return app


def test_token_match_is_constant_time_and_denies_unconfigured() -> None:
    assert token_matches(_settings(), "unit-token")
    assert not token_matches(_settings(), "wrong")
    assert not token_matches(_settings(), "\u00fcnit-token")
    assert not token_matches(_settings(), None)
    assert not token_matches(_settings(None), "unit-token")


def test_protected_route_requires_bearer_token() -> None:
    with TestClient(_app(_settings())) as client:
        assert client.get("/protected").status_code == 401
        assert (
            client.get("/protected", headers={"Authorization": "Bearer wrong"}).status_code == 401
        )
        response = client.get("/protected", headers={"Authorization": "Bearer unit-token"})
        assert response.status_code == 200
        assert response.json() == {"ok": "true"}


def test_websocket_dependency_resolves_settings() -> None:
    app = FastAPI()
    app.state.settings = _settings()

    @app.get("/http")
    def http(settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, str | None]:
        return {"token": settings.api_token}

    @app.websocket("/ws")
    async def ws(
        websocket: WebSocket, settings: Annotated[Settings, Depends(get_settings)]
    ) -> None:
        await websocket.accept()
        await websocket.send_json({"token": settings.api_token})
        await websocket.close()

    with TestClient(app) as client:
        assert client.get("/http").json() == {"token": "unit-token"}
        with client.websocket_connect("/ws") as websocket:
            assert websocket.receive_json() == {"token": "unit-token"}


def test_auth_error_uses_api_error_shape() -> None:
    with TestClient(_app(_settings())) as client:
        body = client.get("/protected").json()
    assert body["code"] == "UNAUTHORIZED"
    assert body["message"] == "valid API token required"


def test_validation_error_names_fields_without_echoing_input() -> None:
    app = _app(_settings())

    @app.post("/submit")
    def submit(payload: _ValidationPayload) -> dict[str, str]:
        return {"name": payload.name}

    with TestClient(app) as client:
        response = client.post("/submit", json={"name": "ok", "extra": "hunter2-token-value"})
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == "VALIDATION_ERROR"
    assert "extra" in body["message"]
    assert "hunter2-token-value" not in body["message"]
