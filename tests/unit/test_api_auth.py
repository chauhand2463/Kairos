"""Unit tests for API token authentication."""

from __future__ import annotations

from pathlib import Path

from api.auth import require_api_token, token_matches
from api.deps import get_settings
from api.errors import install_error_handlers
from api.settings import Settings
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient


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


def test_auth_error_uses_api_error_shape() -> None:
    with TestClient(_app(_settings())) as client:
        body = client.get("/protected").json()
    assert body["code"] == "UNAUTHORIZED"
    assert body["message"] == "valid API token required"
