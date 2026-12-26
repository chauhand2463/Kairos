"""Transport hardening tests: rate limits, body caps, headers and readiness."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import Any

from api.middleware import (
    RequestSizeLimitMiddleware,
    TokenBucketLimiter,
    client_identity,
    install_hardening,
)
from api.routers import health as health_router
from api.settings import Settings
from fastapi import FastAPI
from fastapi.testclient import TestClient

from contracts.api_models import ApiError


def _settings(**overrides: Any) -> Settings:
    base = Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        api_token="unit-token",
        token_file=Path("unused-token"),
        vault_path=Path("unused-vault"),
        vault_key_path=Path("unused-key"),
        object_root=Path("unused-objects"),
        worker_url="http://127.0.0.1:9",
        worker_token=None,
    )
    return replace(base, **overrides)


def _app(settings: Settings) -> FastAPI:
    app = FastAPI()

    @app.get("/ping")
    def ping() -> dict[str, str]:
        return {"ok": "true"}

    @app.post("/submit")
    def submit() -> dict[str, str]:
        return {"ok": "true"}

    @app.get("/healthz")
    @app.get("/health")
    @app.get("/readyz")
    def health() -> dict[str, str]:
        return {"ok": "true"}

    install_hardening(app, settings)
    return app


def test_token_bucket_allows_burst_then_denies_with_retry() -> None:
    limiter = TokenBucketLimiter(per_minute=60, burst=2)
    assert limiter.check("client", now=0.0) is None
    assert limiter.check("client", now=0.0) is None
    retry_after = limiter.check("client", now=0.0)
    assert retry_after is not None
    assert retry_after >= 1.0
    # One token refills each second at 60/minute.
    assert limiter.check("client", now=1.0) is None


def test_rate_limit_returns_429_with_api_error_and_retry_after() -> None:
    settings = _settings(rate_limit_per_minute=1, rate_limit_burst=1)
    with TestClient(_app(settings)) as client:
        assert client.get("/ping").status_code == 200
        blocked = client.get("/ping")
        assert blocked.status_code == 429
        assert blocked.headers["retry-after"].isdigit()
        body = ApiError.model_validate(blocked.json())
        assert body.code == "RATE_LIMITED"


def test_only_liveness_is_exempt_from_rate_limiting() -> None:
    settings = _settings(rate_limit_per_minute=1, rate_limit_burst=1)
    with TestClient(_app(settings)) as client:
        assert {client.get("/healthz").status_code for _ in range(5)} == {200}
        assert client.get("/health").status_code == 200
        assert client.get("/health").status_code == 429
        assert client.get("/readyz").status_code == 429


def test_rate_limit_cannot_be_bypassed_by_rotating_bearer_tokens() -> None:
    settings = _settings(rate_limit_per_minute=1, rate_limit_burst=1)
    with TestClient(_app(settings)) as client:
        first = client.get("/ping", headers={"Authorization": "Bearer token-one"})
        second = client.get("/ping", headers={"Authorization": "Bearer token-two"})
    assert first.status_code == 200
    assert second.status_code == 429


def test_request_size_limit_rejects_oversized_body() -> None:
    settings = _settings(max_request_bytes=32)
    with TestClient(_app(settings)) as client:
        response = client.post("/submit", content=b"x" * 64)
    assert response.status_code == 413
    assert response.json()["code"] == "PAYLOAD_TOO_LARGE"


def test_request_size_limit_allows_small_body() -> None:
    settings = _settings(max_request_bytes=64)
    with TestClient(_app(settings)) as client:
        response = client.post("/submit", content=b"x" * 8)
    assert response.status_code == 200


def test_write_without_content_length_is_rejected() -> None:
    app = FastAPI()

    @app.post("/submit")
    def submit() -> dict[str, str]:
        return {"ok": "true"}

    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=1024)

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"payload", "more_body": False}

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/submit",
        "raw_path": b"/submit",
        "query_string": b"",
        "root_path": "",
        "headers": [],
        "client": ("127.0.0.1", 1234),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))

    assert sent[0]["status"] == 411


def test_security_headers_are_added_to_responses() -> None:
    with TestClient(_app(_settings())) as client:
        response = client.get("/ping")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"


def test_forwarded_for_is_ignored_unless_explicitly_trusted() -> None:
    untrusted = _settings(trust_forwarded_for=False)
    trusted = _settings(trust_forwarded_for=True)
    scope = {
        "type": "http",
        "headers": [(b"cf-connecting-ip", b"203.0.113.9")],
        "client": ("10.0.0.1", 1234),
    }
    assert client_identity(scope, untrusted) == "10.0.0.1"
    assert client_identity(scope, trusted) == "203.0.113.9"


def test_liveness_does_not_touch_dependencies() -> None:
    report = health_router.liveness(settings=_settings(version="9.9.9"))
    assert report.status == "ok"
    assert report.version == "9.9.9"


class _BrokenUnit:
    class session:
        @staticmethod
        def execute(_statement: Any) -> None:
            raise RuntimeError("database down")


class _BrokenUnitOfWork:
    def __enter__(self) -> _BrokenUnit:
        return _BrokenUnit()

    def __exit__(self, *exc_info: object) -> None:
        return None


def test_readiness_fails_closed_when_the_database_is_unavailable(tmp_path: Path) -> None:
    settings = _settings(object_root=tmp_path)
    response = health_router.readiness(
        settings=settings,
        uow_factory=lambda: _BrokenUnitOfWork(),  # type: ignore[arg-type]
    )
    assert response.status_code == 503
    body = response.body.decode("utf-8")
    assert "not_ready" in body
    assert "database" in body
