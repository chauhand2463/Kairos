"""Unit tests for the post-deploy public API smoke checks."""

from __future__ import annotations

import httpx
import pytest
from scripts.check_public_api import CheckFailure, run_checks


def _client(handler: object) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]


def _healthy(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/healthz":
        return httpx.Response(200, json={"status": "ok"})
    if request.url.path == "/readyz":
        return httpx.Response(200, json={"ready": True, "checks": {"database": True}})
    if request.url.path == "/health":
        return httpx.Response(200, json={"status": "ok"})
    if request.url.path == "/assessments":
        if request.headers.get("authorization") == "Bearer good-token":
            return httpx.Response(200, json={"items": [], "total": 0})
        return httpx.Response(401, json={"code": "UNAUTHORIZED"})
    return httpx.Response(404)


def test_healthy_deployment_passes_all_checks() -> None:
    with _client(_healthy) as client:
        results = run_checks("https://api.example.test/", "good-token", client)
    names = [result.name for result in results]
    assert names == [
        "liveness",
        "readiness",
        "health",
        "auth_required",
        "authenticated_read",
    ]


def test_not_ready_is_a_hard_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/readyz":
            return httpx.Response(503, json={"ready": False, "checks": {"database": False}})
        return _healthy(request)

    with _client(handler) as client, pytest.raises(CheckFailure, match="readiness"):
        run_checks("https://api.example.test", "good-token", client)


def test_authentication_regression_is_a_hard_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/assessments":
            return httpx.Response(200, json={"items": [], "total": 0})
        return _healthy(request)

    with _client(handler) as client, pytest.raises(CheckFailure, match="authentication"):
        run_checks("https://api.example.test", "good-token", client)


def test_bad_token_is_a_hard_failure() -> None:
    with _client(_healthy) as client, pytest.raises(CheckFailure, match="authenticated read"):
        run_checks("https://api.example.test", "wrong-token", client)


def test_redirects_are_not_followed_as_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://elsewhere.example.test"})

    with _client(handler) as client, pytest.raises(CheckFailure, match="liveness"):
        run_checks("https://api.example.test", "good-token", client)
