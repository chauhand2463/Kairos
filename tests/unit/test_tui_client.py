"""TUI client tests: transport failures stay inside the client boundary."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from textual.widgets import Button, Input, Static
from tui.app import ConfirmStartScreen, KairosApp, PolicyCheckScreen
from tui.client import FakeKairosClient, HttpKairosClient, KairosClientError

from contracts.api_models import CreateAssessmentRequest
from contracts.enums import AssessmentState


def _client(handler: Any) -> HttpKairosClient:
    client = HttpKairosClient("http://api.invalid", "unit-token")
    client._client = httpx.Client(
        base_url="http://api.invalid",
        transport=httpx.MockTransport(handler),
        timeout=1.0,
    )
    return client


def test_connect_error_is_mapped_without_leaking_headers() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unit-token-must-not-leak")

    with pytest.raises(KairosClientError, match="unreachable") as raised:
        _client(handler).health()
    assert "unit-token-must-not-leak" not in str(raised.value)


def test_timeout_is_mapped() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow")

    with pytest.raises(KairosClientError, match="timed out"):
        _client(handler).health()


def test_api_error_shape_is_preserved() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"code": "UNAUTHORIZED", "message": "token rejected", "details": {}},
        )

    with pytest.raises(KairosClientError, match="UNAUTHORIZED: token rejected"):
        _client(handler).health()


def test_invalid_json_is_mapped() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    with pytest.raises(KairosClientError, match="invalid JSON"):
        _client(handler).health()


def test_invalid_dto_payload_is_mapped() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    with pytest.raises(KairosClientError, match="invalid SystemHealth response"):
        _client(handler).health()


def test_missing_token_does_not_prevent_client_construction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("KAIROS_API_TOKEN", "")
    monkeypatch.setenv("KAIROS_API_TOKEN_FILE", str(tmp_path / "missing-token"))
    monkeypatch.setenv("KAIROS_API_URL", "http://api.invalid")

    assert isinstance(HttpKairosClient.from_env(), HttpKairosClient)


@pytest.mark.asyncio
async def test_app_renders_unavailable_banner_when_api_is_down() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    app = KairosApp(client=_client(handler))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        banner = app.query_one("#health-banner", Static)
        assert "API UNAVAILABLE" in banner.content


@pytest.mark.asyncio
async def test_create_form_validation_errors_do_not_render_as_markup() -> None:
    """Pydantic detail contains brackets and must not be parsed as Rich markup."""
    client = FakeKairosClient()
    app = KairosApp(client=client)
    async with app.run_test(size=(120, 40), notifications=True) as pilot:
        await pilot.pause()
        app.query_one("#create-name", Input).value = ""
        app.query_one("#create-origin", Input).value = ""
        app.query_one("#create-approver", Input).value = ""

        # This used to raise MarkupError on 'input_value=' inside the toast.
        app._create_from_form()
        await pilot.pause()

        assert client.list_assessments().total == 0
        assert app.query_one("#create-name", Input).value == ""
        notifications = list(app._notifications)
        assert notifications
        assert any("validation error" in item.message for item in notifications)
        assert all(item.markup is False for item in notifications)


@pytest.mark.asyncio
async def test_start_requires_typed_authorized_hostname_confirmation() -> None:
    client = FakeKairosClient()
    detail = client.create(
        CreateAssessmentRequest(
            name="Confirmation test",
            target_origins=["http://aegis-shop:8000"],
            allowed_paths=["/"],
            approved_by="security-owner",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    assessment_id = detail.assessment.assessment_id
    app = KairosApp(client=client)
    async with app.run_test(size=(120, 40), notifications=True) as pilot:
        await pilot.pause()
        await pilot.press("s")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmStartScreen)

        screen = app.screen
        assert isinstance(screen, ConfirmStartScreen)
        host_input = screen.query_one("#confirm-hostname", Input)
        start_button = screen.query_one("#confirm-start", Button)
        host_input.value = "wrong-host"
        start_button.press()
        await pilot.pause()
        assert client.get_assessment(assessment_id).assessment.state is AssessmentState.CREATED
        assert isinstance(app.screen, ConfirmStartScreen)

        host_input.value = "aegis-shop"
        start_button.press()
        await pilot.pause()
        await pilot.pause()
        await pilot.pause()
        assert client.get_assessment(assessment_id).assessment.state is AssessmentState.PREFLIGHT


@pytest.mark.asyncio
async def test_policy_check_modal_shows_deny_for_out_of_scope_target() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client)
    async with app.run_test(size=(120, 40), notifications=True) as pilot:
        await pilot.pause()
        await pilot.press("k")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, PolicyCheckScreen)
        screen.query_one("#policy-origin", Input).value = "http://outside.example:80"
        screen.query_one("#policy-path", Input).value = "/admin"
        screen.query_one("#policy-submit", Button).press()
        await pilot.pause()
        await pilot.pause()
        await pilot.pause()
        status = str(app.query_one("#policy-status", Static).content)
        assert "DENY" in status
        assert "outside.example" in status
