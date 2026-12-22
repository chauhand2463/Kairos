"""TUI client tests: transport failures stay inside the client boundary."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from textual.widgets import Button, DataTable, Input, Static
from tui.app import ConfirmStartScreen, DetailScreen, KairosApp, PolicyCheckScreen
from tui.client import FakeKairosClient, HttpKairosClient, KairosClientError

from contracts.api_models import (
    AssetMappingSnapshot,
    AuditEventListResponse,
    CreateAssessmentRequest,
    EvidenceView,
    InventoryForm,
    InventoryObject,
    InventoryParameter,
    InventoryRoute,
    InventorySnapshot,
)
from contracts.audit import GENESIS_HASH, AuditEvent
from contracts.enums import AssessmentState, EvidenceType, ParameterLocation, ParameterType
from contracts.evidence import (
    Evidence,
    EvidenceArtifacts,
    EvidenceContext,
    EvidenceIntegrity,
    EvidenceTarget,
)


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


def test_list_audit_pages_through_all_events() -> None:
    now = datetime.now(UTC)
    events = [
        AuditEvent(
            event_id=f"aud_page{index}",
            assessment_id="asmt_1",
            event_type="GATEWAY_RESULT",
            actor="tool-gateway",
            action="tool_egress",
            payload={"index": index},
            timestamp=now,
            prev_hash=GENESIS_HASH,
            hash=f"{index}" * 64,
        )
        for index in (1, 2)
    ]
    offsets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/audit"
        offset = int(request.url.params.get("offset", "0"))
        offsets.append(offset)
        page = events[offset : offset + 1]  # smaller than the requested page
        return httpx.Response(
            200,
            json={
                "items": [event.model_dump(mode="json") for event in page],
                "total": len(events),
                "chain_valid": True,
            },
        )

    result = _client(handler).list_audit()
    assert offsets == [0, 1]
    assert [event.event_id for event in result.items] == ["aud_page1", "aud_page2"]
    assert result.total == 2
    assert result.chain_valid is True


def test_asset_mapping_client_uses_paged_assets_endpoint() -> None:
    payload = AssetMappingSnapshot(
        assessment_id="asmt_1",
        engagement_id="eng_1",
        progress={
            "jobs_total": 0,
            "jobs_queued": 0,
            "jobs_running": 0,
            "jobs_finished": 0,
            "non_successful_runs": 0,
        },
    ).model_dump(mode="json")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/assessments/asmt_1/assets"
        assert request.url.params["limit"] == "20"
        assert request.url.params["offset"] == "40"
        return httpx.Response(200, json=payload)

    result = _client(handler).get_asset_mapping("asmt_1", limit=20, offset=40)

    assert result.assessment_id == "asmt_1"
    assert result.engagement_id == "eng_1"


@pytest.mark.asyncio
async def test_app_renders_unavailable_banner_when_api_is_down() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    app = KairosApp(client=_client(handler), skip_splash=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        banner = app.query_one("#health-banner", Static)
        assert "API UNAVAILABLE" in banner.content
        assert app.query_one("#context-api", Static).content == "API OFFLINE"
        assert app.query_one("#context-refresh", Static).content == "REFRESH FAILED"
        assert app.has_class("-api-offline")
        for banner_id in (
            "#detail-banner",
            "#events-banner",
            "#evidence-banner",
            "#audit-banner",
            "#reports-banner",
            "#proxy-banner",
            "#gateway-banner",
        ):
            assert "UNAVAILABLE" in str(app.query_one(banner_id, Static).content)
        assert app.query_one("#events-table", DataTable).styles.display == "none"
        assert app.query_one("#reports-findings-table", DataTable).styles.display == "none"


@pytest.mark.asyncio
async def test_create_form_validation_errors_do_not_render_as_markup() -> None:
    """Pydantic detail contains brackets and must not be parsed as Rich markup."""
    client = FakeKairosClient()
    app = KairosApp(client=client, skip_splash=True)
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
    app = KairosApp(client=client, skip_splash=True)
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
    app = KairosApp(client=client, skip_splash=True)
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


@pytest.mark.asyncio
async def test_tui_row_selection_and_duplicate_keys() -> None:
    now = datetime.now(UTC)

    class RichFakeClient(FakeKairosClient):
        def __init__(self) -> None:
            super().__init__()
            self._ev = Evidence(
                evidence_id="evd_test0001",
                assessment_id="asmt_fake0001",
                task_id="tsk_test0001",
                type=EvidenceType.HTTP_EXCHANGE,
                target=EvidenceTarget(url="http://aegis-shop:8000/search", method="GET"),
                context=EvidenceContext(auth_profile="anonymous"),
                artifacts=EvidenceArtifacts(
                    request_ref="object://raw/req1",
                    response_ref="object://raw/resp1",
                ),
                integrity=EvidenceIntegrity(
                    request_hash="a" * 64,
                    response_hash="b" * 64,
                ),
                observed_at=now,
            )
            self._aud = AuditEvent(
                event_id="aud_test0001",
                assessment_id="asmt_fake0001",
                event_type="ASSESSMENT_CREATED",
                actor="tester",
                action="create",
                decision="ALLOW",
                payload={"note": "created"},
                timestamp=now,
                prev_hash=GENESIS_HASH,
                hash="c" * 64,
            )

        def get_assessment(self, assessment_id: str) -> Any:
            detail = super().get_assessment(assessment_id)
            return detail.model_copy(update={"evidence": [self._ev]})

        def get_inventory(self, assessment_id: str) -> InventorySnapshot:
            self._require(assessment_id)
            return InventorySnapshot(
                assessment_id=assessment_id,
                routes=[
                    InventoryRoute(
                        method="GET",
                        path_template="/search",
                        observed_url="http://aegis-shop:8000/search",
                        evidence_ref="evd_test0001",
                        first_seen_at=now,
                    ),
                    InventoryRoute(
                        method="POST",
                        path_template="/search",
                        observed_url="http://aegis-shop:8000/search",
                        evidence_ref="evd_test0001",
                        first_seen_at=now,
                    ),
                ],
                parameters=[
                    InventoryParameter(
                        route_method="GET",
                        route_path_template="/search",
                        name="q",
                        location=ParameterLocation.QUERY,
                        observed_type=ParameterType.STRING,
                        source="form",
                        owning_profile="anonymous",
                        evidence_ref="evd_test0001",
                        first_seen_at=now,
                    ),
                    InventoryParameter(
                        route_method="POST",
                        route_path_template="/search",
                        name="q",
                        location=ParameterLocation.BODY,
                        observed_type=ParameterType.STRING,
                        source="form",
                        owning_profile="anonymous",
                        evidence_ref="evd_test0001",
                        first_seen_at=now,
                    ),
                ],
                forms=[
                    InventoryForm(
                        method="GET",
                        action_url="http://aegis-shop:8000/search",
                        path_template="/search",
                        field_names=["q"],
                        owning_profile="anonymous",
                        evidence_ref="evd_test0001",
                        first_seen_at=now,
                    )
                ],
                objects=[
                    InventoryObject(
                        object_type="order",
                        object_value="1001",
                        owning_profile="anonymous",
                        evidence_ref="evd_test0001",
                        created_at=now,
                    )
                ],
            )

        def get_evidence(self, evidence_id: str) -> EvidenceView:
            assert evidence_id == "evd_test0001"
            return EvidenceView(
                evidence=self._ev,
                redacted_request_preview="GET /search HTTP/1.1",
                redacted_response_preview="HTTP/1.1 200 OK",
                integrity_verified=True,
            )

        def list_audit(self) -> AuditEventListResponse:
            return AuditEventListResponse(items=[self._aud], total=1, chain_valid=True)

    client = RichFakeClient()
    client.create(
        CreateAssessmentRequest(
            name="Inspection test",
            target_origins=["http://aegis-shop:8000"],
            allowed_paths=["/"],
            approved_by="security-owner",
            expires_at=now + timedelta(hours=1),
        )
    )

    def detail_text(screen: DetailScreen) -> str:
        return "\n".join(str(widget.content) for widget in screen.query(Static))

    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 42), notifications=True) as pilot:
        await pilot.pause()
        inspected: dict[str, str] = {}
        for index, selector in enumerate(
            (
                "#routes-table",
                "#parameters-table",
                "#forms-table",
                "#objects-table",
                "#events-table",
                "#audit-table",
            )
        ):
            table = app.query_one(selector, DataTable)
            assert table.row_count >= 1
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            screen = app.screen
            assert isinstance(screen, DetailScreen), selector
            inspected[selector] = detail_text(screen)
            if index == 0:
                # q closes the modal instead of quitting the app (modal binding chain).
                await pilot.press("q")
            else:
                await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, DetailScreen), selector
            assert app.is_running

        # Second duplicate-name parameter ('q' on POST /search) is also inspectable.
        parameters_table = app.query_one("#parameters-table", DataTable)
        parameters_table.focus()
        await pilot.press("down")
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        second_parameter = detail_text(app.screen)
        await pilot.press("escape")
        await pilot.pause()

        evidence_table = app.query_one("#evidence-table", DataTable)
        evidence_table.focus()
        await pilot.press("enter")
        await pilot.pause()

        preview = str(app.query_one("#evidence-preview", Static).content)
        assert "HTTP_EXCHANGE" in preview
        assert "GET /search HTTP/1.1" in preview
        assert "observed_url" in inspected["#routes-table"]
        assert "http://aegis-shop:8000/search" in inspected["#routes-table"]
        assert "route_method" in inspected["#parameters-table"]
        assert "GET" in inspected["#parameters-table"]
        assert "QUERY" in inspected["#parameters-table"]
        assert "anonymous" in inspected["#parameters-table"]
        assert "route_method" in second_parameter
        assert "POST" in second_parameter
        assert "BODY" in second_parameter
        assert "field_names" in inspected["#forms-table"]
        assert "q" in inspected["#forms-table"]
        assert "object_value" in inspected["#objects-table"]
        assert "1001" in inspected["#objects-table"]
        assert "event_id" in inspected["#events-table"]
        assert "ASSESSMENT_CREATED" in inspected["#events-table"]
        assert "event_type" in inspected["#audit-table"]
        assert "ASSESSMENT_CREATED" in inspected["#audit-table"]
        messages = [item.message for item in app._notifications]
        assert all("[bold" not in msg for msg in messages)
