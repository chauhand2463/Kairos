"""Unit tests for Kairos TUI responsiveness, animations, filters, and visual states."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input, Static, TabbedContent
from tui.app import ConfirmCancelScreen, ConfirmStartScreen, DetailScreen, KairosApp, KairosSplash
from tui.client import FakeKairosClient, KairosClientError
from tui.theme import (
    decision_text,
    event_type_text,
    format_http_preview,
    format_proxy_headers,
    method_text,
    proxy_body_summary,
    redact_proxy_url,
    render_budget_bar,
    render_gradient_logo,
    render_progress_bar,
    risk_text,
    short_timestamp,
    state_text,
)

from contracts.api_models import (
    AssessmentDetail,
    AssessmentListResponse,
    AssetMappingSnapshot,
    AuditEventListResponse,
    AuditVerificationResult,
    OutboxMessage,
)
from contracts.asm import Asset, asset_id_for
from contracts.enums import AssetKind, ScopeStatus
from contracts.proxy import ProxyExchange, ProxyTrafficList


@pytest.mark.asyncio
async def test_responsive_breakpoint_classes_on_resize() -> None:
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert app.screen.has_class("-compact")
        assert app.screen.has_class("-short")
        assert not app.screen.has_class("-wide")

        await pilot.resize_terminal(118, 36)
        await pilot.pause()
        assert app.screen.has_class("-normal")
        assert not app.screen.has_class("-compact")
        assert not app.screen.has_class("-short")

        await pilot.resize_terminal(160, 44)
        await pilot.pause()
        assert app.screen.has_class("-wide")
        assert not app.screen.has_class("-normal")


@pytest.mark.asyncio
async def test_modal_receives_responsive_classes_on_small_terminal() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await pilot.press("s")
        await pilot.pause(0.3)
        assert isinstance(app.screen, ConfirmStartScreen)
        assert app.screen.has_class("-compact")
        assert app.screen.has_class("-short")
        # Live match feedback reacts safely to typing and wrong hostname stays open.
        host_input = app.screen.query_one("#confirm-hostname", Input)
        host_input.value = "aegis"
        await pilot.pause(0.1)
        indicator = str(app.screen.query_one("#confirm-match-indicator", Static).content)
        assert "Keep typing" in indicator

        host_input.value = "wrong"
        await pilot.pause(0.1)
        indicator = str(app.screen.query_one("#confirm-match-indicator", Static).content)
        assert "does not match" in indicator

        app.screen.query_one("#confirm-start", Button).press()
        await pilot.pause(0.3)
        assert isinstance(app.screen, ConfirmStartScreen)

        host_input.value = "aegis-shop"
        await pilot.pause(0.1)
        indicator = str(app.screen.query_one("#confirm-match-indicator", Static).content)
        assert "matches" in indicator


@pytest.mark.asyncio
async def test_cancel_requires_confirmation() -> None:
    class CountingClient(FakeKairosClient):
        def __init__(self) -> None:
            super().__init__()
            self.cancel_calls = 0

        def cancel(self, assessment_id: str) -> AssessmentDetail:
            self.cancel_calls += 1
            return super().cancel(assessment_id)

    client = CountingClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await pilot.press("c")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmCancelScreen)
        assert client.cancel_calls == 0

        await pilot.press("escape")
        await pilot.pause()
        assert client.cancel_calls == 0

        await pilot.press("c")
        await pilot.pause()
        app.screen.query_one("#confirm-cancel-action", Button).press()
        await pilot.pause()
        assert client.cancel_calls == 1


@pytest.mark.asyncio
async def test_workspace_navigation_and_empty_assessment_state() -> None:
    class EmptyClient(FakeKairosClient):
        def list_assessments(self) -> AssessmentListResponse:
            return AssessmentListResponse(items=[], total=0)

    app = KairosApp(client=EmptyClient(), skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        tabs = app.query_one("#tabs", TabbedContent)
        assert tabs.active == "assessments"
        assert app.query_one("#context-api", Static).content == "API ONLINE"
        assert app.query_one("#assessments-empty", Static).styles.display == "block"
        assert app.has_class("-no-assessment")
        assert "NO ASSESSMENT SELECTED" in str(app.query_one("#detail-banner", Static).content)
        assert app.query_one("#detail-metrics", Static).styles.display == "none"
        assert app.query_one("#detail-assets").styles.display == "none"

        await pilot.press("3")
        await pilot.pause()
        assert tabs.active == "events"
        assert "LIVE EVENTS" in str(app.query_one("#context-title", Static).content)
        assert "/ filter events" in str(app.query_one("#key-hints", Static).content)

        await pilot.resize_terminal(80, 24)
        await pilot.pause()
        assert app.screen.has_class("-compact")
        await pilot.press("1")
        await pilot.pause()
        assert tabs.active == "assessments"


@pytest.mark.asyncio
async def test_create_discovery_fields_and_asset_mapping_rendering() -> None:
    class MappingClient(FakeKairosClient):
        def get_asset_mapping(
            self, assessment_id: str, *, limit: int = 500, offset: int = 0
        ) -> AssetMappingSnapshot:
            detail = self._details[assessment_id]
            now = datetime.now(UTC)
            host = "unknown.example.test"
            asset = Asset(
                asset_id=asset_id_for(detail.rules.engagement_id, AssetKind.HOSTNAME, host),
                engagement_id=detail.rules.engagement_id,
                kind=AssetKind.HOSTNAME,
                canonical_key=host,
                scope_status=ScopeStatus.UNKNOWN,
                first_seen_at=now,
                last_seen_at=now,
            )
            return AssetMappingSnapshot(
                assessment_id=assessment_id,
                engagement_id=detail.rules.engagement_id,
                assets=[asset][offset : offset + limit],
                total_assets=1,
                unknown_assets=1,
                progress={
                    "jobs_total": 2,
                    "jobs_queued": 1,
                    "jobs_running": 0,
                    "jobs_finished": 1,
                    "non_successful_runs": 0,
                },
            )

    client = MappingClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        progress = str(app.query_one("#mapping-progress", Static).content)
        assert "1/2 finished" in progress
        assert "1 unknown scope" in progress
        assets_table = app.query_one("#assets-table", DataTable)
        assert assets_table.row_count == 1
        assert app.query_one("#assets-empty", Static).styles.display == "none"

        app.query_one("#create-name", Input).value = "Scoped assessment"
        app.query_one("#create-origin", Input).value = "https://example.test"
        app.query_one("#create-approver", Input).value = "security-owner"
        app.query_one("#create-root-domains", Input).value = "example.test"
        app.query_one("#create-excluded-hosts", Input).value = "staging.example.test"
        app._create_from_form()
        await pilot.pause()
        created = next(reversed(client._details.values()))
        assert created.rules.discovery is not None
        assert created.rules.discovery.root_domains == ["example.test"]
        assert created.rules.discovery.excluded_hosts == ["staging.example.test"]


@pytest.mark.asyncio
async def test_proxy_inspector_masks_sensitive_values() -> None:
    class ProxyClient(FakeKairosClient):
        def _exchange(self) -> ProxyExchange:
            assessment_id = next(iter(self._details))
            return ProxyExchange(
                exchange_id="px_001",
                assessment_id=assessment_id,
                method="GET",
                url=(
                    "https://operator:password@example.test/items"
                    "?token=query-marker#fragment-marker"
                ),
                request_headers={
                    "Authorization": "Bearer header-marker",
                    "Content-Type": "application/json",
                    "X-Api-Key": "api-key-marker",
                },
                request_body_b64="cmVxdWVzdC1ib2R5LW1hcmtlcg==",
                response_headers={"Set-Cookie": "session=cookie-marker"},
                response_body_b64="cmVzcG9uc2UtYm9keS1tYXJrZXI=",
            )

        def list_proxy_traffic(self, *, limit: int = 100, offset: int = 0) -> ProxyTrafficList:
            return ProxyTrafficList(items=[self._exchange()], total=1, limit=limit, offset=offset)

        def get_proxy_traffic(self, _exchange_id: str) -> ProxyExchange:
            return self._exchange()

    app = KairosApp(client=ProxyClient.demo(), skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        await pilot.press("7")
        await pilot.pause()
        table = app.query_one("#proxy-table", DataTable)
        assert table.row_count == 1

        table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        modal_text = "\n".join(str(widget.content) for widget in app.screen.query(Static))
        assert "https://example.test/items" in modal_text
        assert "operator:password" not in modal_text
        assert "query-marker" not in modal_text
        assert "fragment-marker" not in modal_text
        assert "header-marker" not in modal_text
        assert "api-key-marker" not in modal_text
        assert "cookie-marker" not in modal_text
        assert "application/json" in modal_text
        assert "hidden by default" in modal_text
        assert "request-body-marker" not in modal_text
        assert "response-body-marker" not in modal_text


@pytest.mark.asyncio
async def test_splash_animates_and_skips_cleanly() -> None:
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=False)
    async with app.run_test(size=(120, 34)) as pilot:
        await pilot.pause(0.35)
        assert isinstance(app.screen, KairosSplash)
        bar_text = str(app.screen.query_one("#splash-bar", Static).content)
        assert "%" in bar_text
        await pilot.press("space")
        await pilot.pause(0.3)
        assert not isinstance(app.screen, KairosSplash)
        assert app.query_one("#tabs", TabbedContent).active == "assessments"


@pytest.mark.asyncio
async def test_events_live_stream_appends_event_directly_on_tui_loop() -> None:
    class StreamingFakeKairosClient(FakeKairosClient):
        async def stream_events(
            self, assessment_id: str, *, since_seq: int = 0
        ) -> AsyncIterator[OutboxMessage]:
            yield OutboxMessage(
                event_id="evt_live_test",
                assessment_id=assessment_id,
                seq=100,
                event_type="LIVE_STREAM_TEST",
                payload={"source": "stream"},
                created_at=datetime.now(UTC),
            )

    client = StreamingFakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        assert "evt_live_test" in app._events_by_id
        table = app.query_one("#events-table", DataTable)
        assert "evt_live_test" in table.rows
        assert table.row_count == len(app._events_order)


@pytest.mark.asyncio
async def test_events_live_filter_and_clear() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await pilot.press("3")
        await pilot.pause()
        table = app.query_one("#events-table", DataTable)
        initial_count = table.row_count
        assert initial_count >= 2

        filter_input = app.query_one("#events-filter", Input)
        filter_input.value = "PREFLIGHT"
        await pilot.pause(0.1)
        assert table.row_count == 1

        filter_input.value = "no-such-event-xyz"
        await pilot.pause(0.1)
        assert table.row_count == 0

        app.query_one("#events-filter-clear", Button).press()
        await pilot.pause(0.1)
        assert table.row_count == initial_count


@pytest.mark.asyncio
async def test_create_tab_cidr_toggle_and_live_preview() -> None:
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        await pilot.press("9")
        await pilot.pause()

        cidr = app.query_one("#create-cidr", Input)
        checkbox = app.query_one("#create-private", Checkbox)
        assert cidr.disabled is True

        checkbox.value = True
        await pilot.pause(0.1)
        assert cidr.disabled is False

        app.query_one("#create-name", Input).value = "Preview Lab"
        app.query_one("#create-origin", Input).value = "http://lab.local:8080"
        await pilot.pause(0.1)
        preview = str(app.query_one("#create-preview", Static).content)
        assert "Preview Lab" in preview
        assert "lab.local:8080" in preview
        assert "private range allowed" in preview


@pytest.mark.asyncio
async def test_reports_tab_lists_findings_generates_artifacts_and_opens_replay() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 42), notifications=True) as pilot:
        await pilot.pause()
        await pilot.press("6")
        await pilot.pause()

        findings_table = app.query_one("#reports-findings-table", DataTable)
        assert findings_table.row_count == 1
        artifacts_table = app.query_one("#reports-table", DataTable)
        assert artifacts_table.row_count == 0

        # Generating an artifact refreshes the list and emits the audit event.
        app.query_one("#reports-generate-json", Button).press()
        await pilot.pause()
        assert artifacts_table.row_count == 1

        # Enter on the finding opens the replay modal with its limitations.
        findings_table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        modal_text = "\n".join(str(widget.content) for widget in app.screen.query(Static))
        assert "confidence_status" in modal_text
        assert "FAKE_CLIENT" in modal_text
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, DetailScreen)

        # Enter on the artifact previews the stored bytes.
        artifacts_table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        modal_text = "\n".join(str(widget.content) for widget in app.screen.query(Static))
        assert "integrity_verified" in modal_text
        await pilot.press("escape")
        await pilot.pause()


@pytest.mark.asyncio
async def test_gateway_tab_renders_audit_backed_activity_and_inspects_row() -> None:
    def cell_text(cell: object) -> str:
        plain = getattr(cell, "plain", None)
        return plain if isinstance(plain, str) else str(cell)

    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        await pilot.press("8")
        await pilot.pause()

        banner = str(app.query_one("#gateway-banner", Static).content)
        assert "TOOL GATEWAY ACTIVITY" in banner
        assert "AUDIT CHAIN VALID" in banner
        table = app.query_one("#gateway-table", DataTable)
        assert table.row_count == 5
        rows = [
            " ".join(cell_text(cell) for cell in table.get_row_at(index))
            for index in range(table.row_count)
        ]
        assert any("outside.example" in row and "DENY" in row for row in rows)
        assert any("httpx" in row and "200" in row and "COMPLETED" in row for row in rows)
        assert any("2 assets" in row and "SUCCEEDED" in row for row in rows)

        table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        modal_text = "\n".join(str(widget.content) for widget in app.screen.query(Static))
        assert "event_type" in modal_text
        assert "payload" in modal_text
        await pilot.press("escape")
        await pilot.pause()


@pytest.mark.asyncio
async def test_gateway_tab_never_renders_failure_or_truncation_as_clean() -> None:
    class AuditDownClient(FakeKairosClient):
        def list_audit(self) -> AuditEventListResponse:
            raise KairosClientError("UNAUTHORIZED: token rejected")

    app = KairosApp(client=AuditDownClient.demo(), skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await pilot.press("8")
        await pilot.pause()
        banner = app.query_one("#gateway-banner", Static)
        assert banner.has_class("-error")
        assert "TOOL GATEWAY ACTIVITY UNAVAILABLE" in str(banner.content)
        assert app.query_one("#gateway-table", DataTable).row_count == 0

    class TruncatedAuditClient(FakeKairosClient):
        def list_audit(self) -> AuditEventListResponse:
            result = super().list_audit()
            return AuditEventListResponse(
                items=result.items[:1], total=result.total, chain_valid=True
            )

    app = KairosApp(client=TruncatedAuditClient.demo(), skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await pilot.press("8")
        await pilot.pause()
        footnote = str(app.query_one("#gateway-footnote", Static).content)
        assert "truncated" in footnote.lower()


@pytest.mark.asyncio
async def test_broken_audit_chain_renders_error_state_never_clean() -> None:
    class BrokenAuditClient(FakeKairosClient):
        def verify_audit(self) -> AuditVerificationResult:
            return AuditVerificationResult(
                valid=False,
                total_events=5,
                verified_events=2,
                broken_event_id="aud_bad0003",
                reason="hash mismatch",
            )

    app = KairosApp(client=BrokenAuditClient.demo(), skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        banner = app.query_one("#audit-banner", Static)
        assert banner.has_class("-error")
        assert "CHAIN BROKEN" in str(banner.content)
        assert "aud_bad0003" in str(banner.content)


def test_theme_helpers_and_markup_escaping() -> None:
    logo = render_gradient_logo(("KAIROS",), phase=1.2)
    assert "KAIROS" in logo.plain

    bar = render_progress_bar(0.5, width=20, show_percent=True)
    assert "50%" in bar.plain

    budget = render_budget_bar(9, 10, width=8)
    assert "9/10" in budget.plain

    assert "COMPLETED" in state_text("COMPLETED").plain
    assert "SUCCEEDED" in state_text("SUCCEEDED").plain
    assert "TRUNCATED" in state_text("TRUNCATED").plain
    assert "ALLOW" in decision_text("ALLOW").plain
    assert "DENY" in decision_text("DENY").plain
    assert method_text("delete").plain == "DELETE"
    assert risk_text("STATE_CHANGING").plain == "STATE_CHANGING"
    assert event_type_text("POLICY_DECISION").plain == "POLICY_DECISION"
    assert event_type_text("GATEWAY_RESULT").plain == "GATEWAY_RESULT"
    assert short_timestamp("2026-12-20T12:34:56.789+00:00") == "2026-12-20 12:34:56"
    assert (
        redact_proxy_url("https://user:pass@example.test/path?token=secret#fragment")
        == "https://example.test/path"
    )
    assert "secret" not in format_proxy_headers({"Authorization": "Bearer secret"})
    assert "application/json" in format_proxy_headers({"Content-Type": "application/json"})
    assert "payload" not in proxy_body_summary("payload")

    # Malicious markup inside HTTP preview must be escaped, not parsed.
    tinted = format_http_preview("GET /x HTTP/1.1\nX-Test: [bold red]boom[/]\n\n[evil]")
    assert r"\[bold red]boom\[/]" in tinted
    assert r"\[evil]" in tinted
