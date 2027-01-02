"""Unit tests for the Kairos launcher and TUI visual states."""

from __future__ import annotations

import tomllib
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
import tui.rust_launcher as rust_launcher
from textual.widgets import Button, Checkbox, DataTable, Input, Static, TabbedContent
from tui.app import ConfirmStartScreen, DetailScreen, KairosApp, KairosSplash
from tui.client import FakeKairosClient, KairosClientError
from tui.screens import ProxyTrafficScreen, _animate_shake
from tui.theme import (
    bar_meter,
    block_markup,
    decision_text,
    event_type_text,
    format_http_preview,
    format_json_preview,
    kv,
    lifecycle_stepper,
    method_text,
    render_budget_bar,
    render_gradient_logo,
    render_progress_bar,
    risk_text,
    sev_badge,
    short_timestamp,
    state_text,
    status_badge,
    workspace_header_markup,
)

from contracts.api_models import (
    AssessmentListResponse,
    AssetListResponse,
    AuditEventListResponse,
    AuditVerificationResult,
    CreateAssessmentRequest,
    EndpointListResponse,
    MappingRun,
    MappingSnapshot,
    MappingStage,
    OutboxMessage,
    PossibleCveResponse,
)
from contracts.asm import Asset, WebEndpoint, asset_id_for, endpoint_id_for
from contracts.assessment import DiscoveryScope
from contracts.cve import TechnologyCves
from contracts.enums import (
    AssetKind,
    AssetState,
    CveCheckStatus,
    MappingStatus,
    ScopeStatus,
    TaskStatus,
)
from contracts.proxy import ProxyTrafficList
from tests.fixtures.samples import REAL_WORLD_PROOF, sample_cve_record


@pytest.mark.parametrize(
    ("system", "machine", "msvc", "host"),
    [
        ("win32", "AMD64", False, "-x86_64-pc-windows-gnu"),
        ("win32", "AMD64", True, "-x86_64-pc-windows-msvc"),
        ("win32", "ARM64", True, "-aarch64-pc-windows-msvc"),
        ("linux", "x86_64", False, ""),
        ("darwin", "arm64", False, ""),
    ],
)
def test_rust_launcher_selects_host_and_forwards_arguments(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    system: str,
    machine: str,
    msvc: bool,
    host: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("RUSTUP_TOOLCHAIN", raising=False)
    monkeypatch.delenv("RUSTUP_AUTO_INSTALL", raising=False)
    monkeypatch.setattr(rust_launcher.sys, "platform", system)
    monkeypatch.setattr(rust_launcher.platform, "machine", lambda: machine)
    monkeypatch.setattr(rust_launcher, "_has_msvc", lambda _: msvc)
    rustup = str(tmp_path / "Rust tools" / "rustup")
    tools = {"rustup": rustup, "gcc.exe": "gcc.exe"}
    monkeypatch.setattr(rust_launcher.shutil, "which", tools.get)
    monkeypatch.setattr(rust_launcher, "_probe", lambda *_: "x86_64-w64-mingw32")
    launch = Mock(return_value=17)
    monkeypatch.setattr(rust_launcher.subprocess, "call", launch)
    crate = rust_launcher.RUST_TUI_DIR
    with (crate / "rust-toolchain.toml").open("rb") as file:
        version = tomllib.load(file)["toolchain"]["channel"]
    args = ["--check", "--config", "relative folder/tui.toml"]
    assert rust_launcher.main(args) == 17
    launch.assert_called_once_with(
        [
            rustup,
            "run",
            "--install",
            version + host,
            "cargo",
            "run",
            "--locked",
            "--manifest-path",
            str(crate / "Cargo.toml"),
            "--",
            *args,
        ]
    )
    assert Path.cwd() == tmp_path


def test_rust_launcher_rejects_unrelated_linker_and_wrong_gcc(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("RUSTUP_TOOLCHAIN", raising=False)
    monkeypatch.delenv("PROGRAMFILES(X86)", raising=False)
    monkeypatch.delenv("PROGRAMFILES", raising=False)
    monkeypatch.setattr(rust_launcher.sys, "platform", "win32")
    monkeypatch.setattr(rust_launcher.platform, "machine", lambda: "AMD64")
    tools = {"rustup": "rustup", "link.exe": "Git/usr/bin/link.exe", "gcc.exe": "gcc.exe"}
    monkeypatch.setattr(rust_launcher.shutil, "which", tools.get)
    monkeypatch.setattr(rust_launcher, "_probe", lambda *_: "i686-w64-mingw32")
    launch = Mock()
    monkeypatch.setattr(rust_launcher.subprocess, "call", launch)
    assert rust_launcher.main([]) == 2
    assert "MinGW-w64" in capsys.readouterr().err
    launch.assert_not_called()


def test_rust_launcher_finds_rustup_in_cargo_home_and_respects_explicit_toolchain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CARGO_HOME", str(tmp_path))
    monkeypatch.setenv("RUSTUP_TOOLCHAIN", "custom")
    rustup = str(tmp_path / "bin" / "rustup")
    which = Mock(side_effect=[None, rustup])
    monkeypatch.setattr(rust_launcher.shutil, "which", which)
    assert rust_launcher._cargo_command() == [rustup, "run", "custom", "cargo"]
    which.assert_called_with("rustup", path=str(tmp_path / "bin"))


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


def test_the_shake_never_starts_a_timer_without_a_delay() -> None:
    """Textual divides by the delay when the computer is slow, so 0 crashes the app."""

    delays: list[float] = []

    class Dialog:
        def set_timer(self, delay: float, _callback: Callable[[], None]) -> None:
            delays.append(delay)

    _animate_shake(Dialog())  # type: ignore[arg-type]
    assert len(delays) == 5
    assert min(delays) > 0
    assert delays == sorted(delays)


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
        gateway = app.query_one("#gateway-banner", Static)
        assert gateway.has_class("-error")
        assert "AUDIT CHAIN INVALID" in str(gateway.content)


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

    # Malicious markup inside HTTP preview must be escaped, not parsed.
    tinted = format_http_preview("GET /x HTTP/1.1\nX-Test: [bold red]boom[/]\n\n[evil]")
    assert r"\[bold red]boom\[/]" in tinted
    assert r"\[evil]" in tinted


def test_v4_helpers_markup_escaping_and_edge_cases() -> None:
    payload = "[bold red]boom[/]"
    assert r"\[bold red]boom\[/]" in kv("Name", payload)
    assert r"\[bold red]boom\[/]" in block_markup("Notes", payload)
    assert r"\[bold red]boom\[/]" in workspace_header_markup(payload, "[u]sub[/]", "[i]meta[/]")
    # Rich's escape() neutralizes tag syntax (e.g. lowercase style tags and '[/]').
    # Uppercase '[BOLD RED]' is not parsed as a Rich style tag; '[/]' is escaped.
    assert r"\[/]" in sev_badge(payload)
    assert r"\[/]" in status_badge(payload)
    assert r"\[/]" in lifecycle_stepper(payload)

    json_out = format_json_preview({"msg": payload, "ok": True, "n": 3, "empty": None})
    assert r"\[bold red]boom\[/]" in json_out
    assert "true" in json_out
    assert "null" in json_out

    # Lifecycle stepper never claims completion on halted or limitation-bearing states.
    assert "halted" in lifecycle_stepper("BLOCKED")
    assert "halted" in lifecycle_stepper("FAILED")
    assert "halted" in lifecycle_stepper("CANCELLED")
    assert "PAUSED" in lifecycle_stepper("PREFLIGHT", paused=True)
    assert "COMPLETED_WITH_LIMITATIONS" in lifecycle_stepper("COMPLETED_WITH_LIMITATIONS")
    assert "COMPLETED" in lifecycle_stepper("COMPLETED")

    # Zero/negative budget values never divide by zero or overflow.
    assert "0/—" in render_budget_bar(0, 0, width=8).plain
    assert "5/—" in render_budget_bar(5, -1, width=8).plain
    assert "0/10" in render_budget_bar(-3, 10, width=8).plain
    assert "━" * 10 in bar_meter(5, 0, width=10)
    assert "━" * 10 in bar_meter(999, 10, width=10)


@pytest.mark.asyncio
async def test_assessments_search_filters_inspector_and_escaping() -> None:
    from datetime import timedelta

    client = FakeKairosClient.demo()
    evil_name = "Evil [bold red]Target[/]"
    second = client.create_assessment(
        CreateAssessmentRequest(
            name=evil_name,
            target_origins=["http://second.lab:9000"],
            allowed_paths=["/"],
            approved_by="security-owner",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    client.pause(second.assessment.assessment_id)

    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        table = app.query_one("#assessments-table", DataTable)
        assert table.row_count == 2

        # Filter chip: PAUSED shows only the paused assessment.
        app.query_one("#asmt-filter-paused", Button).press()
        await pilot.pause(0.1)
        assert table.row_count == 1
        head_text = str(app.query_one("#assessments-inspector-head", Static).content)
        assert r"\[bold red]Target\[/]" in head_text
        stepper_text = str(app.query_one("#assessments-stepper", Static).content)
        assert "PAUSED" in stepper_text

        # Filter chip: ACTIVE shows only the running/preflight assessment.
        app.query_one("#asmt-filter-active", Button).press()
        await pilot.pause(0.1)
        assert table.row_count == 1

        # Filter chip: FAILED shows none and clears inspector safely.
        app.query_one("#asmt-filter-failed", Button).press()
        await pilot.pause(0.1)
        assert table.row_count == 0
        assert "No assessments match" in str(
            app.query_one("#assessments-inspector-head", Static).content
        )

        # Clear resets chips & search.
        app.query_one("#assessments-filter-clear", Button).press()
        await pilot.pause(0.1)
        assert table.row_count == 2

        # Pressing '/' on Assessments tab focuses #assessments-search.
        await pilot.press("slash")
        await pilot.pause(0.05)
        search = app.query_one("#assessments-search", Input)
        assert app.focused is search
        search.value = "second.lab"
        await pilot.pause(0.1)
        assert table.row_count == 1


@pytest.mark.asyncio
async def test_assessments_api_unavailable_clears_inspector() -> None:
    class FailingAssessmentsClient(FakeKairosClient):
        def list_assessments(self) -> AssessmentListResponse:
            raise KairosClientError("API unavailable")

    app = KairosApp(client=FailingAssessmentsClient.demo(), skip_splash=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        head_text = str(app.query_one("#assessments-inspector-head", Static).content)
        assert "UNAVAILABLE" in head_text
        assert app.query_one("#assessments-table", DataTable).row_count == 0


@pytest.mark.asyncio
async def test_proxy_modal_error_path_uses_correct_table_selector() -> None:
    class ProxyDownClient(FakeKairosClient):
        def list_proxy_traffic(
            self,
            *,
            limit: int = 100,
            offset: int = 0,
            assessment_id: str | None = None,
            method: str | None = None,
            status_code: int | None = None,
            decision: str | None = None,
            search: str | None = None,
        ) -> ProxyTrafficList:
            raise KairosClientError("proxy down")

    app = KairosApp(client=ProxyDownClient.demo(), skip_splash=True)
    async with app.run_test(size=(120, 36), notifications=True) as pilot:
        await pilot.pause()
        await app.push_screen(ProxyTrafficScreen())
        await pilot.pause(0.1)
        assert isinstance(app.screen, ProxyTrafficScreen)
        note = str(app.screen.query_one("#proxy-traffic-note", Static).content)
        assert "Proxy traffic unavailable" in note
        assert app.screen.query_one("#proxy-traffic-table", DataTable).row_count == 0
        await pilot.press("escape")
        await pilot.pause()


def test_sensitive_header_and_json_redaction() -> None:
    http_raw = (
        "GET /api/me HTTP/1.1\n"
        "Authorization: Bearer super-secret-token\n"
        "Cookie: session=abc123\n"
        "X-Api-Key: key-999\n"
        "Accept: application/json\n\n"
        "[bold red]Injected[/]"
    )
    rendered_http = format_http_preview(http_raw)
    assert "super-secret-token" not in rendered_http
    assert "abc123" not in rendered_http
    assert "key-999" not in rendered_http
    assert r"\[REDACTED]" in rendered_http
    assert r"\[bold red]Injected\[/]" in rendered_http

    rendered_json = format_json_preview(
        {
            "actor": "[bold red]Injected[/]",
            "token": "secret-tok",
            "nested": [{"password": "pw", "api_key": "k1", "ok": True}],
        }
    )
    assert "secret-tok" not in rendered_json
    assert '"pw"' not in rendered_json
    assert '"k1"' not in rendered_json
    assert "[REDACTED]" in rendered_json
    assert r"\[bold red]Injected\[/]" in rendered_json


@pytest.mark.asyncio
async def test_phase2_events_categories_audit_cache_and_findings_inspector() -> None:
    class CountingAuditClient(FakeKairosClient):
        def __init__(self) -> None:
            super().__init__()
            self.list_audit_calls = 0

        def list_audit(self) -> AuditEventListResponse:
            self.list_audit_calls += 1
            return super().list_audit()

    client = CountingAuditClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(160, 40), notifications=True) as pilot:
        await pilot.pause()

        # Live Events: explicit connection state + category chip filtering + JSON inspector.
        await pilot.press("3")
        await pilot.pause()
        events_banner = str(app.query_one("#events-banner", Static).content)
        assert "CONNECTED" in events_banner or "UNAVAILABLE" in events_banner
        events_table = app.query_one("#events-table", DataTable)
        initial_events = events_table.row_count
        assert initial_events >= 2
        app.query_one("#evt-cat-policy", Button).press()
        await pilot.pause(0.1)
        assert events_table.row_count <= initial_events
        app.query_one("#evt-cat-all", Button).press()
        await pilot.pause(0.1)
        assert events_table.row_count == initial_events

        # Audit Logs: inspector populated + row selection uses session cache (no extra API call).
        await pilot.press("5")
        await pilot.pause()
        chain_text = str(app.query_one("#audit-inspector-chain", Static).content)
        assert "Prev hash" in chain_text
        assert "Event hash" in chain_text
        calls_before = client.list_audit_calls
        audit_table = app.query_one("#audit-table", DataTable)
        audit_table.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)
        assert client.list_audit_calls == calls_before
        await pilot.press("escape")
        await pilot.pause()

        # Findings & Reports: UNVERIFIED preserved even with evidence_refs; severity chips work.
        await pilot.press("6")
        await pilot.pause()
        findings_table = app.query_one("#reports-findings-table", DataTable)
        assert findings_table.row_count == 1
        finding_head = str(app.query_one("#finding-inspector-head", Static).content)
        assert "UNVERIFIED" in finding_head
        app.query_one("#fnd-sev-critical", Button).press()
        await pilot.pause(0.1)
        assert findings_table.row_count == 0
        app.query_one("#fnd-sev-all", Button).press()
        await pilot.pause(0.1)
        assert findings_table.row_count == 1

        # Generate report populates inline metadata inspector with SHA-256 and object_ref.
        app.query_one("#reports-generate-markdown", Button).press()
        await pilot.pause(0.2)
        report_meta = str(app.query_one("#report-inspector-meta", Static).content)
        assert "SHA-256" in report_meta
        assert "Object ref" in report_meta


@pytest.mark.asyncio
async def test_phase2_responsive_sizes_mount_cleanly() -> None:
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=True)
    async with app.run_test(size=(160, 40)) as pilot:
        await pilot.pause()
        for width, height in ((160, 40), (120, 32), (100, 28)):
            await pilot.resize_terminal(width, height)
            await pilot.pause(0.05)
            for key in ("1", "3", "4", "5", "6", "7", "0"):
                await pilot.press(key)
                await pilot.pause(0.05)


def test_phase3_proxy_redaction_and_truncation_helpers() -> None:
    import base64
    import json

    from tui.theme import decode_safe_body_preview, redact_headers

    redacted = redact_headers(
        {
            "Authorization": "Bearer secret-jwt",
            "Proxy-Authorization": "Basic abc",
            "Cookie": "sid=123",
            "Set-Cookie": "sid=456",
            "X-Api-Key": "k-1",
            "Content-Type": "application/json",
        }
    )
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["Proxy-Authorization"] == "[REDACTED]"
    assert redacted["Cookie"] == "[REDACTED]"
    assert redacted["Set-Cookie"] == "[REDACTED]"
    assert redacted["X-Api-Key"] == "[REDACTED]"
    assert redacted["Content-Type"] == "application/json"

    secret_json = json.dumps({"token": "top-secret", "data": "x" * 200}).encode("utf-8")
    b64 = base64.b64encode(secret_json).decode("ascii")
    full_preview, full_truncated = decode_safe_body_preview(b64, max_chars=400)
    assert "top-secret" not in full_preview
    assert "[REDACTED]" in full_preview
    assert full_truncated is False

    short_preview, short_truncated = decode_safe_body_preview(b64, max_chars=80)
    assert "top-secret" not in short_preview
    assert short_truncated is True

    bad_preview, bad_trunc = decode_safe_body_preview("not-valid-b64!!!")
    assert isinstance(bad_preview, str)
    assert bad_trunc is False


def test_phase3_http_client_forwards_proxy_filter_params() -> None:
    import httpx
    from tui.client import HttpKairosClient

    captured: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request.url)
        return httpx.Response(200, json={"items": [], "total": 0, "limit": 25, "offset": 5})

    client = HttpKairosClient("http://test.local:8000", "tok")
    client._client = httpx.Client(
        base_url="http://test.local:8000",
        transport=httpx.MockTransport(handler),
    )
    try:
        result = client.list_proxy_traffic(
            limit=25,
            offset=5,
            assessment_id="asmt_1",
            method="post",
            status_code=403,
            decision="deny",
            search="/admin",
        )
    finally:
        client.close()

    assert result.total == 0
    assert len(captured) == 1
    params = dict(captured[0].params)
    assert params == {
        "limit": "25",
        "offset": "5",
        "assessment_id": "asmt_1",
        "method": "POST",
        "status_code": "403",
        "decision": "DENY",
        "search": "/admin",
    }


@pytest.mark.asyncio
async def test_phase3_proxy_dashboard_and_safe_settings() -> None:
    import base64
    import json

    from contracts.enums import Decision
    from contracts.proxy import ProxyExchange

    now = datetime.now(UTC)
    client = FakeKairosClient.demo()
    asmt_id = client.list_assessments().items[0].assessment.assessment_id
    req_b64 = base64.b64encode(json.dumps({"password": "pw", "q": "hi"}).encode()).decode()
    res_b64 = base64.b64encode(("A" * 1600).encode()).decode()
    client._proxy_exchanges = [
        ProxyExchange(
            exchange_id="px_allow_001",
            assessment_id=asmt_id,
            action_id=None,
            method="GET",
            url="http://aegis-shop:8000/api/items",
            status_code=200,
            response_time_ms=14,
            request_headers={"Authorization": "Bearer secret-1", "Accept": "*/*"},
            request_body_b64=req_b64,
            response_headers={"Set-Cookie": "sid=secret-2"},
            response_body_b64=res_b64,
            resolved_ips=["172.18.0.6"],
            decision=Decision.ALLOW,
            error_code=None,
            created_at=now,
        ),
        ProxyExchange(
            exchange_id="px_deny_002",
            assessment_id=asmt_id,
            action_id=None,
            method="GET",
            url="http://evil.example/secret",
            status_code=None,
            response_time_ms=None,
            request_headers={},
            request_body_b64=None,
            response_headers={},
            response_body_b64=None,
            resolved_ips=[],
            decision=Decision.DENY,
            error_code="SCOPE_VIOLATION",
            created_at=now,
        ),
    ]

    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(160, 40), notifications=True) as pilot:
        await pilot.pause()

        # Dashboard shows real returned-set & proxy counts honestly.
        dash_head = str(app.query_one("#dashboard-head", Static).content)
        assert "returned set: 1 assessment(s)" in dash_head
        assert "1 ALLOW / 1 DENY" in dash_head

        # Proxy tab: server-side decision chips, search, Clear, redaction, truncation.
        await pilot.press("7")
        await pilot.pause()
        px_table = app.query_one("#proxy-table", DataTable)
        assert px_table.row_count == 2

        app.query_one("#px-dec-deny", Button).press()
        await pilot.pause(0.1)
        assert px_table.row_count == 1
        meta_text = str(app.query_one("#proxy-inspector-meta", Static).content)
        assert "NOT integrity-verified" in meta_text

        app.query_one("#px-dec-allow", Button).press()
        await pilot.pause(0.1)
        assert px_table.row_count == 1
        req_text = str(app.query_one("#proxy-inspector-req", Static).content)
        res_text = str(app.query_one("#proxy-inspector-res", Static).content)
        assert "secret-1" not in req_text
        assert "secret-2" not in res_text
        assert "truncated" in res_text

        app.query_one("#proxy-clear", Button).press()
        await pilot.pause(0.1)
        assert px_table.row_count == 2

        # Settings card inside Help tab exposes only safe non-secret fields.
        await pilot.press("0")
        await pilot.pause()
        settings_text = str(app.query_one("#runtime-settings-body", Static).content)
        assert "READ-ONLY RUNTIME SUMMARY" in settings_text
        assert "Workflow engine" in settings_text
        assert "not exposed by the public API" in settings_text
        assert "token=" not in settings_text.lower()


def _mapping_client(**answers: object) -> FakeKairosClient:
    """The demo client with a scripted mapping for every assessment."""

    client = FakeKairosClient.demo()
    for name, answer in answers.items():

        def call(*_args: object, _answer: object = answer, **_kwargs: object) -> object:
            if isinstance(_answer, Exception):
                raise _answer
            return _answer

        setattr(client, name, call)
    return client


@pytest.mark.asyncio
async def test_create_form_records_domains_and_exclusions() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("9")
        await pilot.pause()
        for field, value in (
            ("name", "Mapped"),
            ("origin", "https://app.example.test:443"),
            ("approver", "owner"),
            ("excluded", "pay.example.test"),
        ):
            app.query_one(f"#create-{field}", Input).value = value
        before = client.list_assessments().total
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.2)
        assert client.list_assessments().total == before, "an exclusion needs a domain"

        app.query_one("#create-domains", Input).value = "example.test, example.org"
        await pilot.pause(0.1)
        preview = str(app.query_one("#create-preview", Static).content)
        assert "example.test, example.org" in preview
        assert "except pay.example.test" in preview
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.2)
        created = client.get_assessment(app._selected_id or "")
        assert created.rules.discovery is not None
        assert created.rules.discovery.root_domains == ["example.test", "example.org"]
        assert created.rules.discovery.excluded_hosts == ["pay.example.test"]


@pytest.mark.asyncio
async def test_an_incomplete_mapping_is_never_shown_as_clean() -> None:
    now = datetime.now(UTC)
    snapshot = MappingSnapshot(
        assessment_id="asmt_fake0001",
        status=MappingStatus.INCOMPLETE,
        stages=[
            MappingStage(
                tool_id="dnsx",
                status=TaskStatus.FAILED,
                objective="Look up 2 names",
                limitation="no tool runner took a job [now]",
                runs=[
                    MappingRun(
                        tool_run_id="trn_1", status="QUEUED", input_count=2, requested_at=now
                    )
                ],
            )
        ],
    )
    asset = Asset(
        asset_id=asset_id_for("eng_1", AssetKind.HOSTNAME, "a.example.test"),
        engagement_id="eng_1",
        kind=AssetKind.HOSTNAME,
        canonical_key="a.example.test",
        state=AssetState.WILDCARD_AMBIGUOUS,
        scope_status=ScopeStatus.IN_SCOPE,
        first_seen_at=now,
        last_seen_at=now,
    )
    page = AssetListResponse(items=[asset], total=300)
    app = KairosApp(
        client=_mapping_client(get_mapping=snapshot, list_assets=page), skip_splash=True
    )
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.2)
        status = str(app.query_one("#mapping-status", Static).content)
        assert "INCOMPLETE" in status
        assert "no tool runner took a job" in status
        assert "of 1200 assets" in status
        runs = app.query_one("#mapping-table", DataTable).get_row_at(0)
        assert "1 waiting" in str(runs[2])
        row = app.query_one("#assets-table", DataTable).get_row_at(0)
        assert "unsure" in str(row[2])


@pytest.mark.asyncio
async def test_crawled_endpoints_say_what_nobody_tried() -> None:
    now = datetime.now(UTC)
    site = "https://a.example.test:443"

    def endpoint(method: str, path: str, **more: object) -> WebEndpoint:
        values = {
            "endpoint_id": endpoint_id_for("asmt_1", site, method, path),
            "engagement_id": "eng_1",
            "assessment_id": "asmt_1",
            "asset_id": asset_id_for("eng_1", AssetKind.WEB_ORIGIN, site),
            "tool_run_id": "trn_1",
            "line": 1,
            "origin": site,
            "method": method,
            "path": path,
            "source": "LINK",
            "scope_status": "IN_SCOPE",
            "first_seen_at": now,
            "last_seen_at": now,
        }
        return WebEndpoint.model_validate(values | more)

    items = [
        endpoint("GET", "/[a]", status_code=200, parameters=["id", "q"]),
        endpoint("GET", "/lost"),
        endpoint("POST", "/login", source="FORM"),
        endpoint("POST", "/admin", source="FORM", scope_status="OUT_OF_SCOPE"),
    ]
    page = EndpointListResponse(items=items, total=900)
    app = KairosApp(client=_mapping_client(list_endpoints=page), skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.2)
        status = str(app.query_one("#endpoints-status", Static).content)
        assert "The scan does not test them" in status
        assert "Showing 4 of 900" in status
        table = app.query_one("#endpoints-table", DataTable)
        rows = [[str(cell) for cell in table.get_row_at(index)] for index in range(4)]
        assert rows[0][1:4] == [f"{site}/[a]", "200", "id, q"]
        assert [row[2] for row in rows[1:]] == ["no answer", "form, not sent", "out of scope"]


@pytest.mark.asyncio
async def test_possible_cves_never_read_as_confirmed_or_clean() -> None:
    record = sample_cve_record()
    at = datetime(2026, 11, 1, tzinfo=UTC)
    where = ["https://a.example.test:443"]
    old = {"list_updated_at": at, "list_is_old": True, "status": "CHECKED", "origins": where}
    items = [
        TechnologyCves.model_validate(
            {"technology": "apache http server", "version": "2.4", "version_is_partial": True}
            | {"cves": [{"facts": record.facts, "requires": ["a:b"]}], "total": 40}
            | {"without_versions": 3}
            | old
        ),
        TechnologyCves.model_validate({"technology": "nginx", "version": "1.29.0"} | old),
        TechnologyCves(technology="php", origins=where, status=CveCheckStatus.NO_VERSION),
    ]
    page = PossibleCveResponse(assessment_id="asmt_1", items=items)
    app = KairosApp(client=_mapping_client(list_possible_cves=page), skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.2)
        status = str(app.query_one("#cves-status", Static).content)
        assert "Possible, not confirmed" in status
        assert "older than 30 days" in status
        table = app.query_one("#cves-table", DataTable)
        rows = [[str(cell) for cell in table.get_row_at(index)] for index in range(4)]
        assert rows[0][4] == (
            "40 possible, the 1 most serious are shown, for any 2.4.x, "
            "3 more name no version, list of 2026-11-01"
        )
        assert rows[1][1:4] == ["CVE-2021-41773", "HIGH 7.5", "since 2021-11-03"]
        assert rows[1][4].startswith("Only together with a:b.")
        assert rows[2][4] == "none known for this version, list of 2026-11-01"
        assert (rows[3][1], "not checked" in rows[3][4]) == ("?", True)


@pytest.mark.asyncio
async def test_a_failed_cve_read_is_unknown_not_empty() -> None:
    client = _mapping_client(list_possible_cves=KairosClientError("API down"))
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.2)
        assert "unknown, not empty" in str(app.query_one("#cves-status", Static).content)


@pytest.mark.asyncio
async def test_a_failed_endpoint_read_is_unknown_not_empty() -> None:
    client = _mapping_client(list_endpoints=KairosClientError("API down"))
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.2)
        assert "unknown, not empty" in str(app.query_one("#endpoints-status", Static).content)


@pytest.mark.asyncio
async def test_a_failed_mapping_read_is_unknown_not_empty() -> None:
    client = _mapping_client(get_mapping=KairosClientError("API down"))
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("2")
        await pilot.pause(0.2)
        status = str(app.query_one("#mapping-status", Static).content)
        assert "unknown, not empty" in status
        assert "API down" in status


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("online", "expected"),
    [(False, "No tool runner is running"), (None, "Cannot tell"), (True, None)],
)
async def test_a_missing_tool_runner_is_shown_before_the_start(
    online: bool | None, expected: str | None
) -> None:
    client = FakeKairosClient.demo()
    health = client.health().model_copy(update={"tool_runner_online": online})
    client.health = lambda: health  # type: ignore[method-assign]
    mapped = client.create(
        CreateAssessmentRequest(
            name="Mapped",
            target_origins=["https://app.example.test:443"],
            approved_by="owner",
            expires_at=datetime(2999, 1, 1, tzinfo=UTC),
            discovery=DiscoveryScope(root_domains=["example.test"]),
        )
    )
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.pause()
        app._select_assessment(mapped.assessment.assessment_id)
        await pilot.press("2")
        await pilot.pause(0.2)
        status = str(app.query_one("#mapping-status", Static).content)
        assert expected is None or expected in status
        assert ("--profile asm" in status) is (expected is not None)
        await pilot.press("s")
        await pilot.pause(0.3)
        assert isinstance(app.screen, ConfirmStartScreen)
        shown = [str(item.content) for item in app.screen.query("#confirm-warning").results(Static)]
        assert len(shown) == (0 if expected is None else 1)
        assert expected is None or expected in shown[0]


@pytest.mark.asyncio
async def test_create_form_profile_selection_classification_and_loopback_rejection() -> None:
    from contracts.enums import ScanProfile

    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("9")
        await pilot.pause(0.2)

        # 1. Blocked loopback target is warned in preview and rejected on submit
        app.query_one("#create-name", Input).value = "Loopback test"
        app.query_one("#create-origin", Input).value = "http://127.0.0.1:8080"
        app.query_one("#create-approver", Input).value = "owner"
        await pilot.pause(0.1)
        preview = str(app.query_one("#create-preview", Static).content)
        assert "BLOCKED" in preview
        before_count = len(client.list_assessments().items)
        app._create_from_form()
        await pilot.pause(0.2)
        assert len(client.list_assessments().items) == before_count

        # 2. Docker service with private range opt-in + ACTIVE profile succeeds safely
        app.query_one("#create-name", Input).value = "crAPI real target"
        app.query_one("#create-origin", Input).value = "http://crapi-web"
        app.query_one("#create-private", Checkbox).value = True
        await pilot.click("#create-prof-active")
        await pilot.pause(0.1)
        preview = str(app.query_one("#create-preview", Static).content)
        assert "DOCKER_SERVICE" in preview
        assert "ACTIVE" in preview
        app._create_from_form()
        await pilot.pause(0.2)
        created = [
            item
            for item in client.list_assessments().items
            if item.assessment.name == "crAPI real target"
        ]
        assert len(created) == 1
        detail = client.get_assessment(created[0].assessment.assessment_id)
        assert detail.rules is not None
        assert detail.rules.target.origins == ["http://crapi-web:80"]
        assert detail.rules.scan_profile is ScanProfile.ACTIVE
        assert "injection" in detail.rules.constraints.allowed_categories
        assert "access_control" in detail.rules.constraints.allowed_categories
        assert "denial_of_service" in detail.rules.constraints.prohibited_categories
        assert "persistence" in detail.rules.constraints.prohibited_categories
        assert detail.rules.constraints.destructive_testing is False
        assert detail.rules.constraints.state_modification is False

        # 3. Reset restores PASSIVE profile
        await pilot.press("9")
        await pilot.pause(0.1)
        app._reset_create_form()
        await pilot.pause(0.1)
        assert app._create_scan_profile is ScanProfile.PASSIVE
        assert app.query_one("#create-prof-passive", Button).has_class("-active")
        assert not app.query_one("#create-prof-active", Button).has_class("-active")


@pytest.mark.asyncio
async def test_create_form_rejects_invalid_input_before_calling_the_api() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.press("9")
        await pilot.pause(0.1)
        before = client.list_assessments().total

        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.1)
        assert app.focused is app.query_one("#create-name", Input)
        assert "name is required" in str(app.query_one("#create-note", Static).content)

        app.query_one("#create-name", Input).value = "Form check"
        app.query_one("#create-approver", Input).value = "owner"
        app.query_one("#create-origin", Input).value = "http://crapi-web"
        await pilot.pause(0.1)
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.1)
        assert "Allow private lab ranges" in str(app.query_one("#create-note", Static).content)
        assert app.focused is app.query_one("#create-origin", Input)

        app.query_one("#create-private", Checkbox).value = True
        app.query_one("#create-origin", Input).value = "http://172.23.0.5:8000"
        app.query_one("#create-path", Input).value = "admin"
        await pilot.pause(0.1)
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.1)
        assert "start with '/'" in str(app.query_one("#create-note", Static).content)
        assert app.focused is app.query_one("#create-path", Input)

        app.query_one("#create-path", Input).value = "/"
        app.query_one("#create-hours", Input).value = "99999999"
        await pilot.pause(0.1)
        assert "ready to create" not in str(app.query_one("#create-preview", Static).content)
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.1)
        assert "between 1 and" in str(app.query_one("#create-note", Static).content)
        assert app.focused is app.query_one("#create-hours", Input)
        assert client.list_assessments().total == before

        app.query_one("#create-hours", Input).value = "24"
        await pilot.pause(0.1)
        assert "ready to create" in str(app.query_one("#create-preview", Static).content)
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.2)
        assert client.list_assessments().total == before + 1


@pytest.mark.asyncio
async def test_create_form_accepts_a_url_in_domains_with_deep_real_world_target() -> None:
    from contracts.enums import ScanProfile

    client = FakeKairosClient()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60), notifications=True) as pilot:
        await pilot.press("9")
        await pilot.pause(0.1)
        app.query_one("#create-name", Input).value = "Myntra test"
        app.query_one("#create-origin", Input).value = "https://myntra.com"
        app.query_one("#create-approver", Input).value = "owner"
        await pilot.click("#create-mode-real_world")
        await pilot.click("#create-prof-deep")
        app.query_one("#create-program-name", Input).value = "Myntra BBP"
        app.query_one("#create-auth-source", Input).value = "HackerOne"
        app.query_one("#create-auth-evidence", Input).value = "ticket-123"

        app.query_one("#create-domains", Input).value = "not_a_domain"
        await pilot.pause(0.1)
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.1)
        assert "at least two labels" in str(app.query_one("#create-note", Static).content)
        assert client.list_assessments().total == 0

        app.query_one("#create-domains", Input).value = "https://myntra.com, https://www.myntra.com"
        app.query_one("#create-excluded", Input).value = "https://pay.myntra.com"
        await pilot.pause(0.1)
        preview = str(app.query_one("#create-preview", Static).content)
        assert "myntra.com, www.myntra.com" in preview
        assert "except pay.myntra.com" in preview
        assert "ready to create" in preview
        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.2)
        created = [
            item
            for item in client.list_assessments().items
            if item.assessment.name == "Myntra test"
        ]
        assert len(created) == 1
        detail = client.get_assessment(created[0].assessment.assessment_id)
        assert detail.rules is not None
        assert detail.rules.target.origins == ["https://myntra.com:443"]
        assert detail.rules.discovery is not None
        assert detail.rules.discovery.root_domains == ["myntra.com", "www.myntra.com"]
        assert detail.rules.discovery.excluded_hosts == ["pay.myntra.com"]
        assert detail.rules.scan_profile is ScanProfile.DEEP
        assert "injection" in detail.rules.constraints.allowed_categories
        assert "access_control" in detail.rules.constraints.allowed_categories


@pytest.mark.asyncio
async def test_codex_splash_animation_stages_and_compact_responsiveness() -> None:
    from tui.theme import (
        render_codex_boot_steps,
        render_codex_sigil,
        render_codex_wordmark,
    )

    # Theme primitives handle reveal sweep, orbital sigil, and compact steps cleanly.
    wordmark_early = render_codex_wordmark(("LINE1", "LINE2", "LINE3"), phase=0.5, reveal=0.4)
    wordmark_full = render_codex_wordmark(("LINE1", "LINE2", "LINE3"), phase=0.5, reveal=1.0)
    assert "LINE1" in wordmark_early.plain
    assert "LINE3" in wordmark_full.plain

    sigil_mid = render_codex_sigil(3, 0.5, compact=False)
    sigil_done = render_codex_sigil(10, 1.0, compact=True)
    assert any(ch in sigil_mid.plain for ch in ("●", "◉", "◎", "◆"))
    assert "✓" in sigil_done.plain

    steps_text = render_codex_boot_steps(["Step A", "Step B"], 1, 1, 2, compact=True)
    assert "✓" in steps_text
    assert "DONE" in steps_text
    assert "INIT" in steps_text

    # Splash adapts to compact 80x24 and completes naturally without double-dismiss errors.
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=False)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause(0.25)
        assert isinstance(app.screen, KairosSplash)
        assert app.screen.has_class("-compact")
        assert app.screen.has_class("-short")
        bar_text = str(app.screen.query_one("#splash-bar", Static).content)
        assert "%" in bar_text
        await pilot.pause(2.0)
        assert not isinstance(app.screen, KairosSplash)
        assert app.query_one("#tabs", TabbedContent).active == "assessments"


@pytest.mark.asyncio
async def test_tui_efficiency_single_audit_call_and_tab_cycling() -> None:
    class CountingClient(FakeKairosClient):
        def __init__(self) -> None:
            super().__init__()
            self.audit_calls = 0
            self.proxy_calls = 0

        def list_audit(self) -> AuditEventListResponse:
            self.audit_calls += 1
            return super().list_audit()

        def list_proxy_traffic(self, **kwargs: object) -> ProxyTrafficList:
            self.proxy_calls += 1
            return super().list_proxy_traffic(**kwargs)  # type: ignore[arg-type]

    client = CountingClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(120, 34)) as pilot:
        await pilot.pause()
        # Initial refresh calls list_audit once (shared between Audit and Gateway) and proxy once.
        assert client.audit_calls == 1
        assert client.proxy_calls == 1

        # Switching to Gateway (8) and Proxy (7) reuses loaded data with zero extra API calls.
        await pilot.press("8")
        await pilot.pause()
        await pilot.press("7")
        await pilot.pause()
        assert client.audit_calls == 1
        assert client.proxy_calls == 1

        # '[' and ']' cycle tabs smoothly.
        await pilot.press("bracketright")
        await pilot.pause()
        assert app.query_one("#tabs", TabbedContent).active == "gateway"
        await pilot.press("bracketleft")
        await pilot.pause()
        assert app.query_one("#tabs", TabbedContent).active == "proxy"


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (100, 30), (140, 42)])
async def test_responsive_toolbars_and_report_buttons_never_clip(size: tuple[int, int]) -> None:
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=True)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()

        for chip_bar in ("#assessments-filter-chips",):
            bar = app.query_one(chip_bar)
            for btn in bar.query(Button):
                assert btn.region.right <= bar.region.right, (
                    f"{btn.id} clipped at {size}: {btn.region} > {bar.region}"
                )

        await pilot.press("3")
        await pilot.pause()
        cat_bar = app.query_one("#events-categories")
        for btn in cat_bar.query(Button):
            assert btn.region.right <= cat_bar.region.right, (
                f"{btn.id} clipped at {size}: {btn.region} > {cat_bar.region}"
            )

        await pilot.press("6")
        await pilot.pause()
        rep_bar = app.query_one("#reports-actions")
        for btn in rep_bar.query(Button):
            assert btn.region.right <= rep_bar.region.right, (
                f"{btn.id} clipped at {size}: {btn.region} > {rep_bar.region}"
            )
            assert btn.region.bottom <= rep_bar.region.bottom, (
                f"{btn.id} vertically clipped at {size}: {btn.region} > {rep_bar.region}"
            )


@pytest.mark.asyncio
async def test_create_real_world_fields_update_preview_and_reset() -> None:
    app = KairosApp(client=FakeKairosClient.demo(), skip_splash=True)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.press("9")
        await pilot.pause()
        await pilot.click("#create-mode-real_world")
        await pilot.pause(0.05)

        assert "permission recorded" not in str(app.query_one("#create-preview", Static).content)
        app.query_one("#create-program-name", Input).value = "Bug Bounty"
        app.query_one("#create-auth-source", Input).value = "HackerOne"
        app.query_one("#create-auth-evidence", Input).value = "ticket-123"
        await pilot.pause(0.05)
        assert "permission recorded" in str(app.query_one("#create-preview", Static).content)
        app.query_one("#create-auth-evidence", Input).value = "x"
        await pilot.pause(0.05)
        assert "permission recorded" not in str(app.query_one("#create-preview", Static).content)

        app._reset_create_form()
        await pilot.pause(0.05)
        assert app.query_one("#create-program-name", Input).value == ""
        assert app.query_one("#create-auth-source", Input).value == ""
        assert app.query_one("#create-auth-evidence", Input).value == ""


@pytest.mark.asyncio
async def test_lab_mode_refuses_a_public_website_in_the_form() -> None:
    client = FakeKairosClient.demo()
    before = client.list_assessments().total
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 44), notifications=True) as pilot:
        await pilot.press("9")
        await pilot.pause()
        app.query_one("#create-name", Input).value = "Not a lab"
        app.query_one("#create-origin", Input).value = "https://shop.northwind.com"
        app.query_one("#create-approver", Input).value = "security-owner"
        await pilot.pause(0.05)
        preview = str(app.query_one("#create-preview", Static).content)
        assert "LAB mode only accepts lab targets" in preview

        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.1)
        messages = [item.message for item in app._notifications]
        assert any("LAB mode only accepts lab targets" in message for message in messages)
        assert client.list_assessments().total == before


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (120, 34)])
async def test_the_proof_of_permission_is_shown_before_the_start(size: tuple[int, int]) -> None:
    client = FakeKairosClient()
    client.create(
        CreateAssessmentRequest.model_validate(
            {
                "name": "Real site",
                "target_origins": ["https://shop.northwind.com:443"],
                "allowed_paths": ["/"],
                "approved_by": "security-owner",
                "expires_at": datetime.now(UTC) + timedelta(hours=1),
                **REAL_WORLD_PROOF,
                "program_policy_reference": "https://hackerone.com/northwind/policy",
            }
        )
    )
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        await pilot.press("s")
        await pilot.pause(0.4)
        assert isinstance(app.screen, ConfirmStartScreen)
        permission = app.screen.query_one("#confirm-permission", Static)
        shown = str(permission.content)
        for expected in (
            "REAL WORLD",
            "Northwind bug bounty",
            "HackerOne",
            "https://hackerone.com/northwind",
            "security-owner",
        ):
            assert expected in shown
        # The proof has to be on the screen, and the buttons must stay reachable.
        details = app.screen.query_one("#confirm-details")
        assert details.region.contains_region(permission.region)
        start = app.screen.query_one("#confirm-start", Button)
        assert app.screen.region.contains_region(start.region)
        assert app.focused is app.screen.query_one("#confirm-hostname", Input)


class _UnverifiedClient(FakeKairosClient):
    """Reachable, but nobody could check its audit chain."""

    def verify_audit(self) -> AuditVerificationResult:
        raise KairosClientError("SERVICE_UNAVAILABLE: audit check failed")


class _TamperedClient(FakeKairosClient):
    def verify_audit(self) -> AuditVerificationResult:
        return AuditVerificationResult(
            valid=False, total_events=3, verified_events=0, broken_event_id="aud_2"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("client", "card", "pill"),
    [
        (FakeKairosClient(), "valid", "AUDIT:VALID"),
        (_UnverifiedClient(), "not checked", "AUDIT:NOT CHECKED"),
        (_TamperedClient(), "INVALID", "AUDIT:INVALID"),
    ],
)
async def test_the_audit_card_shows_only_what_was_checked(
    client: FakeKairosClient, card: str, pill: str
) -> None:
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause(0.5)
        assert card in str(app.query_one("#stat-audit", Static).content)
        assert pill in str(app.query_one("#health-banner", Static).content)
        if card != "valid":
            assert not app.query_one("#stat-audit", Static).has_class("stat-ok")


@pytest.mark.asyncio
async def test_create_form_sends_a_user_and_an_admin_login_and_forgets_the_passwords() -> None:
    client = FakeKairosClient()
    sent = []
    create = client.create_assessment
    client.create_assessment = lambda request: sent.append(request) or create(request)  # type: ignore[method-assign, func-returns-value]
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 60)) as pilot:
        await pilot.press("9")
        await pilot.pause(0.1)

        async def fill(**values: str) -> str:
            for field, value in values.items():
                app.query_one(f"#create-{field.replace('_', '-')}", Input).value = value
            await pilot.pause(0.1)
            return str(app.query_one("#create-preview", Static).content)

        await fill(name="Shop", origin="https://shop.northwind.com", approver="owner")
        await pilot.click("#create-mode-real_world")
        ready = await fill(
            program_name="Northwind program", auth_source="HackerOne", auth_evidence="ticket-123"
        )
        assert "ready to create" in ready, "logins are optional"

        assert "needs a password" in await fill(user_name="alice")
        assert "login page" in await fill(user_password="pw-one")
        assert "session cookie" in await fill(login_path="/login", login_check="/me")
        assert "different account" in await fill(
            login_cookie="sid", admin_name="alice", admin_password="pw-two"
        )
        assert "two field names" in await fill(admin_name="root", login_fields="who")
        await fill(login_init="/api/session")
        preview = await fill(login_fields="who, pwd")
        assert "ready to create" in preview
        assert "user, admin" in preview
        assert "pw-" not in preview

        app.query_one("#create-submit", Button).press()
        await pilot.pause(0.2)
        [request] = sent
        user, admin = request.auth_profiles
        assert (user.role, user.username, user.password) == ("user", "alice", "pw-one")
        assert (admin.role, admin.username, admin.password) == ("admin", "root", "pw-two")
        assert user.login_url == "https://shop.northwind.com:443/login"
        assert (user.username_field, user.password_field) == ("who", "pwd")
        assert user.session_init_path == "/api/session"
        for role in ("user", "admin"):
            field = app.query_one(f"#create-{role}-password", Input)
            assert field.password
            assert field.value == "", "a used password must not stay in the form"
