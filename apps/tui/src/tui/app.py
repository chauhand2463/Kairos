"""API-backed Kairos assessment shell. Screens render contracts, never internals."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import ClassVar
from urllib.parse import urlsplit

from rich.markup import escape
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Center, Horizontal, Middle, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Markdown,
    Static,
    TabbedContent,
    TabPane,
)

from contracts.api_models import (
    AssessmentDetail,
    CreateAssessmentRequest,
    InventorySnapshot,
    OutboxMessage,
    ProbeActionRequest,
)
from contracts.base import ContractModel
from contracts.enums import AssessmentState
from tui.client import (
    FakeKairosClient,
    HttpKairosClient,
    KairosClient,
    KairosClientError,
)

TAB_IDS = ("assessments", "detail", "events", "evidence", "audit", "create", "help")

HELP_MARKDOWN = """\
# Kairos assessment shell

This is the Phase 1 API-backed shell. It reads and writes only the local
Application API. It never imports a service, an agent, a worker, or the database.
No lab target is contacted from this process.

| Key | Action |
|---|---|
| `1` … `7` | Jump to a screen |
| `r` | Refresh from the API |
| `s` / `p` / `u` / `c` | Start (typed hostname confirmation) / pause / resume / cancel selected assessment |
| `k` | Run a passive policy check for the selected assessment |
| `Enter` | Inspect the selected row in a scrollable detail view (`Esc` closes) |
| `q` | Quit |

The event screen resumes from the last seen `seq`; a failed or partial API call
is displayed as unavailable, never as "no issues found". Every table row opens
the full contract record; values are escaped, never interpreted as markup.
"""


class KairosSplash(ModalScreen[None]):
    """Entry branding screen with 'kairos'.

    shortcut: Textual 8 removed ``textual.animation``; this is a static splash.
    Upgrade path: re-add motion through ``App.animator`` if the product wants it.
    """

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("space", "skip", "Skip", show=True),
        Binding("escape", "skip", "Skip", show=False),
    ]

    def compose(self) -> ComposeResult:
        with Middle(), Center(), Vertical(id="splash-container"):
            yield Static("KAIROS", id="splash-title")
            yield Static("Assessment Shell", id="splash-subtitle")
            yield Static("■■■■■", id="splash-bar")
            yield Static("[dim]Press Space to skip[/]", id="splash-hint")

    def on_mount(self) -> None:
        self.set_timer(1.8, self._dismiss)

    def _dismiss(self) -> None:
        self.dismiss(None)

    def action_skip(self) -> None:
        self._dismiss()


def _markup(value: object) -> str:
    return escape(str(value))


def _contract_fields(model: ContractModel) -> list[tuple[str, object]]:
    """Render every contract field in declared order; nested values stay readable."""

    fields: list[tuple[str, object]] = []
    for name, value in model.model_dump(mode="json").items():
        if value is None or value == [] or value == {}:
            fields.append((name, "—"))
        elif isinstance(value, (dict, list)):
            fields.append((name, json.dumps(value, indent=2, sort_keys=True)))
        else:
            fields.append((name, value))
    return fields


def _state_text(value: str) -> Text:
    if value in {"COMPLETED", "PREFLIGHT", "AUTHORIZED", "EXECUTION"}:
        return Text(value, style="bold #3fb950")
    if value in {"CREATED", "PENDING"}:
        return Text(value, style="bold #58a6ff")
    if value in {"BLOCKED", "FAILED", "CANCELLED"}:
        return Text(value, style="bold #f85149")
    if value:
        return Text(value, style="bold #d29922")
    return Text("—", style="#8b949e")


def _expected_hostname(origins: Sequence[str]) -> str:
    """Pick the first explicit in-scope hostname the operator must type."""

    for origin in origins:
        if "*" in origin:
            continue
        host = urlsplit(origin).hostname
        if host:
            return host
    return ""


class ConfirmStartScreen(ModalScreen[bool]):
    """Typed hostname confirmation before an assessment is started."""

    def __init__(self, assessment_name: str, origins: Sequence[str]) -> None:
        super().__init__()
        self._assessment_name = assessment_name
        self._origins = list(origins)
        self._expected = _expected_hostname(self._origins)

    def compose(self) -> ComposeResult:
        origins = ", ".join(self._origins) or "(no origins)"
        with Middle(), Vertical(id="confirm-start-dialog", classes="modal-dialog"):
            yield Static("[bold #f85149]Confirm start target[/]", classes="modal-title")
            yield Static(
                "Type the exact authorized hostname before starting this assessment. "
                "The TUI never contacts a target directly.",
                classes="modal-copy",
            )
            yield Static(
                f"[#8b949e]Assessment:[/] [bold]{_markup(self._assessment_name)}[/]\n"
                f"[#8b949e]Authorized origins:[/] {_markup(origins)}",
                classes="modal-copy",
            )
            yield Label("Authorized hostname", classes="field-label")
            yield Input(id="confirm-hostname", placeholder=self._expected)
            yield Static(
                f"[#8b949e]Expected hostname:[/] [bold]{_markup(self._expected)}[/]",
                classes="footnote",
                id="confirm-hostname-note",
            )
            with Center(classes="modal-actions"):
                yield Button("Cancel", id="confirm-cancel")
                yield Button("Start assessment", id="confirm-start", variant="error")

    @on(Button.Pressed, "#confirm-cancel")
    def _cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#confirm-start")
    def _confirm(self) -> None:
        typed = self.query_one("#confirm-hostname", Input).value.strip().lower()
        expected = self._expected.lower()
        if expected and typed == expected:
            self.dismiss(True)
            return
        self.notify(
            f"Type the exact authorized hostname ({self._expected or 'unavailable'}) to start.",
            severity="error",
            markup=False,
        )

    @on(Input.Submitted, "#confirm-hostname")
    def _submitted(self) -> None:
        self._confirm()


class PolicyCheckScreen(ModalScreen[ProbeActionRequest | None]):
    """Dry-run policy check; the operator may propose an out-of-scope target."""

    def __init__(self, origin: str, path: str) -> None:
        super().__init__()
        self._origin = origin
        self._path = path

    def compose(self) -> ComposeResult:
        with Middle(), Vertical(id="policy-check-dialog", classes="modal-dialog"):
            yield Static("[bold #58a6ff]Policy check (no network)[/]", classes="modal-title")
            yield Static(
                "Evaluate a proposed action against the recorded engagement rules. "
                "The API records the decision in the audit log; nothing is executed.",
                classes="modal-copy",
            )
            yield Label("Origin", classes="field-label")
            yield Input(
                id="policy-origin", value=self._origin, placeholder="https://target.example:443"
            )
            yield Label("Path", classes="field-label")
            yield Input(id="policy-path", value=self._path, placeholder="/")
            with Center(classes="modal-actions"):
                yield Button("Cancel", id="policy-cancel")
                yield Button("Evaluate", id="policy-submit", variant="primary")

    @on(Button.Pressed, "#policy-cancel")
    def _cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#policy-submit")
    def _submit(self) -> None:
        origin = self.query_one("#policy-origin", Input).value.strip()
        path = self.query_one("#policy-path", Input).value.strip() or "/"
        try:
            request = ProbeActionRequest(origin=origin, path=path)
        except ValueError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self.dismiss(request)

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self._submit()


class DetailScreen(ModalScreen[None]):
    """Scrollable read-only view of one selected contract record."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "close", "Close", show=True),
        Binding("q", "close", "Close", show=False),
    ]

    def __init__(
        self,
        title: str,
        fields: Sequence[tuple[str, object]],
        subtitle: str | None = None,
    ) -> None:
        super().__init__()
        self._title = title
        self._subtitle = subtitle
        self._fields = [(label, "—" if value is None else str(value)) for label, value in fields]

    def compose(self) -> ComposeResult:
        with Middle(), Vertical(id="detail-dialog", classes="modal-dialog"):
            yield Static(f"[bold #58a6ff]{_markup(self._title)}[/]", classes="modal-title")
            if self._subtitle:
                yield Static(_markup(self._subtitle), classes="modal-copy")
            with VerticalScroll(id="detail-body"):
                for label, value in self._fields:
                    yield Static(_markup(label), classes="detail-label")
                    yield Static(_markup(value) or "—", classes="detail-value")
            with Center(classes="modal-actions"):
                yield Button("Close", id="detail-close", variant="primary")

    @on(Button.Pressed, "#detail-close")
    def _close_button(self) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class KairosApp(App[None]):
    """A live client of the Application API; no target or repository access."""

    CSS_PATH = "app.tcss"
    TITLE = "KAIROS"
    SUB_TITLE = "Assessment shell"

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("1", "show_tab('assessments')", "Assessments", show=True),
        Binding("2", "show_tab('detail')", "Detail", show=True),
        Binding("3", "show_tab('events')", "Events", show=True),
        Binding("4", "show_tab('evidence')", "Evidence", show=True),
        Binding("5", "show_tab('audit')", "Audit", show=True),
        Binding("6", "show_tab('create')", "Create", show=True),
        Binding("7", "show_tab('help')", "Help", show=False),
        Binding("question_mark", "show_tab('help')", "Help", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("s", "start", "Start", show=True),
        Binding("p", "pause", "Pause", show=True),
        Binding("u", "resume", "Resume", show=True),
        Binding("c", "cancel", "Cancel", show=True),
        Binding("k", "policy_check", "Policy check", show=True),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(self, client: KairosClient | None = None, *, skip_splash: bool = False) -> None:
        super().__init__()
        self._client = client if client is not None else HttpKairosClient.from_env()
        self._owns_client = client is None
        self._skip_splash = skip_splash
        self._selected_id: str | None = None
        self._last_seq = 0
        self._policy_rows: dict[str, list[tuple[str, str, str, str]]] = {}
        self._detail: AssessmentDetail | None = None
        self._inventory: InventorySnapshot | None = None
        self._events_by_id: dict[str, OutboxMessage] = {}
        self._event_task: asyncio.Task[None] | None = None
        self._available = False

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with TabbedContent(initial="assessments", id="tabs"):
            with (
                TabPane("1 · Assessments", id="assessments"),
                VerticalScroll(id="assessments-scroll"),
            ):
                yield Static(id="health-banner", classes="banner")
                with Horizontal(id="stat-row"):
                    yield Static("—\nassessments", id="stat-assessments", classes="stat")
                    yield Static("—\nactive", id="stat-active", classes="stat")
                    yield Static("—\naudit chain", id="stat-audit", classes="stat")
                    yield Static("—\nengine", id="stat-engine", classes="stat")
                yield Static("Assessments", classes="section-title")
                yield DataTable(id="assessments-table", classes="status-table", cursor_type="row")
                yield Static(id="assessments-note", classes="footnote")

            with TabPane("2 · Detail", id="detail"), VerticalScroll(id="detail-scroll"):
                yield Static(id="detail-banner", classes="banner")
                yield Static("Scope", classes="section-title")
                yield Static(id="scope-status", classes="footnote")
                yield DataTable(id="scope-table", classes="status-table", cursor_type="row")
                yield Static("Policy", classes="section-title")
                yield Static(id="policy-status", classes="footnote")
                yield DataTable(
                    id="policy-history-table", classes="status-table", cursor_type="row"
                )
                yield Static("Authentication", classes="section-title")
                yield DataTable(id="auth-table", classes="status-table", cursor_type="row")
                yield Static("Tasks", classes="section-title")
                yield DataTable(id="tasks-table", classes="status-table", cursor_type="row")
                yield Static("Executions", classes="section-title")
                yield DataTable(id="executions-table", classes="status-table", cursor_type="row")
                yield Static("Discovered routes", classes="section-title")
                yield DataTable(id="routes-table", classes="status-table", cursor_type="row")
                yield Static("Parameters", classes="section-title")
                yield DataTable(id="parameters-table", classes="status-table", cursor_type="row")
                yield Static("Forms", classes="section-title")
                yield DataTable(id="forms-table", classes="status-table", cursor_type="row")
                yield Static("Discovered objects", classes="section-title")
                yield DataTable(id="objects-table", classes="status-table", cursor_type="row")

            with TabPane("3 · Events", id="events"), VerticalScroll(id="events-scroll"):
                yield Static(id="events-banner", classes="banner")
                yield DataTable(id="events-table", classes="status-table", cursor_type="row")

            with TabPane("4 · Evidence", id="evidence"), Horizontal(id="evidence-body"):
                with VerticalScroll(id="evidence-list", classes="panel"):
                    yield Static("Captured artifacts", classes="panel-title")
                    yield DataTable(id="evidence-table", cursor_type="row")
                with VerticalScroll(id="evidence-detail", classes="panel"):
                    yield Static(id="evidence-preview", classes="panel-body")

            with TabPane("5 · Audit", id="audit"), VerticalScroll(id="audit-scroll"):
                yield Static(id="audit-banner", classes="banner")
                yield DataTable(id="audit-table", classes="status-table", cursor_type="row")

            with TabPane("6 · Create", id="create"), VerticalScroll(id="create-scroll"):
                yield Static(id="create-banner", classes="banner")
                yield Label("Name", classes="field-label")
                yield Input(id="create-name", placeholder="Aegis Shop baseline")
                yield Label("Target origin", classes="field-label")
                yield Input(id="create-origin", placeholder="http://aegis-shop:8000")
                yield Label("Allowed path", classes="field-label")
                yield Input(id="create-path", value="/", placeholder="/")
                yield Label("Approved by", classes="field-label")
                yield Input(id="create-approver", placeholder="security-owner")
                yield Checkbox("Allow private lab ranges", id="create-private", value=False)
                yield Label("Allowed private CIDR", classes="field-label")
                yield Input(id="create-cidr", value="172.16.0.0/12", placeholder="172.16.0.0/12")
                yield Label("Authorization hours", classes="field-label")
                yield Input(id="create-hours", value="24", placeholder="24")
                yield Button("Create assessment", id="create-submit", variant="primary")
                yield Static(id="create-note", classes="footnote")

            with TabPane("7 · Help", id="help"):
                yield Markdown(HELP_MARKDOWN, id="help-markdown")
        yield Footer()

    # ---------------------------------------------------------------- lifecycle
    async def on_mount(self) -> None:
        if not self._skip_splash:
            self.run_worker(self._show_splash(), exclusive=True)
        else:
            self._refresh_all()

    async def _show_splash(self) -> None:
        """Show splash animation, then refresh."""
        await self.push_screen_wait(KairosSplash())
        self._refresh_all()

    def on_unmount(self) -> None:
        if self._event_task is not None:
            self._event_task.cancel()
        if self._owns_client and isinstance(self._client, HttpKairosClient):
            self._client.close()

    # ------------------------------------------------------------------ actions
    def action_show_tab(self, tab_id: str) -> None:
        if tab_id in TAB_IDS:
            self.query_one("#tabs", TabbedContent).active = tab_id

    def action_refresh(self) -> None:
        self._refresh_all()
        self.notify(
            "Refreshed from API" if self._available else "API unavailable",
            severity="warning" if not self._available else "information",
        )

    def action_start(self) -> None:
        assessment_id = self._selected_id
        if assessment_id is None:
            self.notify("Select an assessment first", severity="warning")
            return
        try:
            detail = self._client.get_assessment(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        if not _expected_hostname(detail.rules.target.origins):
            self.notify(
                "An explicit authorized hostname is required before starting.",
                severity="error",
                markup=False,
            )
            return

        def _after_confirm(confirmed: bool | None) -> None:
            if confirmed:
                self._mutate(self._client.start, "started")

        self.push_screen(
            ConfirmStartScreen(detail.assessment.name, detail.rules.target.origins),
            _after_confirm,
        )

    def action_pause(self) -> None:
        self._mutate(self._client.pause, "paused")

    def action_resume(self) -> None:
        self._mutate(self._client.resume, "resumed")

    def action_cancel(self) -> None:
        self._mutate(self._client.cancel, "cancelled")

    def action_policy_check(self) -> None:
        assessment_id = self._selected_id
        if assessment_id is None:
            self.notify("Select an assessment first", severity="warning")
            return
        try:
            detail = self._client.get_assessment(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        origin = next((value for value in detail.rules.target.origins if "*" not in value), "")
        path = detail.rules.target.allowed_paths[0] if detail.rules.target.allowed_paths else "/"

        def _after_request(request: ProbeActionRequest | None) -> None:
            if request is None:
                return
            try:
                response = self._client.policy_check(assessment_id, request)
            except KairosClientError as exc:
                self.notify(str(exc), severity="error", markup=False)
                return
            decision = response.decision
            value = decision.decision.value
            color = "#3fb950" if value == "ALLOW" else "#f85149"
            reasons = ", ".join(decision.reasons)
            self._policy_rows.setdefault(assessment_id, []).append(
                (f"{request.origin}{request.path}", value, reasons, decision.policy_version)
            )
            self.query_one("#policy-status", Static).update(
                f"[#8b949e]Last check:[/] [bold]{_markup(request.origin)}{_markup(request.path)}[/] "
                f"→ [bold {color}]{_markup(value)}[/] · {_markup(reasons)}"
            )
            self._fill_table(
                "#policy-history-table",
                ("Proposed target", "Decision", "Reasons", "Policy version"),
                self._policy_rows.get(assessment_id, []),
                keys=[f"{target}" for target, _, _, _ in self._policy_rows.get(assessment_id, [])],
            )
            self.notify(
                f"Policy decision: {value}",
                severity="warning" if value != "ALLOW" else "information",
                markup=False,
            )
            self._refresh_events(assessment_id)
            self._refresh_audit()

        self.push_screen(PolicyCheckScreen(origin, path), _after_request)

    @on(DataTable.RowSelected, "#assessments-table")
    def _on_assessment_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        assessment_id = str(event.row_key.value)
        self._select_assessment(assessment_id)

    @on(DataTable.RowSelected, "#evidence-table")
    def _on_evidence_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        evidence_id = str(event.row_key.value)
        try:
            view = self._client.get_evidence(evidence_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        parts: list[str] = []
        parts.append(f"[bold #58a6ff]{escape(evidence_id)}[/]")
        integrity = "verified" if view.integrity_verified else "NOT VERIFIED"
        parts.append(f"[dim]{integrity}[/]")
        parts.append(f"Type: {escape(view.evidence.type.value)}")
        parts.append(f"Observed: {escape(view.evidence.observed_at.isoformat())}")
        if view.redacted_request_preview:
            parts.append("\n[bold]Request:[/]" + "\n" + escape(view.redacted_request_preview))
        if view.redacted_response_preview:
            parts.append("\n[bold]Response:[/]" + "\n" + escape(view.redacted_response_preview))
        self.query_one("#evidence-preview", Static).update("\n".join(parts))

    @on(DataTable.RowSelected, "#audit-table")
    def _on_audit_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        audit_id = str(event.row_key.value)
        try:
            events = self._client.list_audit()
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        audit_event = next((item for item in events.items if item.event_id == audit_id), None)
        if audit_event is None:
            self.notify("Audit event is no longer loaded; refresh first.", severity="warning")
            return
        self._open_detail(
            f"Audit event {audit_event.event_id}",
            _contract_fields(audit_event),
            subtitle="append-only hash-chained audit record",
        )

    @on(Button.Pressed, "#create-submit")
    def _create_from_form(self) -> None:
        name = self.query_one("#create-name", Input).value.strip()
        origin = self.query_one("#create-origin", Input).value.strip()
        path = self.query_one("#create-path", Input).value.strip() or "/"
        approver = self.query_one("#create-approver", Input).value.strip()
        hours_raw = self.query_one("#create-hours", Input).value.strip() or "24"
        allow_private = self.query_one("#create-private", Checkbox).value
        cidr_raw = self.query_one("#create-cidr", Input).value.strip()
        cidrs: list[str] = []
        try:
            hours = int(hours_raw)
            if hours <= 0:
                raise ValueError
            if allow_private:
                if not cidr_raw:
                    raise ValueError("an allowed private CIDR is required")
                ipaddress.ip_network(cidr_raw, strict=False)
                cidrs = [cidr_raw]
            request = CreateAssessmentRequest(
                name=name,
                target_origins=[origin],
                allowed_paths=[path],
                approved_by=approver,
                expires_at=datetime.now(UTC) + timedelta(hours=hours),
                allow_private_ranges=allow_private,
                allowed_private_cidrs=cidrs,
            )
            detail = self._client.create_assessment(request)
        except (ValueError, KairosClientError) as exc:
            self.notify(str(exc) or "invalid assessment form", severity="error", markup=False)
            return
        self._refresh_all()
        self._select_assessment(detail.assessment.assessment_id)
        self.action_show_tab("assessments")
        self.notify("Assessment created", severity="information")

    # ------------------------------------------------------------------ helpers
    def _mutate(self, operation: Callable[[str], AssessmentDetail], label: str) -> None:
        assessment_id = self._selected_id
        if assessment_id is None:
            self.notify("Select an assessment first", severity="warning")
            return
        try:
            detail = operation(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            self._refresh_all()
            return
        self._refresh_all()
        state = getattr(detail.assessment, "state", AssessmentState.CREATED).value
        self.notify(f"Assessment {label}; state {state}", severity="information")

    def _refresh_all(self) -> None:
        try:
            health = self._client.health()
            summary = self._client.list_assessments()
        except KairosClientError as exc:
            self._available = False
            self.query_one("#health-banner", Static).update(
                f"[bold #f85149]API UNAVAILABLE[/]\n[#8b949e]{escape(str(exc))}[/]"
            )
            self.query_one("#assessments-note", Static).update(
                "No live data. Incomplete or failed reads are never shown as clean."
            )
            return
        self._available = True
        self.query_one("#health-banner", Static).update(
            f"[bold #58a6ff]APPLICATION API · {escape(health.status.upper())}[/]\n"
            f"[#8b949e]database {'ok' if health.database_ok else 'DOWN'} · "
            f"audit chain {'valid' if health.audit_chain_valid else 'INVALID'} · "
            f"engine {escape(health.workflow_engine)}[/]"
        )
        self._set_stat("stat-assessments", str(summary.total), "assessments")
        self._set_stat(
            "stat-active",
            str(
                sum(
                    1
                    for item in summary.items
                    if "COMPLETED" not in item.assessment.state.value
                    and item.assessment.state.value not in {"BLOCKED", "FAILED", "CANCELLED"}
                )
            ),
            "active",
        )
        self._set_stat(
            "stat-audit", "valid" if health.audit_chain_valid else "INVALID", "audit chain"
        )
        self._set_stat("stat-engine", health.workflow_engine, "engine")

        table = self.query_one("#assessments-table", DataTable)
        table.clear(columns=True)
        table.add_columns(
            "Assessment", "State", "Origins", "Tasks", "Evidence", "Requests", "Paused"
        )
        for item in summary.items:
            table.add_row(
                Text(item.assessment.name, style="#e6edf3"),
                _state_text(item.assessment.state.value),
                ", ".join(item.origins),
                str(item.task_count),
                str(item.evidence_count),
                f"{item.requests_used}/{item.max_total_requests}",
                "yes" if item.paused else "no",
                key=item.assessment.assessment_id,
            )
        self.query_one("#assessments-note", Static).update(
            "Select a row for detail. Press s/p/u/c for lifecycle actions, k for a passive policy check."
        )
        if self._selected_id is None and summary.items:
            self._select_assessment(summary.items[0].assessment.assessment_id)
        elif self._selected_id is not None:
            self._load_detail(self._selected_id)
            self._refresh_events(self._selected_id)
        self._refresh_audit()

    def _set_stat(self, widget_id: str, value: str, label: str) -> None:
        self.query_one(f"#{widget_id}", Static).update(
            f"[bold #58a6ff]{escape(value)}[/]\n[#8b949e]{label}[/]"
        )

    def _select_assessment(self, assessment_id: str) -> None:
        changed = self._selected_id != assessment_id
        self._selected_id = assessment_id
        if changed:
            self._last_seq = 0
            self._events_by_id.clear()
            events = self.query_one("#events-table", DataTable)
            events.clear(columns=True)
        self._load_detail(assessment_id)
        self._refresh_events(assessment_id)

    def _load_detail(self, assessment_id: str) -> None:
        try:
            detail = self._client.get_assessment(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self._detail = detail
        banner = self.query_one("#detail-banner", Static)
        reason = detail.assessment.terminal_reason
        reason_line = f"\n[bold #f85149]Reason:[/] [#f85149]{escape(reason)}[/]" if reason else ""
        preflight_line = ""
        if detail.preflight is not None:
            preflight_passed = detail.preflight.passed
            color = "#3fb950" if preflight_passed else "#f85149"
            status = "passed" if preflight_passed else "FAILED"
            failing = [check.detail for check in detail.preflight.checks if not check.passed]
            tail = f" - {escape('; '.join(failing))}" if failing else ""
            preflight_line = f"\n[#8b949e]preflight:[/] [bold {color}]{status}[/]{tail}"
        banner.update(
            f"[bold #58a6ff]{escape(detail.assessment.name)}[/]  "
            f"{_state_text(detail.assessment.state.value)}\n"
            f"[#8b949e]{escape(assessment_id)} · {escape(detail.assessment.engagement_id)} · "
            f"paused={'yes' if detail.paused else 'no'} · "
            f"requests={detail.requests_used}[/]"
            f"{reason_line}{preflight_line}"
        )
        self._fill_table(
            "#scope-table",
            ("Origin", "Path", "Methods", "Excluded"),
            [
                (
                    entry.origin,
                    entry.path,
                    ", ".join(entry.methods),
                    "yes" if entry.excluded else "no",
                )
                for entry in detail.scope_entries
            ],
            keys=[f"{entry.origin}|{entry.path}" for entry in detail.scope_entries],
        )
        excluded_count = sum(1 for entry in detail.scope_entries if entry.excluded)
        explicit_origins = [origin for origin in detail.rules.target.origins if "*" not in origin]
        self.query_one("#scope-status", Static).update(
            f"[#8b949e]{len(detail.scope_entries)} scope entries · "
            f"{excluded_count} exclusion(s) · "
            f"{len(explicit_origins)} explicit origin(s) · "
            f"authorization expires {escape(detail.rules.authorization.expires_at.isoformat())}[/]"
        )
        policy_rows = self._policy_rows.get(assessment_id, [])
        if policy_rows:
            last_target, last_value, last_reasons, _ = policy_rows[-1]
            color = "#3fb950" if last_value == "ALLOW" else "#f85149"
            self.query_one("#policy-status", Static).update(
                f"[#8b949e]Last check:[/] [bold]{escape(last_target)}[/] "
                f"→ [bold {color}]{escape(last_value)}[/] · {escape(last_reasons)}"
            )
        else:
            self.query_one("#policy-status", Static).update(
                "[#8b949e]No policy check in this session. Press k to evaluate a proposed target.[/]"
            )
        self._fill_table(
            "#policy-history-table",
            ("Proposed target", "Decision", "Reasons", "Policy version"),
            policy_rows,
            keys=[f"{target}" for target, _, _, _ in policy_rows],
        )
        sessions = {session.profile_id: session for session in detail.auth_sessions}
        auth_rows = []
        for profile in detail.auth_profiles:
            session = sessions.get(profile.profile_id)
            auth_rows.append(
                (
                    profile.profile_id,
                    profile.role,
                    profile.login_type.value,
                    session.status.value if session is not None else "PENDING",
                    str(session.probe_status) if session and session.probe_status else "—",
                    str(len(session.evidence_ids)) if session is not None else "0",
                    session.error_code.value if session and session.error_code else "—",
                )
            )
        self._fill_table(
            "#auth-table",
            ("Profile", "Role", "Login", "Session", "Probe", "Evidence", "Error"),
            auth_rows,
            keys=[profile[0] for profile in auth_rows],
        )
        self._fill_table(
            "#tasks-table",
            ("Task", "Status", "Objective", "Risk"),
            [
                (task.task_id, task.status.value, task.objective, task.risk_level.value)
                for task in detail.tasks
            ],
            keys=[task.task_id for task in detail.tasks],
        )
        self._fill_table(
            "#executions-table",
            ("Execution", "Status", "HTTP", "Evidence"),
            [
                (
                    execution.execution_id,
                    execution.status.value,
                    str(execution.http_status or "—"),
                    str(len(execution.evidence_refs)),
                )
                for execution in detail.executions
            ],
            keys=[execution.execution_id for execution in detail.executions],
        )
        try:
            inventory = self._client.get_inventory(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            inventory = None
        self._inventory = inventory
        self._fill_table(
            "#routes-table",
            ("Method", "Template", "Observed URL", "Evidence"),
            [
                (
                    route.method,
                    route.path_template,
                    route.observed_url,
                    route.evidence_ref or "—",
                )
                for route in inventory.routes
            ]
            if inventory is not None
            else [],
            keys=[route.observed_url for route in inventory.routes]
            if inventory is not None
            else [],
        )
        self._fill_table(
            "#parameters-table",
            ("Route", "Name", "Location", "Type", "Source", "Profile"),
            [
                (
                    f"{parameter.route_method} {parameter.route_path_template}",
                    parameter.name,
                    parameter.location.value,
                    parameter.observed_type.value,
                    parameter.source,
                    parameter.owning_profile,
                )
                for parameter in inventory.parameters
            ]
            if inventory is not None
            else [],
            keys=[parameter.name for parameter in inventory.parameters]
            if inventory is not None
            else [],
        )
        self._fill_table(
            "#forms-table",
            ("Method", "Action", "Fields", "Profile", "Evidence"),
            [
                (
                    form.method,
                    form.action_url,
                    ", ".join(form.field_names) or "—",
                    form.owning_profile,
                    form.evidence_ref or "—",
                )
                for form in inventory.forms
            ]
            if inventory is not None
            else [],
            keys=[form.action_url for form in inventory.forms] if inventory is not None else [],
        )
        self._fill_table(
            "#objects-table",
            ("Type", "Value", "Profile", "Evidence"),
            [
                (
                    item.object_type,
                    item.object_value,
                    item.owning_profile,
                    item.evidence_ref or "—",
                )
                for item in inventory.objects
            ]
            if inventory is not None
            else [],
            keys=[item.object_value for item in inventory.objects] if inventory is not None else [],
        )
        evidence = self.query_one("#evidence-table", DataTable)
        evidence.clear(columns=True)
        evidence.add_columns("Evidence", "Type", "Observed")
        for item in detail.evidence:
            evidence.add_row(
                item.evidence_id,
                item.type.value,
                item.observed_at.isoformat(),
                key=item.evidence_id,
            )

    def _fill_table(
        self,
        selector: str,
        columns: Sequence[str],
        rows: Sequence[Sequence[object]],
        keys: Sequence[str] | None = None,
    ) -> None:
        table = self.query_one(selector, DataTable)
        table.clear(columns=True)
        table.add_columns(*columns)
        seen_keys: set[str] = set()
        for idx, row in enumerate(rows):
            raw_key = keys[idx] if keys is not None and idx < len(keys) else None
            key: str | None = raw_key
            if key is not None:
                if key in seen_keys:
                    suffix = idx
                    while f"{raw_key}#{suffix}" in seen_keys:
                        suffix += 1
                    key = f"{raw_key}#{suffix}"
                seen_keys.add(key)
            table.add_row(*(str(value) for value in row), key=key)

    def _refresh_events(self, assessment_id: str) -> None:
        try:
            page = self._client.list_events(assessment_id, since_seq=self._last_seq)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self.query_one("#events-banner", Static).update(
            f"[bold #58a6ff]ORDERED EVENTS[/]  [#8b949e]{escape(assessment_id)} · "
            f"since seq {self._last_seq} · cursor {page.next_seq}[/]"
        )
        table = self.query_one("#events-table", DataTable)
        if self._last_seq == 0:
            table.clear(columns=True)
            table.add_columns("Seq", "Type", "Payload", "Created")
        for message in page.items:
            self._events_by_id[message.event_id] = message
            table.add_row(
                str(message.seq),
                message.event_type,
                json.dumps(message.payload, sort_keys=True)[:120],
                message.created_at.isoformat(),
                key=message.event_id,
            )
            self._last_seq = max(self._last_seq, message.seq)
        self._start_event_stream(assessment_id)

    def _start_event_stream(self, assessment_id: str) -> None:
        if self._event_task is not None:
            self._event_task.cancel()
        self._event_task = asyncio.create_task(
            self._consume_events(assessment_id), name="kairos-tui-events"
        )

    async def _consume_events(self, assessment_id: str) -> None:
        try:
            async for message in self._client.stream_events(
                assessment_id, since_seq=self._last_seq
            ):
                self.call_from_thread(self._append_stream_event, message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - live transport is best-effort
            error_message = f"Event stream interrupted: {exc}"
            self.call_from_thread(
                lambda: self.notify(error_message, severity="warning", markup=False)
            )

    def _append_stream_event(self, message: OutboxMessage) -> None:
        if message.seq <= self._last_seq:
            return
        table = self.query_one("#events-table", DataTable)
        import json

        table.add_row(
            str(message.seq),
            message.event_type,
            json.dumps(message.payload, sort_keys=True)[:120],
            message.created_at.isoformat(),
            key=message.event_id,
        )
        self._last_seq = message.seq

    def _refresh_audit(self) -> None:
        try:
            result = self._client.verify_audit()
            events = self._client.list_audit()
        except KairosClientError as exc:
            self.query_one("#audit-banner", Static).update(
                f"[bold #f85149]AUDIT UNAVAILABLE[/]\n[#8b949e]{escape(str(exc))}[/]"
            )
            self._fill_table(
                "#audit-table",
                ("Type", "Action", "Decision", "Actor", "Assessment", "Time"),
                [],
            )
            return
        self.query_one("#audit-banner", Static).update(
            f"[bold #58a6ff]AUDIT HASH CHAIN[/]\n[#8b949e]"
            f"{'valid' if result.valid else 'INVALID'} · "
            f"{result.verified_events}/{result.total_events} events[/]"
        )
        rows = [
            (
                event.event_type,
                event.action,
                event.decision or "—",
                event.actor,
                event.assessment_id or "—",
                event.timestamp.isoformat(),
            )
            for event in events.items
        ]
        self._fill_table(
            "#audit-table",
            ("Type", "Action", "Decision", "Actor", "Assessment", "Time"),
            rows or [("—", "no audit events", "—", "—", "—", "—")],
            keys=[event.event_id for event in events.items] if events.items else None,
        )

    # --------------------------------------------------------------- inspection
    def _open_detail(
        self,
        title: str,
        fields: Sequence[tuple[str, object]],
        subtitle: str | None = None,
    ) -> None:
        self.push_screen(DetailScreen(title, fields, subtitle=subtitle))

    def _position_label(self, row_index: int, count: int) -> str:
        return f"row {row_index + 1} of {count}"

    @on(DataTable.RowSelected, "#events-table")
    def _on_event_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        message = self._events_by_id.get(str(event.row_key.value))
        if message is None:
            self.notify("Event is not loaded; press r to refresh.", severity="warning")
            return
        self._open_detail(
            f"Outbox event {message.event_id}",
            _contract_fields(message),
            subtitle=f"ordered outbox stream · seq {message.seq}",
        )

    @on(DataTable.RowSelected, "#scope-table")
    def _on_scope_selected(self, event: DataTable.RowSelected) -> None:
        detail = self._detail
        if detail is None or not 0 <= event.cursor_row < len(detail.scope_entries):
            self.notify("Scope entry is not loaded; press r to refresh.", severity="warning")
            return
        entry = detail.scope_entries[event.cursor_row]
        self._open_detail(
            f"Scope entry {entry.origin}{entry.path}",
            _contract_fields(entry),
            subtitle=self._position_label(event.cursor_row, len(detail.scope_entries)),
        )

    @on(DataTable.RowSelected, "#policy-history-table")
    def _on_policy_history_selected(self, event: DataTable.RowSelected) -> None:
        assessment_id = self._selected_id
        rows = self._policy_rows.get(assessment_id, []) if assessment_id is not None else []
        if not 0 <= event.cursor_row < len(rows):
            self.notify("Policy decision is not loaded; press r to refresh.", severity="warning")
            return
        target, decision, reasons, policy_version = rows[event.cursor_row]
        self._open_detail(
            f"Policy decision {decision}",
            [
                ("proposed_target", target),
                ("decision", decision),
                ("reasons", reasons or "—"),
                ("policy_version", policy_version),
            ],
            subtitle=f"dry-run policy check · {self._position_label(event.cursor_row, len(rows))}",
        )

    @on(DataTable.RowSelected, "#auth-table")
    def _on_auth_selected(self, event: DataTable.RowSelected) -> None:
        detail = self._detail
        if detail is None or not 0 <= event.cursor_row < len(detail.auth_profiles):
            self.notify("Auth profiles are not loaded; press r to refresh.", severity="warning")
            return
        profile = detail.auth_profiles[event.cursor_row]
        session = next(
            (item for item in detail.auth_sessions if item.profile_id == profile.profile_id),
            None,
        )
        fields = _contract_fields(profile)
        if session is not None:
            fields += [(f"session.{label}", value) for label, value in _contract_fields(session)]
        self._open_detail(
            f"Auth profile {profile.profile_id} ({profile.role})",
            fields,
            subtitle="secret references only · session values never cross the API",
        )

    @on(DataTable.RowSelected, "#tasks-table")
    def _on_task_selected(self, event: DataTable.RowSelected) -> None:
        detail = self._detail
        if detail is None or not 0 <= event.cursor_row < len(detail.tasks):
            self.notify("Tasks are not loaded; press r to refresh.", severity="warning")
            return
        task = detail.tasks[event.cursor_row]
        self._open_detail(
            f"Task {task.task_id} ({task.status.value})",
            _contract_fields(task),
            subtitle=self._position_label(event.cursor_row, len(detail.tasks)),
        )

    @on(DataTable.RowSelected, "#executions-table")
    def _on_execution_selected(self, event: DataTable.RowSelected) -> None:
        detail = self._detail
        if detail is None or not 0 <= event.cursor_row < len(detail.executions):
            self.notify("Executions are not loaded; press r to refresh.", severity="warning")
            return
        execution = detail.executions[event.cursor_row]
        self._open_detail(
            f"Execution {execution.execution_id} ({execution.status.value})",
            _contract_fields(execution),
            subtitle=self._position_label(event.cursor_row, len(detail.executions)),
        )

    @on(DataTable.RowSelected, "#routes-table")
    def _on_route_selected(self, event: DataTable.RowSelected) -> None:
        inventory = self._inventory
        if inventory is None or not 0 <= event.cursor_row < len(inventory.routes):
            self.notify("Inventory is not loaded; press r to refresh.", severity="warning")
            return
        route = inventory.routes[event.cursor_row]
        self._open_detail(
            f"Route {route.method} {route.path_template}",
            _contract_fields(route),
            subtitle=f"evidence-backed inventory · "
            f"{self._position_label(event.cursor_row, len(inventory.routes))}",
        )

    @on(DataTable.RowSelected, "#parameters-table")
    def _on_parameter_selected(self, event: DataTable.RowSelected) -> None:
        inventory = self._inventory
        if inventory is None or not 0 <= event.cursor_row < len(inventory.parameters):
            self.notify("Inventory is not loaded; press r to refresh.", severity="warning")
            return
        parameter = inventory.parameters[event.cursor_row]
        self._open_detail(
            f"Parameter {parameter.name} ({parameter.location.value})",
            _contract_fields(parameter),
            subtitle=f"evidence-backed inventory · "
            f"{self._position_label(event.cursor_row, len(inventory.parameters))}",
        )

    @on(DataTable.RowSelected, "#forms-table")
    def _on_form_selected(self, event: DataTable.RowSelected) -> None:
        inventory = self._inventory
        if inventory is None or not 0 <= event.cursor_row < len(inventory.forms):
            self.notify("Inventory is not loaded; press r to refresh.", severity="warning")
            return
        form = inventory.forms[event.cursor_row]
        self._open_detail(
            f"Form {form.method} {form.path_template}",
            _contract_fields(form),
            subtitle=f"evidence-backed inventory · "
            f"{self._position_label(event.cursor_row, len(inventory.forms))}",
        )

    @on(DataTable.RowSelected, "#objects-table")
    def _on_object_selected(self, event: DataTable.RowSelected) -> None:
        inventory = self._inventory
        if inventory is None or not 0 <= event.cursor_row < len(inventory.objects):
            self.notify("Inventory is not loaded; press r to refresh.", severity="warning")
            return
        item = inventory.objects[event.cursor_row]
        self._open_detail(
            f"Object {item.object_type} {item.object_value}",
            _contract_fields(item),
            subtitle=f"evidence-backed inventory · "
            f"{self._position_label(event.cursor_row, len(inventory.objects))}",
        )


def build_client() -> KairosClient:
    """Factory used by the headless check to avoid any network access."""

    if os.environ.get("KAIROS_TUI_FAKE") == "1":
        return FakeKairosClient.demo()
    return HttpKairosClient.from_env()
