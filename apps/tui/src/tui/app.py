"""API-backed Kairos assessment shell. Screens render contracts, never internals."""

from __future__ import annotations

import asyncio
import ipaddress
import os
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from rich.markup import escape
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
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
    OutboxMessage,
    ProbeActionRequest,
)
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
| `s` / `p` / `u` / `c` | Start / pause / resume / cancel selected assessment |
| `k` | Run a passive policy check for the selected assessment |
| `q` | Quit |

The event screen resumes from the last seen `seq`; a failed or partial API call
is displayed as unavailable, never as "no issues found".
"""


def _markup(value: object) -> str:
    return escape(str(value))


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

    def __init__(self, client: KairosClient | None = None) -> None:
        super().__init__()
        self._client = client if client is not None else HttpKairosClient.from_env()
        self._owns_client = client is None
        self._selected_id: str | None = None
        self._last_seq = 0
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
                yield DataTable(id="assessments-table", classes="status-table")
                yield Static(id="assessments-note", classes="footnote")

            with TabPane("2 · Detail", id="detail"), VerticalScroll(id="detail-scroll"):
                yield Static(id="detail-banner", classes="banner")
                yield Static("Scope", classes="section-title")
                yield DataTable(id="scope-table", classes="status-table")
                yield Static("Authentication", classes="section-title")
                yield DataTable(id="auth-table", classes="status-table")
                yield Static("Tasks", classes="section-title")
                yield DataTable(id="tasks-table", classes="status-table")
                yield Static("Executions", classes="section-title")
                yield DataTable(id="executions-table", classes="status-table")
                yield Static("Discovered routes", classes="section-title")
                yield DataTable(id="routes-table", classes="status-table")
                yield Static("Parameters", classes="section-title")
                yield DataTable(id="parameters-table", classes="status-table")
                yield Static("Forms", classes="section-title")
                yield DataTable(id="forms-table", classes="status-table")
                yield Static("Discovered objects", classes="section-title")
                yield DataTable(id="objects-table", classes="status-table")

            with TabPane("3 · Events", id="events"), VerticalScroll(id="events-scroll"):
                yield Static(id="events-banner", classes="banner")
                yield DataTable(id="events-table", classes="status-table")

            with TabPane("4 · Evidence", id="evidence"), Horizontal(id="evidence-body"):
                with VerticalScroll(id="evidence-list", classes="panel"):
                    yield Static("Captured artifacts", classes="panel-title")
                    yield DataTable(id="evidence-table")
                with VerticalScroll(id="evidence-detail", classes="panel"):
                    yield Static(id="evidence-preview", classes="panel-body")

            with TabPane("5 · Audit", id="audit"), VerticalScroll(id="audit-scroll"):
                yield Static(id="audit-banner", classes="banner")
                yield DataTable(id="audit-table", classes="status-table")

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
    def on_mount(self) -> None:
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
        self._mutate(self._client.start, "started")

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
            origin = next(
                (value for value in detail.rules.target.origins if "*" not in value), None
            )
            if origin is None:
                raise KairosClientError("no explicit origin is available for a policy check")
            path = detail.rules.target.allowed_paths[0]
            response = self._client.policy_check(
                assessment_id,
                ProbeActionRequest(origin=origin, path=path),
            )
        except (KairosClientError, ValueError) as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self.notify(
            f"Policy decision: {response.decision.decision.value}",
            severity="warning" if response.decision.decision.value != "ALLOW" else "information",
        )
        self._refresh_events(assessment_id)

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
        preview = view.redacted_request_preview or "(no redacted preview)"
        if view.redacted_response_preview:
            preview += "\n\n--- response ---\n" + view.redacted_response_preview
        integrity = "verified" if view.integrity_verified else "NOT VERIFIED"
        self.query_one("#evidence-preview", Static).update(
            f"[bold #58a6ff]{escape(evidence_id)}[/]  [dim]{integrity}[/]\n\n{escape(preview)}"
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
        self._selected_id = assessment_id
        self._load_detail(assessment_id)
        self._refresh_events(assessment_id)

    def _load_detail(self, assessment_id: str) -> None:
        try:
            detail = self._client.get_assessment(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        banner = self.query_one("#detail-banner", Static)
        banner.update(
            f"[bold #58a6ff]{escape(detail.assessment.name)}[/]  "
            f"{_state_text(detail.assessment.state.value)}\n"
            f"[#8b949e]{escape(assessment_id)} · {escape(detail.assessment.engagement_id)} · "
            f"paused={'yes' if detail.paused else 'no'} · "
            f"requests={detail.requests_used}[/]"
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
        )
        self._fill_table(
            "#tasks-table",
            ("Task", "Status", "Objective", "Risk"),
            [
                (task.task_id, task.status.value, task.objective, task.risk_level.value)
                for task in detail.tasks
            ],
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
        )
        try:
            inventory = self._client.get_inventory(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            inventory = None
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
        self, selector: str, columns: Sequence[str], rows: Sequence[Sequence[object]]
    ) -> None:
        table = self.query_one(selector, DataTable)
        table.clear(columns=True)
        table.add_columns(*columns)
        for row in rows:
            table.add_row(*(str(value) for value in row))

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
            import json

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
        except KairosClientError as exc:
            self.query_one("#audit-banner", Static).update(
                f"[bold #f85149]AUDIT UNAVAILABLE[/]\n[#8b949e]{escape(str(exc))}[/]"
            )
            return
        self.query_one("#audit-banner", Static).update(
            f"[bold #58a6ff]AUDIT HASH CHAIN[/]\n[#8b949e]"
            f"{'valid' if result.valid else 'INVALID'} · "
            f"{result.verified_events}/{result.total_events} events[/]"
        )
        self._fill_table("#audit-table", ("Check", "Result"), [("chain", str(result.valid))])


def build_client() -> KairosClient:
    """Factory used by the headless check to avoid any network access."""

    if os.environ.get("KAIROS_TUI_FAKE") == "1":
        return FakeKairosClient.demo()
    return HttpKairosClient.from_env()
