"""API-backed Kairos assessment shell. Screens render contracts, never internals."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from rich.markup import escape
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.css.scalar import ScalarOffset
from textual.events import Resize
from textual.timer import Timer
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
    AssetMappingSnapshot,
    CreateAssessmentRequest,
    GenerateReportRequest,
    InventorySnapshot,
    OutboxMessage,
    ProbeActionRequest,
    SystemHealth,
)
from contracts.assessment import DiscoveryScope
from contracts.audit import AuditEvent
from contracts.base import ContractModel
from contracts.enums import AssessmentState, Decision, ReportFormat, ScopeStatus
from contracts.reporting import FindingReplay
from tui.client import (
    FakeKairosClient,
    HttpKairosClient,
    KairosClient,
    KairosClientError,
)
from tui.screens import (
    ConfirmCancelScreen,
    ConfirmStartScreen,
    DetailScreen,
    KairosSplash,
    PolicyCheckScreen,
    expected_hostname,
    normalize_origin,
)
from tui.theme import (
    ACCENT_CYAN,
    ACCENT_INDIGO,
    ACCENT_TEAL,
    COLOR_DANGER,
    COLOR_SUCCESS,
    COLOR_WARNING,
    KAIROS_THEME,
    PULSE_FRAMES,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    decision_text,
    event_type_text,
    format_http_preview,
    format_proxy_headers,
    markup,
    method_text,
    pill_markup,
    proxy_body_summary,
    redact_proxy_url,
    render_budget_bar,
    risk_text,
    short_timestamp,
    state_text,
)

__all__ = [
    "TAB_IDS",
    "ConfirmCancelScreen",
    "ConfirmStartScreen",
    "DetailScreen",
    "KairosApp",
    "KairosSplash",
    "PolicyCheckScreen",
    "build_client",
]

TAB_IDS = (
    "assessments",
    "detail",
    "events",
    "evidence",
    "audit",
    "reports",
    "proxy",
    "gateway",
    "create",
    "help",
)
TAB_LABELS = (
    ("assessments", "Assessments"),
    ("detail", "Assessment detail"),
    ("events", "Live events"),
    ("evidence", "Evidence"),
    ("audit", "Audit trail"),
    ("reports", "Reports"),
    ("proxy", "Proxy traffic"),
    ("gateway", "Tool gateway"),
    ("create", "New assessment"),
    ("help", "Help & shortcuts"),
)
HELP_MARKDOWN = """\
# Kairos assessment shell

An API-backed **Textual** operator console. It reads and writes only the local
Application API — it never imports a service, an agent, a worker, or the database.
No lab target is contacted from this process.

## Navigation & Actions

| Key | Action |
|---|---|
| `1` … `9`, `0` | Jump to a workspace screen |
| `?` | Open this help guide |
| `/` | Focus the live event filter (on Events screen) |
| `r` | Refresh all views from the Application API |
| `s` | Start selected assessment *(requires typed hostname confirmation)* |
| `p` / `u` / `c` | Pause / resume / cancel selected assessment (confirmation required) |
| `k` | Run a dry-run passive policy check for the selected assessment |
| `Enter` | Inspect the selected table row in a scrollable detail modal |
| `Esc` / `q` | Close active modal (`q` quits from the main shell) |
| `Ctrl+P` | Open the command palette & switch themes |

## Reports & Replay (screen 6)

- Findings of the selected assessment list with severity and confidence status;
  `Enter` opens the full **replay**: validations, provenance and limitations.
- Report artifacts list with format and version; `Enter` previews the stored bytes.
- Generate JSON / Markdown / HTML / PDF / SARIF artifacts for the selected
  assessment. Incomplete assessments always render with their limitations.

## Tool Gateway (screen 8)

- Audit-backed tool-gateway activity: grant decisions, DNS/web egress decisions,
  gateway results and finished tool runs (ADR 016-018).
- Newest first; `Enter` opens the full hash-chained `AuditEvent`. Failed reads
  and truncated audit windows render explicitly instead of an empty clean view.

## Safety Invariants

- **No silent clean states:** Failed, partial, or unavailable API responses always render as errors — never as "no issues found".
- **Strict markup escaping:** All dynamic contract values are escaped before rendering.
- **Evidence before intelligence:** Secrets stay as references (`secret://...`) and never cross the API.
- **Responsive layout:** Adapts smoothly from compact `80x24` terminals to wide operator consoles.
"""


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


def _payload_str(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    return value if isinstance(value, str) else ""


def _gateway_destination(question: object) -> tuple[str, str]:
    """Return (signal, destination) for one audit-logged gateway question."""

    if not isinstance(question, dict):
        return "EGRESS", "—"
    dns = question.get("dns")
    if isinstance(dns, dict):
        name = dns.get("name")
        record_type = dns.get("record_type")
        destination = " ".join(
            part for part in (name, record_type) if isinstance(part, str) and part
        )
        return "DNS", destination or "—"
    web = question.get("web")
    if isinstance(web, dict):
        method = web.get("method")
        scheme = web.get("scheme")
        host = web.get("host")
        port = web.get("port")
        path = web.get("path")
        if (
            isinstance(method, str)
            and isinstance(scheme, str)
            and isinstance(host, str)
            and isinstance(port, int)
            and isinstance(path, str)
        ):
            return "WEB", f"{method} {scheme}://{host}:{port}{path}"
    return "EGRESS", "—"


def _gateway_activity(
    event: AuditEvent, grant_tools: Mapping[str, str]
) -> tuple[str, str, str, str] | None:
    """Classify one audit event as (signal, tool, target, verdict), or None."""

    payload = event.payload
    if event.event_type == "GATEWAY_RESULT":
        grant_id = _payload_str(payload, "grant_id")
        tool = grant_tools.get(grant_id, "—")
        outcome = _payload_str(payload, "outcome") or "—"
        details: list[str] = []
        http_status = payload.get("http_status")
        if isinstance(http_status, int):
            details.append(f"HTTP {http_status}")
        duration = payload.get("duration_ms")
        if isinstance(duration, int):
            details.append(f"{duration} ms")
        detail = _payload_str(payload, "detail")
        if detail:
            details.append(detail[:80])
        return "RESULT", tool, " · ".join(details) or "—", outcome
    if event.action == "tool_grant":
        tool = _payload_str(payload, "tool_id") or "—"
        return "GRANT", tool, "tool run grant", event.decision or "—"
    if event.action == "tool_egress":
        signal, destination = _gateway_destination(payload.get("question"))
        tool = _payload_str(payload, "tool_id") or "—"
        return signal, tool, destination, event.decision or "—"
    if event.action == "tool_run":
        tool = _payload_str(payload, "tool_id") or "—"
        counts = [
            f"{payload[key]} {label}"
            for key, label in (
                ("assets", "assets"),
                ("observations", "obs"),
                ("relationships", "rel"),
            )
            if isinstance(payload.get(key), int)
        ]
        status = _payload_str(payload, "status") or "—"
        return "TOOL RUN", tool, " · ".join(counts) or "—", status
    return None


class KairosApp(App[None]):
    """A live client of the Application API; no target or repository access."""

    CSS_PATH = "app.tcss"
    TITLE = "KAIROS"
    SUB_TITLE = "Black-Box Assessment Shell"

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("1", "show_tab('assessments')", "Assessments", show=False),
        Binding("2", "show_tab('detail')", "Detail", show=False),
        Binding("3", "show_tab('events')", "Events", show=False),
        Binding("4", "show_tab('evidence')", "Evidence", show=False),
        Binding("5", "show_tab('audit')", "Audit", show=False),
        Binding("6", "show_tab('reports')", "Reports", show=False),
        Binding("7", "show_tab('proxy')", "Proxy", show=False),
        Binding("8", "show_tab('gateway')", "Gateway", show=False),
        Binding("9", "show_tab('create')", "Create", show=False),
        Binding("0", "show_tab('help')", "Help", show=False),
        Binding("question_mark", "show_tab('help')", "Help", show=True),
        Binding("slash", "focus_filter", "Filter", show=False),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("s", "start", "Start", show=False),
        Binding("p", "pause", "Pause", show=False),
        Binding("u", "resume", "Resume", show=False),
        Binding("c", "cancel", "Cancel", show=False),
        Binding("k", "policy_check", "Policy", show=False),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(self, client: KairosClient | None = None, *, skip_splash: bool = False) -> None:
        super().__init__()
        self.register_theme(KAIROS_THEME)
        self.theme = KAIROS_THEME.name
        self._client = client if client is not None else HttpKairosClient.from_env()
        self._owns_client = client is None
        self._skip_splash = skip_splash
        self._selected_id: str | None = None
        self._last_seq = 0
        self._policy_rows: dict[str, list[tuple[str, str, str, str]]] = {}
        self._detail: AssessmentDetail | None = None
        self._inventory: InventorySnapshot | None = None
        self._asset_mapping: AssetMappingSnapshot | None = None
        self._replay_by_finding: dict[str, FindingReplay] = {}
        self._gateway_by_id: dict[str, AuditEvent] = {}
        self._events_by_id: dict[str, OutboxMessage] = {}
        self._events_order: list[OutboxMessage] = []
        self._event_filter = ""
        self._event_task: asyncio.Task[None] | None = None
        self._stream_state: str = "idle"  # idle | live | error
        self._available = False
        self._last_health: SystemHealth | None = None
        self._pulse_index = 0
        self._pulse_timer: Timer | None = None
        self._stat_targets: dict[str, int] = {}
        self._stat_display: dict[str, int] = {}
        self._stat_labels: dict[str, tuple[str, str]] = {}
        self._counter_timer: Timer | None = None
        self._last_tab: str = "assessments"
        self._layout_mode: str = "normal"

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="context-bar"):
            yield Static("WORKSPACE / ASSESSMENTS", id="context-title")
            yield Static("API CONNECTING", id="context-api", classes="context-chip")
            yield Static("UPDATED --:--", id="context-refresh", classes="context-chip")
            yield Static("ASSESSMENT --", id="context-selected", classes="context-chip")
        with TabbedContent(initial="assessments", id="tabs"):
            with (
                TabPane("1 Assessments", id="assessments"),
                VerticalScroll(id="assessments-scroll", classes="tab-scroll"),
            ):
                with Horizontal(id="overview-heading"):
                    with Vertical(id="overview-copy"):
                        yield Static("Assessment command center", id="overview-title")
                        yield Static(
                            "Monitor engagement health, scope, and activity.",
                            id="overview-subtitle",
                        )
                    with Horizontal(id="overview-actions"):
                        yield Button("Refresh", id="overview-refresh")
                        yield Button("New assessment", id="overview-create", variant="primary")
                yield Static(id="health-banner", classes="banner")
                with Grid(id="stat-row"):
                    yield Static("—\nassessments", id="stat-assessments", classes="stat stat-info")
                    yield Static("—\nactive", id="stat-active", classes="stat stat-teal")
                    yield Static("—\naudit chain", id="stat-audit", classes="stat stat-ok")
                    yield Static("—\nengine", id="stat-engine", classes="stat stat-indigo")
                yield Static("Assessments", id="assessments-title", classes="section-title")
                yield DataTable(id="assessments-table", classes="status-table", cursor_type="row")
                yield Static(
                    "No assessments yet. Create one to begin an authorized engagement.",
                    id="assessments-empty",
                    classes="empty-state",
                )
                yield Static(id="assessments-note", classes="footnote")

            with (
                TabPane("2 Detail", id="detail"),
                VerticalScroll(id="detail-scroll", classes="tab-scroll"),
            ):
                yield Static(id="detail-banner", classes="banner")
                yield Static(id="detail-metrics", classes="metrics-strip")
                with Vertical(id="detail-pair-scope", classes="detail-pair"):
                    with Vertical(id="detail-scope", classes="section-card"):
                        yield Static("Scope", id="scope-title", classes="section-title")
                        yield Static(id="scope-status", classes="footnote-tight")
                        yield DataTable(
                            id="scope-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                    with Vertical(id="detail-policy", classes="section-card"):
                        yield Static("Policy Checks", id="policy-title", classes="section-title")
                        yield Static(id="policy-status", classes="footnote-tight")
                        yield DataTable(
                            id="policy-history-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                with Vertical(id="detail-auth", classes="section-card"):
                    yield Static("Authentication", id="auth-title", classes="section-title")
                    yield DataTable(
                        id="auth-table", classes="status-table compact-table", cursor_type="row"
                    )
                with Vertical(id="detail-pair-exec", classes="detail-pair"):
                    with Vertical(id="detail-tasks", classes="section-card"):
                        yield Static("Tasks", id="tasks-title", classes="section-title")
                        yield DataTable(
                            id="tasks-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                    with Vertical(id="detail-executions", classes="section-card"):
                        yield Static("Executions", id="executions-title", classes="section-title")
                        yield DataTable(
                            id="executions-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                with Vertical(id="detail-assets", classes="section-card"):
                    yield Static("Engagement assets", id="assets-title", classes="section-title")
                    yield Static(id="mapping-progress", classes="footnote-tight")
                    yield DataTable(
                        id="assets-table", classes="status-table compact-table", cursor_type="row"
                    )
                    yield Static(id="assets-empty", classes="empty-state")
                with Vertical(id="detail-routes", classes="section-card"):
                    yield Static("Discovered routes", id="routes-title", classes="section-title")
                    yield DataTable(id="routes-table", classes="status-table", cursor_type="row")
                with Vertical(id="detail-parameters", classes="section-card"):
                    yield Static("Parameters", id="parameters-title", classes="section-title")
                    yield DataTable(
                        id="parameters-table", classes="status-table", cursor_type="row"
                    )
                with Vertical(id="detail-pair-inv", classes="detail-pair"):
                    with Vertical(id="detail-forms", classes="section-card"):
                        yield Static("Forms", id="forms-title", classes="section-title")
                        yield DataTable(
                            id="forms-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                    with Vertical(id="detail-objects", classes="section-card"):
                        yield Static(
                            "Discovered objects", id="objects-title", classes="section-title"
                        )
                        yield DataTable(
                            id="objects-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )

            with (
                TabPane("3 Events", id="events"),
                VerticalScroll(id="events-scroll", classes="tab-scroll"),
            ):
                yield Static(id="events-banner", classes="banner")
                with Horizontal(id="events-toolbar"):
                    yield Input(
                        id="events-filter",
                        placeholder="Filter events by type or payload… (press /)",
                    )
                    yield Button("Clear", id="events-filter-clear")
                yield DataTable(
                    id="events-table", classes="status-table tall-table", cursor_type="row"
                )
                yield Static(id="events-empty", classes="empty-state")
                yield Static(id="events-note", classes="footnote")

            with (
                TabPane("4 Evidence", id="evidence"),
                Vertical(id="evidence-body"),
            ):
                yield Static(id="evidence-banner", classes="banner")
                with Vertical(id="evidence-list", classes="panel"):
                    yield Static("Captured artifacts", id="evidence-title", classes="panel-title")
                    yield Static(id="evidence-empty", classes="empty-state")
                    yield DataTable(id="evidence-table", cursor_type="row")
                with VerticalScroll(id="evidence-detail", classes="panel"):
                    yield Static("Artifact inspector", classes="panel-title")
                    yield Static(
                        f"[{TEXT_MUTED}]Select an evidence row to inspect its verified integrity "
                        f"and redacted HTTP exchange.[/]",
                        id="evidence-preview",
                        classes="panel-body",
                    )

            with (
                TabPane("5 Audit", id="audit"),
                VerticalScroll(id="audit-scroll", classes="tab-scroll"),
            ):
                yield Static(id="audit-banner", classes="banner")
                yield DataTable(
                    id="audit-table", classes="status-table tall-table", cursor_type="row"
                )
                yield Static(
                    f"[{TEXT_MUTED}]Press Enter on any row to inspect the full hash-chained "
                    f"audit record.[/]",
                    id="audit-note",
                    classes="footnote",
                )

            with (
                TabPane("6 Reports", id="reports"),
                VerticalScroll(id="reports-scroll", classes="tab-scroll"),
            ):
                yield Static(id="reports-banner", classes="banner")
                with Vertical(id="reports-findings", classes="section-card"):
                    yield Static("Findings", id="reports-findings-title", classes="section-title")
                    yield Static(
                        f"[{TEXT_MUTED}]Press Enter on a finding to open its replay: "
                        f"validations, provenance and limitations.[/]",
                        id="reports-findings-status",
                        classes="footnote-tight",
                    )
                    yield DataTable(
                        id="reports-findings-table",
                        classes="status-table compact-table",
                        cursor_type="row",
                    )
                    yield Static(id="reports-findings-empty", classes="empty-state")
                with Vertical(id="reports-artifacts", classes="section-card"):
                    yield Static(
                        "Report artifacts", id="reports-artifacts-title", classes="section-title"
                    )
                    yield DataTable(
                        id="reports-table", classes="status-table compact-table", cursor_type="row"
                    )
                    yield Static(id="reports-empty", classes="empty-state")
                with Horizontal(id="reports-actions"):
                    yield Button("Generate JSON", id="reports-generate-json")
                    yield Button("Generate Markdown", id="reports-generate-markdown")
                    yield Button("Generate HTML", id="reports-generate-html")
                    yield Button("Generate PDF", id="reports-generate-pdf")
                    yield Button("Generate SARIF", id="reports-generate-sarif")
                yield Static(id="reports-note", classes="footnote")

            with (
                TabPane("7 Proxy", id="proxy"),
                VerticalScroll(id="proxy-scroll", classes="tab-scroll"),
            ):
                yield Static(id="proxy-banner", classes="banner")
                yield Static(
                    "[bold #00ff88]PROXY TRAFFIC · HTTP HISTORY[/]  "
                    "[#94a3b8]·  every request/response captured by the egress proxy[/]",
                    id="proxy-title",
                    classes="section-title",
                )
                yield Static(id="proxy-note", classes="footnote")
                yield DataTable(
                    id="proxy-table",
                    classes="status-table tall-table",
                    cursor_type="row",
                )
                yield Static(id="proxy-empty", classes="empty-state")
                with Horizontal(id="proxy-actions"):
                    yield Button("Refresh", id="proxy-refresh")

            with (
                TabPane("8 Gateway", id="gateway"),
                VerticalScroll(id="gateway-scroll", classes="tab-scroll"),
            ):
                yield Static(id="gateway-banner", classes="banner")
                with Vertical(classes="section-card"):
                    yield Static(
                        "Tool gateway activity", id="gateway-title", classes="section-title"
                    )
                    yield Static(
                        f"[{TEXT_MUTED}]Grant, egress, result and tool-run events from the "
                        f"append-only audit trail · Enter inspects the full audit record · "
                        f"r refreshes[/]",
                        id="gateway-note",
                        classes="footnote-tight",
                    )
                    yield DataTable(
                        id="gateway-table",
                        classes="status-table tall-table",
                        cursor_type="row",
                    )
                    yield Static(id="gateway-empty", classes="empty-state")
                yield Static(id="gateway-footnote", classes="footnote")

            with (
                TabPane("9 Create", id="create"),
                VerticalScroll(id="create-scroll", classes="tab-scroll"),
            ):
                yield Static(
                    f"[bold {ACCENT_CYAN}]NEW ASSESSMENT[/]  "
                    f"[{TEXT_MUTED}]·  authorization-gated black-box engagement[/]\n"
                    f"[{TEXT_SECONDARY}]Record explicit scope origins, approver identity, and "
                    f"expiry before creation.[/]",
                    id="create-banner",
                    classes="banner",
                )
                with Vertical(id="create-grid"):
                    with Vertical(classes="form-col"):
                        yield Label("Name", classes="field-label")
                        yield Input(id="create-name", placeholder="Aegis Shop baseline")
                        yield Label("Target origin", classes="field-label")
                        yield Input(id="create-origin", placeholder="https://target.example:443")
                        yield Label("Root domains (comma-separated)", classes="field-label")
                        yield Input(
                            id="create-root-domains",
                            placeholder="example.com, sub.example.net",
                        )
                        yield Label("Hosts to exclude (comma-separated)", classes="field-label")
                        yield Input(
                            id="create-excluded-hosts",
                            placeholder="staging.example.com",
                        )
                        yield Label("Allowed path", classes="field-label")
                        yield Input(id="create-path", value="/", placeholder="/")
                        yield Static(
                            f"[{TEXT_MUTED}]Use explicit scheme://host:port origins. "
                            f"Bare hosts default to https://host:443. "
                            f"Wildcards require explicit policy opt-in. "
                            f"Discovery roots do not authorize connections; exclusions must "
                            f"belong to a root domain.[/]",
                            classes="form-hint",
                        )
                    with Vertical(classes="form-col"):
                        yield Label("Approved by", classes="field-label")
                        yield Input(id="create-approver", placeholder="security-owner")
                        yield Label("Authorization hours", classes="field-label")
                        yield Input(id="create-hours", value="24", placeholder="24")
                        yield Checkbox("Allow private lab ranges", id="create-private", value=False)
                        yield Label("Allowed private CIDR", classes="field-label", id="cidr-label")
                        yield Input(
                            id="create-cidr",
                            value="172.16.0.0/12",
                            placeholder="172.16.0.0/12",
                            disabled=True,
                        )
                yield Static(id="create-preview", classes="preview-card")
                with Horizontal(id="create-actions"):
                    yield Button("Create assessment", id="create-submit", variant="primary")
                    yield Button("Reset form", id="create-reset")
                yield Static(id="create-note", classes="footnote")

            with TabPane("0 Help", id="help"), VerticalScroll(id="help-scroll"):
                yield Markdown(HELP_MARKDOWN, id="help-markdown")
        yield Static(id="key-hints")
        yield Footer()

    # ---------------------------------------------------------------- lifecycle
    async def on_mount(self) -> None:
        self._apply_responsive_classes(self.size.width, self.size.height)
        self._sync_navigation("assessments")
        self._update_create_preview()
        if not self._skip_splash:
            self.run_worker(self._show_splash(), exclusive=True)
        else:
            self._refresh_all()

    async def _show_splash(self) -> None:
        """Show animated splash screen, then load live data and start subtle pulse."""

        await self.push_screen_wait(KairosSplash())
        self._refresh_all()
        self._start_pulse()
        self._animate_tab_entrance("assessments")

    def on_unmount(self) -> None:
        if self._pulse_timer is not None:
            self._pulse_timer.stop()
            self._pulse_timer = None
        if self._counter_timer is not None:
            self._counter_timer.stop()
            self._counter_timer = None
        if self._event_task is not None:
            self._event_task.cancel()
        if self._owns_client and isinstance(self._client, HttpKairosClient):
            self._client.close()

    def on_resize(self, event: Resize) -> None:
        self._apply_responsive_classes(event.size.width, event.size.height)

    def _apply_responsive_classes(self, width: int, height: int) -> None:
        """Switch layout density classes smoothly as the terminal resizes."""

        screen = self.screen
        if width < 100:
            mode = "compact"
        elif width >= 132:
            mode = "wide"
        else:
            mode = "normal"
        self._layout_mode = mode
        screen.set_class(mode == "compact", "-compact")
        screen.set_class(mode == "normal", "-normal")
        screen.set_class(mode == "wide", "-wide")
        screen.set_class(height < 30, "-short")

    # --------------------------------------------------------------- animations
    def _start_pulse(self) -> None:
        if self._pulse_timer is None:
            self._pulse_timer = self.set_interval(0.55, self._on_pulse_tick)

    def _on_pulse_tick(self) -> None:
        if not self.is_running:
            return
        self._pulse_index = (self._pulse_index + 1) % len(PULSE_FRAMES)
        try:
            if self._available and self._last_health is not None:
                self._render_health_banner(self._last_health)
            if self._selected_id is not None:
                self._render_events_banner(self._selected_id, self._last_seq)
        except NoMatches:
            return

    def _animate_tab_entrance(self, tab_id: str) -> None:
        """Subtle fade + slide lift on tab transitions (skipped in headless mode)."""

        if self._skip_splash:
            return
        target_map = {
            "assessments": "#assessments-scroll",
            "detail": "#detail-scroll",
            "events": "#events-scroll",
            "evidence": "#evidence-body",
            "audit": "#audit-scroll",
            "reports": "#reports-scroll",
            "proxy": "#proxy-scroll",
            "gateway": "#gateway-scroll",
            "create": "#create-scroll",
            "help": "#help-scroll",
        }
        selector = target_map.get(tab_id)
        if selector is None:
            return
        try:
            container = self.query_one(selector)
        except Exception:
            return
        container.styles.opacity = 0.25
        container.styles.offset = ScalarOffset.from_offset((0, 1))
        container.styles.animate("opacity", value=1.0, duration=0.16, easing="out_cubic")

        def _settle() -> None:
            if container.is_mounted:
                container.styles.offset = ScalarOffset.from_offset((0, 0))

        self.set_timer(0.05, _settle)

    def _animate_stat_count(self, widget_id: str, target: int, label: str, color: str) -> None:
        """Animate numeric KPI counters quickly when values change in live mode."""

        if self._skip_splash:
            self._stat_targets[widget_id] = target
            self._stat_display[widget_id] = target
            self._set_stat(widget_id, str(target), label, color=color)
            return

        current = self._stat_display.get(widget_id, 0)
        self._stat_targets[widget_id] = target
        self._stat_labels[widget_id] = (label, color)
        if current == target:
            self._set_stat(widget_id, str(target), label, color=color)
            return
        if self._counter_timer is None:
            self._counter_timer = self.set_interval(0.035, self._tick_counters)

    def _tick_counters(self) -> None:
        still_running = False
        for widget_id, target in list(self._stat_targets.items()):
            current = self._stat_display.get(widget_id, 0)
            if current == target:
                continue
            delta = target - current
            step = max(1, abs(delta) // 3)
            nxt = current + step if delta > 0 else current - step
            if (delta > 0 and nxt > target) or (delta < 0 and nxt < target):
                nxt = target
            self._stat_display[widget_id] = nxt
            label, color = self._stat_labels.get(widget_id, ("", ACCENT_CYAN))
            self._set_stat(widget_id, str(nxt), label, color=color)
            if nxt != target:
                still_running = True
        if not still_running and self._counter_timer is not None:
            self._counter_timer.stop()
            self._counter_timer = None

    @on(TabbedContent.TabActivated, "#tabs")
    def _on_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        tab_id = event.pane.id or ""
        if tab_id:
            self._sync_navigation(tab_id)
        if tab_id and tab_id != self._last_tab:
            self._last_tab = tab_id
            self._animate_tab_entrance(tab_id)
        if tab_id == "proxy":
            self._refresh_proxy_traffic()
        elif tab_id == "gateway":
            self._refresh_gateway()

    @on(Button.Pressed, "#overview-refresh")
    def _on_overview_refresh(self) -> None:
        self.action_refresh()

    @on(Button.Pressed, "#overview-create")
    def _on_overview_create(self) -> None:
        self.action_show_tab("create")

    def _sync_navigation(self, tab_id: str) -> None:
        label = dict(TAB_LABELS).get(tab_id, "Workspace")
        self.query_one("#context-title", Static).update(f"WORKSPACE / {label.upper()}")
        hints = {
            "assessments": "↑/↓ select  ·  Enter details  ·  s start  ·  p pause  ·  u resume  ·  c cancel  ·  k policy",
            "detail": "↑/↓ select row  ·  Enter inspect  ·  k policy check",
            "events": "↑/↓ select  ·  Enter inspect  ·  / filter events",
            "evidence": "↑/↓ select artifact  ·  Enter inspect",
            "audit": "↑/↓ select event  ·  Enter inspect hash-chained record",
            "reports": "↑/↓ select  ·  Enter replay finding or preview report",
            "proxy": "↑/↓ select exchange  ·  Enter inspect masked details",
            "gateway": "↑/↓ select event  ·  Enter inspect audit record",
            "create": "Tab move between fields  ·  Enter create authorized assessment",
            "help": "↑/↓ scroll  ·  Escape return to previous view",
        }
        self.query_one("#key-hints", Static).update(hints.get(tab_id, ""))

    # ------------------------------------------------------------------ actions
    def action_show_tab(self, tab_id: str) -> None:
        if tab_id in TAB_IDS:
            self.query_one("#tabs", TabbedContent).active = tab_id
            self._sync_navigation(tab_id)

    def action_focus_filter(self) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        if tabs.active != "events":
            tabs.active = "events"
        self.query_one("#events-filter", Input).focus()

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
        if not expected_hostname(detail.rules.target.origins):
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
        assessment_id = self._selected_id
        if assessment_id is None:
            self.notify("Select an assessment first", severity="warning")
            return
        try:
            detail = self._client.get_assessment(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return

        def _after_confirm(confirmed: bool | None) -> None:
            if confirmed:
                self._mutate(self._client.cancel, "cancelled")

        self.push_screen(ConfirmCancelScreen(detail.assessment.name), _after_confirm)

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
            color = COLOR_SUCCESS if value == "ALLOW" else COLOR_DANGER
            reasons = ", ".join(decision.reasons)
            self._policy_rows.setdefault(assessment_id, []).append(
                (f"{request.origin}{request.path}", value, reasons, decision.policy_version)
            )
            self.query_one("#policy-status", Static).update(
                f"[{TEXT_SECONDARY}]Last check:[/] "
                f"[bold]{markup(request.origin)}{markup(request.path)}[/] "
                f"→ [bold {color}]{markup(value)}[/] · {markup(reasons)}"
            )
            self._fill_policy_table(self._policy_rows.get(assessment_id, []))
            self.query_one("#policy-title", Static).update(
                self._section_heading(
                    "Policy Checks", len(self._policy_rows.get(assessment_id, []))
                )
            )
            self.notify(
                f"Policy decision: {value}",
                severity="warning" if value != "ALLOW" else "information",
                markup=False,
            )
            self._refresh_events(assessment_id)
            self._refresh_audit()

        self.push_screen(PolicyCheckScreen(origin, path), _after_request)

    # ------------------------------------------------------------ UI callbacks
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
        badge = (
            f"[bold {COLOR_SUCCESS}]✓ SHA-256 VERIFIED[/]"
            if view.integrity_verified
            else f"[bold {COLOR_DANGER}]▲ INTEGRITY NOT VERIFIED[/]"
        )
        parts: list[str] = [
            f"[bold {ACCENT_CYAN}]{escape(evidence_id)}[/]   {badge}",
            (
                f"[{TEXT_SECONDARY}]Type:[/] [bold]{escape(view.evidence.type.value)}[/]   "
                f"[{TEXT_SECONDARY}]Observed:[/] "
                f"{escape(short_timestamp(view.evidence.observed_at.isoformat()))}"
            ),
            (
                f"[{TEXT_SECONDARY}]Target:[/] "
                f"{escape(view.evidence.target.method)} {escape(view.evidence.target.url)}"
            ),
            (f"[{TEXT_SECONDARY}]Auth profile:[/] {escape(view.evidence.context.auth_profile)}"),
        ]
        if view.redacted_request_preview:
            parts.append(
                f"\n[bold {ACCENT_INDIGO}]── Request (redacted) ──[/]\n"
                + format_http_preview(view.redacted_request_preview)
            )
        if view.redacted_response_preview:
            parts.append(
                f"\n[bold {ACCENT_TEAL}]── Response (redacted) ──[/]\n"
                + format_http_preview(view.redacted_response_preview)
            )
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

    @on(DataTable.RowSelected, "#gateway-table")
    def _on_gateway_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        audit_event = self._gateway_by_id.get(str(event.row_key.value))
        if audit_event is None:
            self.notify("Gateway event is not loaded; press r to refresh.", severity="warning")
            return
        self._open_detail(
            f"Audit event {audit_event.event_id}",
            _contract_fields(audit_event),
            subtitle=f"tool gateway activity · {audit_event.action}",
        )

    @on(DataTable.RowSelected, "#reports-findings-table")
    def _on_finding_selected(self, event: DataTable.RowSelected) -> None:
        assessment_id = self._selected_id
        if assessment_id is None or event.row_key is None:
            return
        finding_id = str(event.row_key.value)
        try:
            replay = self._client.get_finding_replay(assessment_id, finding_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self._replay_by_finding[finding_id] = replay
        self._open_detail(
            f"Replay {finding_id}",
            self._replay_fields(replay),
            subtitle="stored records only · confidence is status + checks, never a bare guess",
        )

    @staticmethod
    def _replay_fields(replay: FindingReplay) -> list[tuple[str, object]]:
        finding = replay.finding
        fields: list[tuple[str, object]] = [
            ("confidence_status", finding.confidence.status.value),
            (
                "confidence_score",
                finding.confidence.score if finding.confidence.score is not None else "—",
            ),
            (
                "cvss",
                f"{finding.severity.cvss_version} {finding.severity.score}"
                if finding.severity.score is not None
                else "—",
            ),
            ("proof_verified", "yes" if finding.proof.verified else "no"),
            ("agent_role", replay.agent_role.value if replay.agent_role else "—"),
            ("model_profile", replay.model_profile or "—"),
            ("model_id", replay.model_id or "—"),
            ("exchanges", len(replay.exchanges)),
        ]
        for index, validation in enumerate(replay.validations):
            for name, value in _contract_fields(validation):
                fields.append((f"validation[{index}].{name}", value))
        for limitation in replay.limitations:
            fields.append((f"limitation.{limitation.code}", limitation.message))
        return fields

    @on(DataTable.RowSelected, "#reports-table")
    def _on_report_selected(self, event: DataTable.RowSelected) -> None:
        assessment_id = self._selected_id
        if assessment_id is None or event.row_key is None:
            return
        report_id = str(event.row_key.value)
        try:
            content = self._client.get_report(assessment_id, report_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        artifact = content.artifact
        body = content.content
        if content.content_encoding == "base64":
            preview = f"(binary {content.content_type}, {len(body)} base64 chars — not previewed)"
        else:
            preview = body if len(body) <= 4000 else body[:4000] + "\n… (truncated)"
        self._open_detail(
            f"Report {report_id} ({artifact.format.value} v{artifact.version})",
            [
                ("report_id", artifact.report_id),
                ("format", artifact.format.value),
                ("version", artifact.version),
                ("sha256", artifact.sha256),
                ("integrity_verified", "yes" if content.integrity_verified else "NO"),
                ("content_type", content.content_type),
                ("content", preview),
            ],
            subtitle="immutable stored artifact",
        )

    @on(
        Button.Pressed,
        "#reports-generate-json, #reports-generate-markdown, #reports-generate-html, "
        "#reports-generate-pdf, #reports-generate-sarif",
    )
    def _on_generate_report(self, event: Button.Pressed) -> None:
        assessment_id = self._selected_id
        if assessment_id is None:
            self.notify("Select an assessment first", severity="warning")
            return
        button_id = event.button.id or ""
        format_name = button_id.rsplit("-", 1)[-1].upper()
        try:
            report_format = ReportFormat(format_name)
            artifact = self._client.generate_report(
                assessment_id, GenerateReportRequest(format=report_format)
            )
        except (KairosClientError, ValueError) as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self._refresh_reports(assessment_id)
        self._refresh_audit()
        self.notify(
            f"{artifact.format.value} report v{artifact.version} generated",
            severity="information",
            markup=False,
        )

    @on(Button.Pressed, "#proxy-refresh")
    def _on_proxy_refresh(self) -> None:
        self._refresh_proxy_traffic()

    @on(DataTable.RowSelected, "#proxy-table")
    def _on_proxy_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        exchange_id = str(event.row_key.value)
        try:
            exchange = self._client.get_proxy_traffic(exchange_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        fields: list[tuple[str, object]] = [
            ("Exchange ID", exchange.exchange_id),
            ("Assessment", exchange.assessment_id),
            ("Action", exchange.action_id or "—"),
            ("Method", exchange.method),
            ("URL", redact_proxy_url(exchange.url)),
            ("Status Code", exchange.status_code or "—"),
            ("Decision", exchange.decision.value),
            ("Error Code", exchange.error_code or "—"),
            ("Resolved IPs", ", ".join(exchange.resolved_ips) or "—"),
            ("Created At", short_timestamp(exchange.created_at.isoformat())),
        ]
        if exchange.request_headers:
            fields.append(("Request Headers", format_proxy_headers(exchange.request_headers)))
        if exchange.request_body_b64:
            fields.append(("Request Body", proxy_body_summary(exchange.request_body_b64)))
        if exchange.response_headers:
            fields.append(("Response Headers", format_proxy_headers(exchange.response_headers)))
        if exchange.response_body_b64:
            fields.append(("Response Body", proxy_body_summary(exchange.response_body_b64)))
        self._open_detail(
            f"Proxy Exchange {exchange.exchange_id[:12]}",
            fields,
            subtitle="captured by egress proxy · sensitive values masked",
        )

    @on(Input.Changed, "#events-filter")
    def _on_events_filter_changed(self, event: Input.Changed) -> None:
        self._event_filter = event.value.strip().lower()
        self._render_events_table()

    @on(Button.Pressed, "#events-filter-clear")
    def _on_events_filter_clear(self) -> None:
        filter_input = self.query_one("#events-filter", Input)
        filter_input.value = ""
        self._event_filter = ""
        self._render_events_table()

    @on(Checkbox.Changed, "#create-private")
    def _on_private_changed(self, event: Checkbox.Changed) -> None:
        cidr_input = self.query_one("#create-cidr", Input)
        cidr_input.disabled = not event.value
        self._update_create_preview()

    @on(
        Input.Changed,
        "#create-name, #create-origin, #create-root-domains, #create-excluded-hosts, "
        "#create-path, #create-approver, #create-hours, #create-cidr",
    )
    def _on_create_input_changed(self, _event: Input.Changed) -> None:
        self._update_create_preview()

    @on(Button.Pressed, "#create-reset")
    def _reset_create_form(self) -> None:
        self.query_one("#create-name", Input).value = ""
        self.query_one("#create-origin", Input).value = ""
        self.query_one("#create-root-domains", Input).value = ""
        self.query_one("#create-excluded-hosts", Input).value = ""
        self.query_one("#create-path", Input).value = "/"
        self.query_one("#create-approver", Input).value = ""
        self.query_one("#create-hours", Input).value = "24"
        self.query_one("#create-private", Checkbox).value = False
        self.query_one("#create-cidr", Input).value = "172.16.0.0/12"
        self.query_one("#create-cidr", Input).disabled = True
        self._update_create_preview()

    @on(Button.Pressed, "#create-submit")
    def _create_from_form(self) -> None:
        name = self.query_one("#create-name", Input).value.strip()
        origin = normalize_origin(self.query_one("#create-origin", Input).value)
        path = self.query_one("#create-path", Input).value.strip() or "/"
        approver = self.query_one("#create-approver", Input).value.strip()
        hours_raw = self.query_one("#create-hours", Input).value.strip() or "24"
        allow_private = self.query_one("#create-private", Checkbox).value
        cidr_raw = self.query_one("#create-cidr", Input).value.strip()
        root_domains = self._split_host_list(self.query_one("#create-root-domains", Input).value)
        excluded_hosts = self._split_host_list(
            self.query_one("#create-excluded-hosts", Input).value
        )
        cidrs: list[str] = []
        try:
            if excluded_hosts and not root_domains:
                raise ValueError("root domains are required when hosts are excluded")
            hours = int(hours_raw)
            if hours <= 0:
                raise ValueError("authorization hours must be a positive integer")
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
                discovery=(
                    DiscoveryScope(
                        root_domains=root_domains,
                        excluded_hosts=excluded_hosts,
                    )
                    if root_domains
                    else None
                ),
            )
            detail = self._client.create_assessment(request)
        except (ValueError, KairosClientError) as exc:
            self.notify(str(exc) or "invalid assessment form", severity="error", markup=False)
            return
        self._refresh_all()
        self._select_assessment(detail.assessment.assessment_id)
        self.action_show_tab("assessments")
        self.notify("Assessment created", severity="information")

    def _update_create_preview(self) -> None:
        if not self.is_running:
            return
        name = self.query_one("#create-name", Input).value.strip() or "(unnamed)"
        origin = normalize_origin(self.query_one("#create-origin", Input).value) or (
            "(origin required)"
        )
        root_domains = self._split_host_list(self.query_one("#create-root-domains", Input).value)
        excluded_hosts = self._split_host_list(
            self.query_one("#create-excluded-hosts", Input).value
        )
        path = self.query_one("#create-path", Input).value.strip() or "/"
        approver = self.query_one("#create-approver", Input).value.strip() or "(approver required)"
        hours = self.query_one("#create-hours", Input).value.strip() or "24"
        allow_private = self.query_one("#create-private", Checkbox).value
        cidr = self.query_one("#create-cidr", Input).value.strip()
        scope_mode = (
            f"[{COLOR_WARNING}]private range allowed ({markup(cidr or 'unset')})[/]"
            if allow_private
            else f"[{COLOR_SUCCESS}]public origins only[/]"
        )
        self.query_one("#create-preview", Static).update(
            f"[bold {ACCENT_CYAN}]AUTHORIZATION PREVIEW[/]\n"
            f"[{TEXT_SECONDARY}]Name:[/] [bold]{markup(name)}[/]   "
            f"[{TEXT_SECONDARY}]Approver:[/] {markup(approver)}   "
            f"[{TEXT_SECONDARY}]Window:[/] {markup(hours)}h\n"
            f"[{TEXT_SECONDARY}]Scope:[/] [{ACCENT_TEAL}]{markup(origin)}{markup(path)}[/]   "
            f"[{TEXT_SECONDARY}]Network:[/] {scope_mode}\n"
            f"[{TEXT_SECONDARY}]Discovery roots:[/] "
            f"{markup(', '.join(root_domains) or '(not configured)')}   "
            f"[{TEXT_SECONDARY}]Excluded hosts:[/] "
            f"{markup(', '.join(excluded_hosts) or '(none)')}"
        )

    @staticmethod
    def _split_host_list(value: str) -> list[str]:
        return list(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _section_heading(title: str, count: int) -> str:
        badge_color = ACCENT_CYAN if count > 0 else TEXT_MUTED
        return f"[bold {ACCENT_CYAN}]{markup(title)}[/]  [{badge_color}]({count})[/]"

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

    def _render_health_banner(self, health: SystemHealth) -> None:
        dot = PULSE_FRAMES[self._pulse_index % len(PULSE_FRAMES)]
        status_upper = health.status.upper()
        is_ok = status_upper in {"OK", "HEALTHY"}
        title_color = COLOR_SUCCESS if is_ok else COLOR_WARNING
        banner = self.query_one("#health-banner", Static)
        banner.set_class(False, "-error")
        banner.set_class(is_ok, "-ok")
        pills = "   ".join(
            (
                pill_markup("DB", health.database_ok),
                pill_markup("OBJ", health.object_store_ok),
                pill_markup("PROXY", health.egress_proxy_ok),
                pill_markup(
                    "AUDIT",
                    health.audit_chain_valid,
                    ok_text=f"VALID ({health.audit_event_count})",
                    bad_text="INVALID",
                ),
                f"[{ACCENT_INDIGO}]◆ ENGINE:{markup(health.workflow_engine)}[/]",
            )
        )
        banner.update(
            f"[bold {title_color}]{dot}[/] "
            f"[bold {ACCENT_CYAN}]APPLICATION API · {escape(status_upper)}[/]   "
            f"[{TEXT_MUTED}]v{escape(health.version)}[/]\n{pills}"
        )

    def _refresh_all(self) -> None:
        health_banner = self.query_one("#health-banner", Static)
        try:
            health = self._client.health()
            summary = self._client.list_assessments()
        except KairosClientError as exc:
            self._available = False
            self.set_class(True, "-api-offline")
            self._last_health = None
            self._stream_state = "error"
            api_status = self.query_one("#context-api", Static)
            api_status.update("API OFFLINE")
            api_status.set_class(True, "-error")
            self.query_one("#context-refresh", Static).update("REFRESH FAILED")
            health_banner.set_class(True, "-error")
            health_banner.set_class(False, "-ok")
            health_banner.update(
                f"[bold {COLOR_DANGER}]▲ API UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(exc))}[/]"
            )
            self._set_stat("stat-assessments", "—", "assessments", color=COLOR_DANGER)
            self._set_stat("stat-active", "—", "active", color=COLOR_DANGER)
            self._set_stat("stat-audit", "UNKNOWN", "audit chain", color=COLOR_DANGER)
            self._set_stat("stat-engine", "offline", "engine", color=COLOR_DANGER)
            self.query_one("#assessments-empty", Static).styles.display = "none"
            self.query_one("#assessments-note", Static).update(
                f"[{COLOR_DANGER}]No live data. Incomplete or failed reads are never shown as clean.[/]"
            )
            reason = escape(str(exc))
            for selector, title in (
                ("#detail-banner", "ASSESSMENT DETAIL UNAVAILABLE"),
                ("#events-banner", "EVENT STREAM UNAVAILABLE"),
                ("#evidence-banner", "EVIDENCE UNAVAILABLE"),
                ("#audit-banner", "AUDIT DATA UNAVAILABLE"),
                ("#reports-banner", "REPORTS UNAVAILABLE"),
                ("#proxy-banner", "PROXY TRAFFIC UNAVAILABLE"),
                ("#gateway-banner", "GATEWAY ACTIVITY UNAVAILABLE"),
            ):
                banner = self.query_one(selector, Static)
                banner.set_class(True, "-error")
                banner.set_class(False, "-ok")
                banner.update(
                    f"[bold {COLOR_DANGER}]▲ {title}[/]\n"
                    f"[{TEXT_SECONDARY}]{reason}[/]\n"
                    f"[{TEXT_MUTED}]Press r to retry the Application API.[/]"
                )
            return

        self._available = True
        self.set_class(False, "-api-offline")
        self._last_health = health
        api_status = self.query_one("#context-api", Static)
        api_status.update("API ONLINE")
        api_status.set_class(False, "-error")
        self.query_one("#context-refresh", Static).update(
            f"SYNCED {datetime.now().astimezone().strftime('%H:%M:%S')}"
        )
        self._render_health_banner(health)

        active_count = sum(
            1
            for item in summary.items
            if "COMPLETED" not in item.assessment.state.value
            and item.assessment.state.value not in {"BLOCKED", "FAILED", "CANCELLED"}
        )
        self._animate_stat_count("stat-assessments", summary.total, "assessments", ACCENT_CYAN)
        self._animate_stat_count(
            "stat-active",
            active_count,
            "active",
            COLOR_SUCCESS if active_count > 0 else TEXT_SECONDARY,
        )
        audit_card = self.query_one("#stat-audit", Static)
        audit_card.set_class(health.audit_chain_valid, "stat-ok")
        audit_card.set_class(not health.audit_chain_valid, "stat-danger")
        self._set_stat(
            "stat-audit",
            "✓ valid" if health.audit_chain_valid else "▲ INVALID",
            f"audit · {health.audit_event_count} evt",
            color=COLOR_SUCCESS if health.audit_chain_valid else COLOR_DANGER,
        )
        self._set_stat(
            "stat-engine", health.workflow_engine, "workflow engine", color=ACCENT_INDIGO
        )

        self.query_one("#assessments-title", Static).update(
            self._section_heading("Assessments", summary.total)
        )
        table = self.query_one("#assessments-table", DataTable)
        table.styles.display = "block" if summary.items else "none"
        self.query_one("#assessments-empty", Static).styles.display = (
            "block" if not summary.items else "none"
        )
        table.clear(columns=True)
        table.add_columns("Assessment", "State", "Scope", "Tasks", "Findings", "Request budget")
        for item in summary.items:
            finding_cell = (
                Text(str(item.finding_count), style=f"bold {COLOR_WARNING}")
                if item.finding_count > 0
                else Text("0", style=TEXT_MUTED)
            )
            state_cell = state_text(item.assessment.state.value)
            if item.paused:
                state_cell.append(" / PAUSED", style=f"bold {COLOR_WARNING}")
            task_cell = Text(str(item.task_count), style=TEXT_SECONDARY)
            table.add_row(
                Text(item.assessment.name, style=f"bold {TEXT_PRIMARY}"),
                state_cell,
                Text(", ".join(item.origins), style=ACCENT_CYAN),
                task_cell,
                finding_cell,
                render_budget_bar(item.requests_used, item.max_total_requests),
                key=item.assessment.assessment_id,
            )
        note = (
            f"[{TEXT_MUTED}]Select a row for details. "
            f"[bold {ACCENT_CYAN}]s[/] start · "
            f"[bold {ACCENT_CYAN}]p[/] pause · "
            f"[bold {ACCENT_CYAN}]u[/] resume · "
            f"[bold {ACCENT_CYAN}]c[/] cancel · "
            f"[bold {ACCENT_CYAN}]k[/] policy check[/]"
            if summary.items
            else f"[{TEXT_MUTED}]Use New assessment to create an authorized engagement.[/]"
        )
        self.query_one("#assessments-note", Static).update(note)
        listed_ids = {item.assessment.assessment_id for item in summary.items}
        if self._selected_id is not None and self._selected_id not in listed_ids:
            self._selected_id = None
            self._detail = None
            self.query_one("#context-selected", Static).update("ASSESSMENT --")
        if self._selected_id is None and summary.items:
            self._select_assessment(summary.items[0].assessment.assessment_id)
        if self._selected_id is None:
            self._show_no_assessment_state()
        else:
            self.set_class(False, "-no-assessment")
            self._load_detail(self._selected_id)
            self._refresh_events(self._selected_id)
            self._refresh_reports(self._selected_id)
        self._refresh_audit()
        self._refresh_gateway()
        self._refresh_proxy_traffic()

    def _show_no_assessment_state(self) -> None:
        self.set_class(True, "-no-assessment")
        for selector, title in (
            ("#detail-banner", "NO ASSESSMENT SELECTED"),
            ("#events-banner", "NO ASSESSMENT SELECTED"),
            ("#evidence-banner", "NO ASSESSMENT SELECTED"),
            ("#reports-banner", "NO ASSESSMENT SELECTED"),
        ):
            banner = self.query_one(selector, Static)
            banner.set_class(False, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {ACCENT_CYAN}]{title}[/]\n"
                f"[{TEXT_SECONDARY}]Choose an assessment from screen 1, or create one with screen 9.[/]"
            )

    def _set_stat(
        self, widget_id: str, value: str, label: str, *, color: str = ACCENT_CYAN
    ) -> None:
        self.query_one(f"#{widget_id}", Static).update(
            f"[bold {color}]{escape(value)}[/]\n[{TEXT_SECONDARY}]{escape(label)}[/]"
        )

    def _select_assessment(self, assessment_id: str) -> None:
        changed = self._selected_id != assessment_id
        self._selected_id = assessment_id
        self.set_class(False, "-no-assessment")
        self.query_one("#context-selected", Static).update(f"ASSESSMENT {assessment_id[:12]}")
        if changed:
            self._last_seq = 0
            self._events_by_id.clear()
            self._events_order.clear()
            events = self.query_one("#events-table", DataTable)
            events.clear(columns=True)
        self._load_detail(assessment_id)
        self._refresh_events(assessment_id)
        self._replay_by_finding.clear()
        self._refresh_reports(assessment_id)

    def _fill_policy_table(self, policy_rows: Sequence[tuple[str, str, str, str]]) -> None:
        self._fill_table(
            "#policy-history-table",
            ("Proposed target", "Decision", "Reasons", "Policy version"),
            [
                (
                    Text(target, style=ACCENT_CYAN),
                    decision_text(decision),
                    Text(reasons, style=TEXT_SECONDARY),
                    Text(version, style=TEXT_MUTED),
                )
                for target, decision, reasons, version in policy_rows
            ],
            keys=[f"{target}" for target, _, _, _ in policy_rows],
        )

    def _load_detail(self, assessment_id: str) -> None:
        try:
            detail = self._client.get_assessment(assessment_id)
        except KairosClientError as exc:
            self.set_class(True, "-detail-unavailable")
            banner = self.query_one("#detail-banner", Static)
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ ASSESSMENT DETAIL UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(exc))}[/]\n"
                f"[{TEXT_MUTED}]Press r to retry.[/]"
            )
            self.notify(str(exc), severity="error", markup=False)
            return
        self.set_class(False, "-detail-unavailable")
        self._detail = detail
        self.query_one("#context-selected", Static).update(
            f"ASSESSMENT {markup(detail.assessment.name[:24])}"
        )
        banner = self.query_one("#detail-banner", Static)
        banner.set_class(False, "-error")
        banner.set_class(True, "-ok")
        reason = detail.assessment.terminal_reason
        reason_line = (
            f"\n[bold {COLOR_DANGER}]▲ Reason:[/] [{COLOR_DANGER}]{escape(reason)}[/]"
            if reason
            else ""
        )
        preflight_line = ""
        if detail.preflight is not None:
            preflight_passed = detail.preflight.passed
            color = COLOR_SUCCESS if preflight_passed else COLOR_DANGER
            icon = "✓" if preflight_passed else "▲"
            status = "PASSED" if preflight_passed else "FAILED"
            failing = [check.detail for check in detail.preflight.checks if not check.passed]
            tail = f" · {escape('; '.join(failing))}" if failing else ""
            preflight_line = (
                f"\n[{TEXT_SECONDARY}]Preflight:[/] [bold {color}]{icon} {status}[/]{tail}"
            )
        pause_badge = f"   [bold {COLOR_WARNING}]◆ PAUSED[/]" if detail.paused else ""
        max_reqs = detail.rules.constraints.max_total_requests
        budget_text = render_budget_bar(detail.requests_used, max_reqs, width=10).markup
        banner.update(
            f"[bold {ACCENT_CYAN}]{escape(detail.assessment.name)}[/]   "
            f"{state_text(detail.assessment.state.value).markup}{pause_badge}\n"
            f"[{TEXT_SECONDARY}]{escape(assessment_id)} · "
            f"{escape(detail.assessment.engagement_id)} · requests [/]{budget_text}"
            f"{reason_line}{preflight_line}"
        )

        # Scope
        self._fill_table(
            "#scope-table",
            ("Origin", "Path", "Methods", "Excluded"),
            [
                (
                    Text(entry.origin, style=ACCENT_CYAN),
                    Text(entry.path, style=TEXT_PRIMARY),
                    Text(", ".join(entry.methods), style=TEXT_SECONDARY),
                    Text("▲ yes", style=f"bold {COLOR_DANGER}")
                    if entry.excluded
                    else Text("no", style=TEXT_MUTED),
                )
                for entry in detail.scope_entries
            ],
            keys=[f"{entry.origin}|{entry.path}" for entry in detail.scope_entries],
        )
        excluded_count = sum(1 for entry in detail.scope_entries if entry.excluded)
        explicit_origins = [origin for origin in detail.rules.target.origins if "*" not in origin]
        self.query_one("#scope-title", Static).update(
            self._section_heading("Scope", len(detail.scope_entries))
        )
        self.query_one("#scope-status", Static).update(
            f"[{TEXT_SECONDARY}]{excluded_count} exclusion(s) · "
            f"{len(explicit_origins)} explicit origin(s) · "
            f"expires {escape(short_timestamp(detail.rules.authorization.expires_at.isoformat()))}[/]"
        )

        # Policy
        policy_rows = self._policy_rows.get(assessment_id, [])
        self.query_one("#policy-title", Static).update(
            self._section_heading("Policy Checks", len(policy_rows))
        )
        if policy_rows:
            last_target, last_value, last_reasons, _ = policy_rows[-1]
            color = COLOR_SUCCESS if last_value == "ALLOW" else COLOR_DANGER
            self.query_one("#policy-status", Static).update(
                f"[{TEXT_SECONDARY}]Last check:[/] [bold]{escape(last_target)}[/] "
                f"→ [bold {color}]{escape(last_value)}[/] · {escape(last_reasons)}"
            )
        else:
            self.query_one("#policy-status", Static).update(
                f"[{TEXT_MUTED}]No policy checks in this session. Press "
                f"[bold {ACCENT_CYAN}]k[/] to evaluate a target.[/]"
            )
        self._fill_policy_table(policy_rows)

        # Auth
        sessions = {session.profile_id: session for session in detail.auth_sessions}
        auth_rows: list[tuple[object, ...]] = []
        auth_keys: list[str] = []
        for profile in detail.auth_profiles:
            session = sessions.get(profile.profile_id)
            auth_keys.append(profile.profile_id)
            sess_status = session.status.value if session is not None else "PENDING"
            err_val = session.error_code.value if session and session.error_code else "—"
            auth_rows.append(
                (
                    Text(profile.profile_id, style=ACCENT_CYAN),
                    Text(profile.role, style=TEXT_PRIMARY),
                    Text(profile.login_type.value, style=TEXT_SECONDARY),
                    state_text(sess_status),
                    Text(str(session.probe_status) if session and session.probe_status else "—"),
                    Text(str(len(session.evidence_ids)) if session is not None else "0"),
                    Text(err_val, style=COLOR_DANGER if err_val != "—" else TEXT_MUTED),
                )
            )
        self.query_one("#auth-title", Static).update(
            self._section_heading("Authentication", len(auth_rows))
        )
        self._fill_table(
            "#auth-table",
            ("Profile", "Role", "Login", "Session", "Probe", "Evidence", "Error"),
            auth_rows,
            keys=auth_keys,
        )

        # Tasks
        self.query_one("#tasks-title", Static).update(
            self._section_heading("Tasks", len(detail.tasks))
        )
        self._fill_table(
            "#tasks-table",
            ("Task", "Status", "Objective", "Risk"),
            [
                (
                    Text(task.task_id, style=ACCENT_CYAN),
                    state_text(task.status.value),
                    Text(task.objective, style=TEXT_PRIMARY),
                    risk_text(task.risk_level.value),
                )
                for task in detail.tasks
            ],
            keys=[task.task_id for task in detail.tasks],
        )

        # Executions
        self.query_one("#executions-title", Static).update(
            self._section_heading("Executions", len(detail.executions))
        )
        self._fill_table(
            "#executions-table",
            ("Execution", "Status", "HTTP", "Evidence"),
            [
                (
                    Text(execution.execution_id, style=ACCENT_CYAN),
                    state_text(execution.status.value),
                    Text(str(execution.http_status or "—"), style=TEXT_SECONDARY),
                    Text(str(len(execution.evidence_refs)), style=TEXT_SECONDARY),
                )
                for execution in detail.executions
            ],
            keys=[execution.execution_id for execution in detail.executions],
        )

        try:
            self._asset_mapping = self._client.get_asset_mapping(assessment_id)
        except KairosClientError as exc:
            self._asset_mapping = None
            self.notify(str(exc), severity="error", markup=False)
            self._render_asset_mapping(None, error=str(exc))
        else:
            self._render_asset_mapping(self._asset_mapping)

        # Inventory
        try:
            inventory = self._client.get_inventory(assessment_id)
        except KairosClientError as exc:
            self.notify(str(exc), severity="error", markup=False)
            inventory = None
        self._inventory = inventory

        routes = inventory.routes if inventory is not None else []
        parameters = inventory.parameters if inventory is not None else []
        forms = inventory.forms if inventory is not None else []
        objects = inventory.objects if inventory is not None else []

        self.query_one("#routes-title", Static).update(
            self._section_heading("Discovered routes", len(routes))
        )
        self._fill_table(
            "#routes-table",
            ("Method", "Template", "Observed URL", "Evidence"),
            [
                (
                    method_text(route.method),
                    Text(route.path_template, style=TEXT_PRIMARY),
                    Text(route.observed_url, style=ACCENT_CYAN),
                    Text(route.evidence_ref or "—", style=TEXT_MUTED),
                )
                for route in routes
            ],
            keys=[route.observed_url for route in routes],
        )

        self.query_one("#parameters-title", Static).update(
            self._section_heading("Parameters", len(parameters))
        )
        self._fill_table(
            "#parameters-table",
            ("Route", "Name", "Location", "Type", "Source", "Profile"),
            [
                (
                    Text(f"{p.route_method} {p.route_path_template}", style=TEXT_SECONDARY),
                    Text(p.name, style=f"bold {ACCENT_CYAN}"),
                    Text(p.location.value, style=ACCENT_INDIGO),
                    Text(p.observed_type.value, style=TEXT_PRIMARY),
                    Text(p.source, style=TEXT_SECONDARY),
                    Text(p.owning_profile, style=TEXT_MUTED),
                )
                for p in parameters
            ],
            keys=[p.name for p in parameters],
        )

        self.query_one("#forms-title", Static).update(self._section_heading("Forms", len(forms)))
        self._fill_table(
            "#forms-table",
            ("Method", "Action", "Fields", "Profile", "Evidence"),
            [
                (
                    method_text(form.method),
                    Text(form.action_url, style=ACCENT_CYAN),
                    Text(", ".join(form.field_names) or "—", style=TEXT_PRIMARY),
                    Text(form.owning_profile, style=TEXT_SECONDARY),
                    Text(form.evidence_ref or "—", style=TEXT_MUTED),
                )
                for form in forms
            ],
            keys=[form.action_url for form in forms],
        )

        self.query_one("#objects-title", Static).update(
            self._section_heading("Discovered objects", len(objects))
        )
        self._fill_table(
            "#objects-table",
            ("Type", "Value", "Profile", "Evidence"),
            [
                (
                    Text(item.object_type, style=ACCENT_INDIGO),
                    Text(item.object_value, style=f"bold {ACCENT_CYAN}"),
                    Text(item.owning_profile, style=TEXT_SECONDARY),
                    Text(item.evidence_ref or "—", style=TEXT_MUTED),
                )
                for item in objects
            ],
            keys=[item.object_value for item in objects],
        )

        # Quick summary metrics strip
        self.query_one("#detail-metrics", Static).update(
            "   ".join(
                (
                    f"[{TEXT_SECONDARY}]Scope:[/] [bold {ACCENT_CYAN}]{len(detail.scope_entries)}[/]",
                    f"[{TEXT_SECONDARY}]Auth:[/] [bold {ACCENT_CYAN}]{len(auth_rows)}[/]",
                    f"[{TEXT_SECONDARY}]Tasks:[/] [bold {ACCENT_CYAN}]{len(detail.tasks)}[/]",
                    f"[{TEXT_SECONDARY}]Exec:[/] [bold {ACCENT_CYAN}]{len(detail.executions)}[/]",
                    f"[{TEXT_SECONDARY}]Routes:[/] [bold {ACCENT_TEAL}]{len(routes)}[/]",
                    f"[{TEXT_SECONDARY}]Params:[/] [bold {ACCENT_TEAL}]{len(parameters)}[/]",
                    f"[{TEXT_SECONDARY}]Forms:[/] [bold {ACCENT_TEAL}]{len(forms)}[/]",
                    f"[{TEXT_SECONDARY}]Objects:[/] [bold {ACCENT_TEAL}]{len(objects)}[/]",
                    f"[{TEXT_SECONDARY}]Evidence:[/] [bold {ACCENT_INDIGO}]{len(detail.evidence)}[/]",
                )
            )
        )

        # Evidence list
        self.query_one("#evidence-title", Static).update(
            self._section_heading("Captured artifacts", len(detail.evidence))
        )
        evidence = self.query_one("#evidence-table", DataTable)
        evidence.clear(columns=True)
        evidence.add_columns("Evidence", "Type", "Observed")
        for item in detail.evidence:
            evidence.add_row(
                Text(item.evidence_id, style=ACCENT_CYAN),
                Text(item.type.value, style=ACCENT_INDIGO),
                Text(short_timestamp(item.observed_at.isoformat()), style=TEXT_SECONDARY),
                key=item.evidence_id,
            )
        has_evidence = bool(detail.evidence)
        evidence.styles.display = "block" if has_evidence else "none"
        self.query_one("#evidence-empty", Static).update(
            "No evidence has been captured for this assessment yet."
        )
        self.query_one("#evidence-empty", Static).styles.display = (
            "none" if has_evidence else "block"
        )
        evidence_banner = self.query_one("#evidence-banner", Static)
        evidence_banner.set_class(False, "-error")
        evidence_banner.set_class(True, "-ok")
        evidence_banner.update(
            f"[bold {ACCENT_CYAN}]EVIDENCE[/] · {len(detail.evidence)} artifact(s)"
        )

    def _render_asset_mapping(
        self, snapshot: AssetMappingSnapshot | None, *, error: str | None = None
    ) -> None:
        table = self.query_one("#assets-table", DataTable)
        empty = self.query_one("#assets-empty", Static)
        progress = self.query_one("#mapping-progress", Static)
        if snapshot is None:
            self.query_one("#assets-title", Static).update("Engagement assets")
            progress.update(
                f"[bold {COLOR_WARNING}]ASSET MAPPING UNAVAILABLE[/] · {markup(error or 'Unknown error')}"
            )
            table.styles.display = "none"
            empty.update("Asset mapping data could not be loaded.")
            empty.styles.display = "block"
            return

        shown = len(snapshot.assets)
        suffix = (
            f" · showing {shown} of {snapshot.total_assets}"
            if shown < snapshot.total_assets
            else ""
        )
        self.query_one("#assets-title", Static).update(
            self._section_heading(f"Engagement assets{suffix}", snapshot.total_assets)
        )
        if snapshot.progress.jobs_total:
            progress_status = (
                f"MAPPING JOBS {snapshot.progress.jobs_finished}/"
                f"{snapshot.progress.jobs_total} finished · "
                f"{snapshot.progress.jobs_queued} queued · "
                f"{snapshot.progress.jobs_running} running · "
                f"{snapshot.progress.non_successful_runs} non-successful runs"
            )
        else:
            progress_status = "MAPPING NOT STARTED · no tool jobs submitted"
        progress.update(
            f"[bold {ACCENT_CYAN}]{progress_status}[/] · "
            f"{snapshot.total_assets} found · {snapshot.unknown_assets} unknown scope "
            f"[{TEXT_MUTED}]· engagement {markup(snapshot.engagement_id)}[/]"
        )
        self._fill_table(
            "#assets-table",
            ("Kind", "Asset", "State", "Scope", "Last seen"),
            [
                (
                    Text(asset.kind.value, style=ACCENT_INDIGO),
                    Text(asset.canonical_key, style=ACCENT_CYAN),
                    state_text(asset.state.value),
                    Text(
                        asset.scope_status.value,
                        style=(
                            COLOR_WARNING
                            if asset.scope_status is ScopeStatus.UNKNOWN
                            else COLOR_SUCCESS
                            if asset.scope_status is ScopeStatus.IN_SCOPE
                            else COLOR_DANGER
                        ),
                    ),
                    Text(short_timestamp(asset.last_seen_at.isoformat()), style=TEXT_SECONDARY),
                )
                for asset in snapshot.assets
            ],
            keys=[asset.asset_id for asset in snapshot.assets],
        )
        has_assets = bool(snapshot.assets)
        table.styles.display = "block" if has_assets else "none"
        empty.update("No assets have been mapped for this engagement yet.")
        empty.styles.display = "none" if has_assets else "block"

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
            cells = [cell if isinstance(cell, Text) else str(cell) for cell in row]
            table.add_row(*cells, key=key)

    def _render_events_banner(self, assessment_id: str, cursor_seq: int) -> None:
        dot = PULSE_FRAMES[self._pulse_index % len(PULSE_FRAMES)]
        if self._stream_state == "live":
            stream_badge = f"[bold {COLOR_SUCCESS}]{dot} LIVE[/]"
        elif self._stream_state == "error":
            stream_badge = f"[bold {COLOR_DANGER}]▲ STREAM INTERRUPTED[/]"
        else:
            stream_badge = f"[{TEXT_MUTED}]○ IDLE[/]"
        total = len(self._events_order)
        banner = self.query_one("#events-banner", Static)
        banner.set_class(False, "-error")
        banner.set_class(True, "-ok")
        banner.update(
            f"[bold {ACCENT_CYAN}]ORDERED EVENTS[/]   {stream_badge}\n"
            f"[{TEXT_SECONDARY}]{escape(assessment_id)} · "
            f"loaded {total} event(s) · cursor seq {cursor_seq}[/]"
        )

    def _render_events_table(self) -> None:
        table = self.query_one("#events-table", DataTable)
        table.clear(columns=True)
        table.add_columns("Seq", "Type", "Payload", "Created")
        needle = self._event_filter
        shown = 0
        for message in self._events_order:
            payload_str = json.dumps(message.payload, sort_keys=True)
            if (
                needle
                and needle not in message.event_type.lower()
                and needle not in payload_str.lower()
            ):
                continue
            table.add_row(
                Text(str(message.seq), style=ACCENT_CYAN),
                event_type_text(message.event_type),
                Text(payload_str[:120], style=TEXT_SECONDARY),
                Text(short_timestamp(message.created_at.isoformat()), style=TEXT_MUTED),
                key=message.event_id,
            )
            shown += 1
        empty = self.query_one("#events-empty", Static)
        empty.update(
            f"No events match “{escape(needle)}”."
            if needle
            else "No events have been recorded for this assessment yet."
        )
        empty.styles.display = "none" if shown else "block"
        table.styles.display = "block" if shown else "none"
        note = self.query_one("#events-note", Static)
        if needle:
            note.update(
                f"[{TEXT_SECONDARY}]Showing {shown} of {len(self._events_order)} event(s) matching "
                f"[bold {ACCENT_CYAN}]{escape(needle)}[/] · press Enter to inspect.[/]"
            )
        else:
            note.update(
                f"[{TEXT_MUTED}]Press Enter on any event row to inspect the full outbox payload · "
                f"press [bold {ACCENT_CYAN}]/[/] to filter.[/]"
            )

    def _refresh_events(self, assessment_id: str) -> None:
        try:
            page = self._client.list_events(assessment_id, since_seq=self._last_seq)
        except KairosClientError as exc:
            self._stream_state = "error"
            self.notify(str(exc), severity="error", markup=False)
            self._render_events_banner(assessment_id, self._last_seq)
            return
        for message in page.items:
            if message.event_id not in self._events_by_id:
                self._events_by_id[message.event_id] = message
                self._events_order.append(message)
            self._last_seq = max(self._last_seq, message.seq)
        self._render_events_banner(assessment_id, max(page.next_seq, self._last_seq))
        self._render_events_table()
        self._start_event_stream(assessment_id)

    def _start_event_stream(self, assessment_id: str) -> None:
        if self._event_task is not None:
            self._event_task.cancel()
        self._stream_state = "live"
        self._event_task = asyncio.create_task(
            self._consume_events(assessment_id), name="kairos-tui-events"
        )

    async def _consume_events(self, assessment_id: str) -> None:
        try:
            async for message in self._client.stream_events(
                assessment_id, since_seq=self._last_seq
            ):
                self._append_stream_event(message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - live transport is best-effort
            self._stream_state = "error"
            error_message = f"Event stream interrupted: {exc}"
            self.notify(error_message, severity="warning", markup=False)

    def _append_stream_event(self, message: OutboxMessage) -> None:
        if message.seq <= self._last_seq:
            return
        if message.event_id not in self._events_by_id:
            self._events_by_id[message.event_id] = message
            self._events_order.append(message)
        self._last_seq = message.seq
        payload_str = json.dumps(message.payload, sort_keys=True)
        needle = self._event_filter
        if not needle or needle in message.event_type.lower() or needle in payload_str.lower():
            table = self.query_one("#events-table", DataTable)
            table.add_row(
                Text(str(message.seq), style=ACCENT_CYAN),
                event_type_text(message.event_type),
                Text(payload_str[:120], style=TEXT_SECONDARY),
                Text(short_timestamp(message.created_at.isoformat()), style=TEXT_MUTED),
                key=message.event_id,
            )
        if self._selected_id is not None:
            self._render_events_banner(self._selected_id, self._last_seq)

    def _refresh_audit(self) -> None:
        banner = self.query_one("#audit-banner", Static)
        try:
            result = self._client.verify_audit()
            events = self._client.list_audit()
        except KairosClientError as exc:
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ AUDIT UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(exc))}[/]"
            )
            self._fill_table(
                "#audit-table",
                ("Type", "Action", "Decision", "Actor", "Assessment", "Time"),
                [],
            )
            self.query_one("#audit-table", DataTable).styles.display = "none"
            return

        banner.set_class(not result.valid, "-error")
        banner.set_class(result.valid, "-ok")
        if result.valid:
            status_badge = f"[bold {COLOR_SUCCESS}]✓ CHAIN VERIFIED[/]"
        else:
            broken = (
                f" · broken at {escape(result.broken_event_id)}" if result.broken_event_id else ""
            )
            status_badge = f"[bold {COLOR_DANGER}]▲ CHAIN BROKEN{broken}[/]"
        banner.update(
            f"[bold {ACCENT_CYAN}]AUDIT HASH CHAIN[/]   {status_badge}\n"
            f"[{TEXT_SECONDARY}]{result.verified_events}/{result.total_events} events verified[/]"
        )
        rows = [
            (
                event_type_text(event.event_type),
                Text(event.action, style=TEXT_PRIMARY),
                decision_text(event.decision or "—"),
                Text(event.actor, style=TEXT_SECONDARY),
                Text(event.assessment_id or "—", style=ACCENT_CYAN),
                Text(short_timestamp(event.timestamp.isoformat()), style=TEXT_MUTED),
            )
            for event in events.items
        ]
        self._fill_table(
            "#audit-table",
            ("Type", "Action", "Decision", "Actor", "Assessment", "Time"),
            rows or [("—", "no audit events", "—", "—", "—", "—")],
            keys=[event.event_id for event in events.items] if events.items else None,
        )
        audit_table = self.query_one("#audit-table", DataTable)
        audit_table.styles.display = "block"

    def _refresh_gateway(self) -> None:
        """Render tool-gateway and tool-run activity from the append-only audit trail."""

        banner = self.query_one("#gateway-banner", Static)
        title = self.query_one("#gateway-title", Static)
        note = self.query_one("#gateway-note", Static)
        footnote = self.query_one("#gateway-footnote", Static)
        try:
            result = self._client.list_audit()
        except KairosClientError as exc:
            self._gateway_by_id.clear()
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ TOOL GATEWAY ACTIVITY UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(exc))}[/]"
            )
            self._fill_table(
                "#gateway-table",
                ("Time", "Signal", "Tool", "Target", "Decision / outcome", "Assessment"),
                [],
            )
            gateway_table = self.query_one("#gateway-table", DataTable)
            gateway_table.styles.display = "none"
            gateway_empty = self.query_one("#gateway-empty", Static)
            gateway_empty.update("Gateway activity unavailable because the audit read failed.")
            gateway_empty.styles.display = "block"
            title.update(self._section_heading("Tool gateway activity", 0))
            note.update(
                f"[{COLOR_DANGER}]Failed audit read; gateway activity is unknown, not empty.[/]"
            )
            footnote.update(
                f"[{TEXT_MUTED}]Source: audit trail via Application API · press r to retry[/]"
            )
            return

        grant_tools = {
            _payload_str(event.payload, "grant_id"): _payload_str(event.payload, "tool_id")
            for event in result.items
            if _payload_str(event.payload, "grant_id") and _payload_str(event.payload, "tool_id")
        }
        activities: list[tuple[AuditEvent, str, str, str, str]] = []
        for event in reversed(result.items):
            activity = _gateway_activity(event, grant_tools)
            if activity is not None:
                signal, tool, target, verdict = activity
                activities.append((event, signal, tool, target, verdict))
        self._gateway_by_id = {event.event_id: event for event, *_ in activities}

        rows: list[tuple[object, ...]] = []
        for event, signal, tool, target, verdict in activities:
            verdict_cell = (
                decision_text(verdict) if signal in {"GRANT", "DNS", "WEB"} else state_text(verdict)
            )
            rows.append(
                (
                    Text(short_timestamp(event.timestamp.isoformat()), style=TEXT_MUTED),
                    Text(signal, style=f"bold {ACCENT_TEAL}"),
                    Text(tool, style=ACCENT_CYAN),
                    Text(target, style=TEXT_PRIMARY),
                    verdict_cell,
                    Text(event.assessment_id or "—", style=TEXT_SECONDARY),
                )
            )
        self._fill_table(
            "#gateway-table",
            ("Time", "Signal", "Tool", "Target", "Decision / outcome", "Assessment"),
            rows,
            keys=[event.event_id for event, *_ in activities],
        )
        gateway_table = self.query_one("#gateway-table", DataTable)
        gateway_empty = self.query_one("#gateway-empty", Static)
        gateway_table.styles.display = "block" if activities else "none"
        gateway_empty.update("No tool-gateway activity is present in the audit trail.")
        gateway_empty.styles.display = "none" if activities else "block"
        allowed = sum(
            1
            for _, signal, _, _, verdict in activities
            if signal in {"GRANT", "DNS", "WEB"} and verdict == "ALLOW"
        )
        denied = sum(
            1
            for _, signal, _, _, verdict in activities
            if signal in {"GRANT", "DNS", "WEB"} and verdict == "DENY"
        )
        results = sum(1 for _, signal, _, _, _ in activities if signal == "RESULT")
        runs = sum(1 for _, signal, _, _, _ in activities if signal == "TOOL RUN")
        truncated = result.total > len(result.items)
        banner.set_class(not result.chain_valid, "-error")
        banner.set_class(result.chain_valid, "-ok")
        chain_badge = (
            f"   [bold {COLOR_DANGER}]▲ AUDIT CHAIN INVALID[/]"
            if not result.chain_valid
            else f"   [bold {COLOR_SUCCESS}]✓ AUDIT CHAIN VALID[/]"
        )
        banner.update(
            f"[bold {ACCENT_CYAN}]TOOL GATEWAY ACTIVITY[/]{chain_badge}\n"
            f"[{TEXT_SECONDARY}]{len(activities)} event(s) · {allowed} allow · {denied} deny · "
            f"{results} result(s) · {runs} tool run(s) · "
            f"audit {len(result.items)}/{result.total}[/]"
        )
        title.update(self._section_heading("Tool gateway activity", len(activities)))
        note.update(
            f"[{TEXT_MUTED}]Newest first · press Enter to inspect the hash-chained audit record · "
            f"press r to refresh[/]"
        )
        if truncated:
            footnote.update(
                f"[bold {COLOR_WARNING}]⚠ Audit window truncated: loaded {len(result.items)} of "
                f"{result.total} events; newer gateway activity may be missing.[/]"
            )
        else:
            footnote.update(
                f"[{TEXT_MUTED}]Source: append-only audit trail via Application API · "
                f"every row is one contract-validated AuditEvent[/]"
            )

    def _refresh_proxy_traffic(self) -> None:
        """Load proxy traffic into the inline proxy tab table."""
        try:
            result = self._client.list_proxy_traffic()
        except KairosClientError as exc:
            error = escape(str(exc))
            self.query_one("#proxy-note", Static).update(f"[{COLOR_DANGER}]▲ {error}[/]")
            banner = self.query_one("#proxy-banner", Static)
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(f"[bold {COLOR_DANGER}]▲ PROXY TRAFFIC UNAVAILABLE[/]")
            table = self.query_one("#proxy-table", DataTable)
            table.clear(columns=True)
            table.styles.display = "none"
            empty = self.query_one("#proxy-empty", Static)
            empty.update("Proxy exchanges could not be loaded.")
            empty.styles.display = "block"
            return
        traffic = list(reversed(result.items))
        table = self.query_one("#proxy-table", DataTable)
        table.clear(columns=True)
        table.add_columns("Time", "Method", "URL", "Status", "Assessment", "Decision", "Error")
        for entry in traffic:
            time_str = short_timestamp(entry.created_at.isoformat())
            status_str = str(entry.status_code or "—")
            decision_color = COLOR_SUCCESS if entry.decision == Decision.ALLOW else COLOR_DANGER
            error_str = entry.error_code or "—"
            table.add_row(
                Text(time_str, style=TEXT_SECONDARY),
                Text(entry.method, style=ACCENT_CYAN),
                Text(redact_proxy_url(entry.url), style=TEXT_PRIMARY, no_wrap=False),
                Text(status_str, style=TEXT_SECONDARY),
                Text(entry.assessment_id[:16], style=TEXT_MUTED),
                Text(entry.decision.value, style=decision_color),
                Text(error_str, style=COLOR_DANGER if entry.error_code else TEXT_MUTED),
                key=entry.exchange_id,
            )
        table.styles.display = "block" if traffic else "none"
        proxy_empty = self.query_one("#proxy-empty", Static)
        proxy_empty.update("No proxy exchanges have been captured yet.")
        proxy_empty.styles.display = "none" if traffic else "block"
        proxy_banner = self.query_one("#proxy-banner", Static)
        proxy_banner.set_class(False, "-error")
        proxy_banner.set_class(True, "-ok")
        proxy_banner.update(
            f"[bold {ACCENT_CYAN}]PROXY TRAFFIC[/] · {len(traffic)} exchange(s) captured"
        )
        self.query_one("#proxy-note", Static).update(
            f"[{TEXT_MUTED}]Press Enter on a row to inspect · [bold #00ff88]r[/] refresh[/]"
        )

    def _refresh_reports(self, assessment_id: str) -> None:
        banner = self.query_one("#reports-banner", Static)
        try:
            findings = self._client.list_findings(assessment_id)
            reports = self._client.list_reports(assessment_id)
        except KairosClientError as exc:
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ REPORTS UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(exc))}[/]\n"
                f"[{TEXT_MUTED}]Failed reads are never shown as an empty, clean report.[/]"
            )
            for table_id, empty_id, message in (
                (
                    "#reports-findings-table",
                    "#reports-findings-empty",
                    "Finding data unavailable.",
                ),
                ("#reports-table", "#reports-empty", "Report artifact data unavailable."),
            ):
                table = self.query_one(table_id, DataTable)
                table.clear(columns=True)
                table.styles.display = "none"
                empty = self.query_one(empty_id, Static)
                empty.update(message)
                empty.styles.display = "block"
            return
        banner.set_class(False, "-error")
        banner.set_class(True, "-ok")
        banner.update(
            f"[bold {ACCENT_CYAN}]REPORTS & REPLAY[/]\n"
            f"[{TEXT_SECONDARY}]{escape(assessment_id)} · "
            f"{len(findings.items)} finding(s) · {len(reports.items)} artifact(s)[/]"
        )
        self.query_one("#reports-findings-title", Static).update(
            self._section_heading("Findings", len(findings.items))
        )
        self._fill_table(
            "#reports-findings-table",
            ("Finding", "Title", "Severity", "CVSS", "Confidence"),
            [
                (
                    Text(finding.finding_id, style=ACCENT_CYAN),
                    Text(finding.title, style=TEXT_PRIMARY),
                    state_text(finding.severity.rating.value),
                    Text(
                        f"{finding.severity.cvss_version} {finding.severity.score}"
                        if finding.severity.score is not None
                        else "—",
                        style=TEXT_SECONDARY,
                    ),
                    state_text(finding.confidence.status.value),
                )
                for finding in findings.items
            ],
            keys=[finding.finding_id for finding in findings.items],
        )
        findings_table = self.query_one("#reports-findings-table", DataTable)
        findings_empty = self.query_one("#reports-findings-empty", Static)
        findings_table.styles.display = "block" if findings.items else "none"
        findings_empty.update("No findings recorded for this assessment.")
        findings_empty.styles.display = "none" if findings.items else "block"
        self.query_one("#reports-artifacts-title", Static).update(
            self._section_heading("Report artifacts", len(reports.items))
        )
        self._fill_table(
            "#reports-table",
            ("Report", "Format", "Version", "Created", "SHA-256"),
            [
                (
                    Text(artifact.report_id, style=ACCENT_CYAN),
                    Text(artifact.format.value, style=ACCENT_INDIGO),
                    Text(str(artifact.version), style=TEXT_PRIMARY),
                    Text(short_timestamp(artifact.created_at.isoformat()), style=TEXT_MUTED),
                    Text(artifact.sha256[:16], style=TEXT_MUTED),
                )
                for artifact in reports.items
            ],
            keys=[artifact.report_id for artifact in reports.items],
        )
        reports_table = self.query_one("#reports-table", DataTable)
        reports_empty = self.query_one("#reports-empty", Static)
        reports_table.styles.display = "block" if reports.items else "none"
        reports_empty.update("No report artifacts generated for this assessment.")
        reports_empty.styles.display = "none" if reports.items else "block"
        self.query_one("#reports-note", Static).update(
            f"[{TEXT_MUTED}]Enter on a finding opens its replay · "
            f"Enter on an artifact previews the stored bytes · "
            f"incomplete assessments always render with their limitations.[/]"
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
