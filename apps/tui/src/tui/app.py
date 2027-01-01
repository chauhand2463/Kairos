"""API-backed Kairos assessment shell. Screens render contracts, never internals."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import httpx
from pydantic import ValidationError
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
    AssessmentSummary,
    AuditEventListResponse,
    AuthProfileDraft,
    CreateAssessmentRequest,
    GenerateReportRequest,
    InventorySnapshot,
    MappingStage,
    OutboxMessage,
    ProbeActionRequest,
    SystemHealth,
)
from contracts.asm import Asset, WebEndpoint
from contracts.assessment import (
    DEFAULT_ALLOWED_CATEGORIES,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
)
from contracts.audit import AuditEvent
from contracts.authorization_proof import proof_problems
from contracts.base import ContractModel
from contracts.cve import PossibleCve, TechnologyCves
from contracts.enums import (
    AssessmentState,
    AssetKind,
    AssetState,
    CveCheckStatus,
    Decision,
    EndpointSource,
    EngagementType,
    LoginType,
    MappingStatus,
    ReportFormat,
    ScanProfile,
    ScopeStatus,
    SessionTokenSource,
)
from contracts.finding import Finding
from contracts.proxy import ProxyExchange
from contracts.public_suffixes import refuse_shared_root_domains
from contracts.reporting import FindingReplay, ReportArtifact
from contracts.validation import normalize_hostname, validate_path, validate_root_domain
from tui.client import (
    FakeKairosClient,
    HttpKairosClient,
    KairosClient,
    KairosClientError,
)
from tui.screens import (
    LAB_NETWORK,
    ConfirmStartScreen,
    DetailScreen,
    KairosSplash,
    ModelManagerScreen,
    PolicyCheckScreen,
    RevokeReasonScreen,
    classify_target_origin,
    expected_hostname,
    lab_mode_problem,
    normalize_domain_input,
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
    LOGO_COMPACT,
    LOGO_FULL,
    PULSE_FRAMES,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    bar_meter,
    block_markup,
    decision_text,
    decode_safe_body_preview,
    event_type_text,
    format_json_preview,
    kv,
    lifecycle_stepper,
    markup,
    method_text,
    parse_evidence_http_message,
    pill_markup,
    redact_headers,
    render_budget_bar,
    render_codex_boot_steps,
    render_codex_sigil,
    render_codex_wordmark,
    render_evidence_http,
    render_progress_bar,
    risk_text,
    sev_badge,
    short_timestamp,
    state_text,
    status_badge,
    workspace_header_markup,
)

__all__ = [
    "TAB_IDS",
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

HELP_MARKDOWN = """\
# Kairos assessment shell

An API-backed **Textual** operator console. It reads and writes only the local
Application API — it never imports a service, an agent, a worker, or the database.
No lab target is contacted from this process.

## Navigation & Actions

| Key | Action |
|---|---|
| `1` … `9`, `0` | Jump to a workspace screen |
| `[` / `]` | Switch to previous / next workspace screen |
| `?` | Open this help guide |
| `/` | Focus the active screen search / filter bar |
| `r` | Refresh all views from the Application API |
| `m` | Open AI Providers & Model Routing manager |
| `s` | Start selected assessment *(requires typed hostname confirmation)* |
| `p` / `u` / `c` | Pause / resume / cancel selected assessment |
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

## Asset mapping (screens 9 and 2)

- Create: name the domains to map and hosts to leave alone. Mapping runs before
  the scan and needs the tool runner (Compose profile `asm`).
- Detail: progress, what is unknown, and the assets found. An incomplete mapping
  ends the assessment as `COMPLETED_WITH_LIMITATIONS`.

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


# What a tester looks at first comes first.
_ASSET_ORDER = (
    AssetKind.WEB_ORIGIN,
    AssetKind.HOSTNAME,
    AssetKind.TECHNOLOGY,
    AssetKind.IP_ADDRESS,
)
_ASSET_COLUMNS = ("Kind", "Asset", "State", "Scope", "Last seen")
_MAPPING_COLUMNS = ("Tool", "Status", "Runs", "What")
_CVE_COLUMNS = ("Technology", "CVE", "Severity", "Exploited", "About")
_CVES_PER_TECHNOLOGY = 25
_CVE_REASONS = {
    CveCheckStatus.NO_VERSION: "not checked: the server does not say which version",
    CveCheckStatus.UNREADABLE_VERSION: "not checked: this version number cannot be compared",
    CveCheckStatus.UNKNOWN_PRODUCT: "not checked: this product is not in the CVE list",
    CveCheckStatus.NO_DATA: "not checked: the CVE list was never downloaded",
}
_ENDPOINT_COLUMNS = ("Method", "Address", "Answer", "Parameters", "Found through")
_ASSET_STATES = {
    AssetState.CANDIDATE: "not confirmed",
    AssetState.WILDCARD_AMBIGUOUS: "unsure: may be a wildcard answer",
    AssetState.HTTP_LIVE: "answers HTTP",
    AssetState.NO_HTTP: "no HTTP answer",
}


def _permission_lines(rules: EngagementRules) -> list[tuple[str, str]]:
    """What the operator must see about permission before a scan starts."""

    until = rules.authorization.expires_at.strftime("%Y-%m-%d %H:%M UTC")
    approval = ("Approved by", f"{rules.authorization.approved_by} (until {until})")
    if rules.engagement_type is EngagementType.LAB:
        return [("Mode", "LAB - lab targets only"), approval]
    lines = [
        ("Mode", "REAL WORLD - check this permission before you start"),
        ("Program", rules.program_name or "(missing)"),
        ("Permission from", rules.authorization_source or "(missing)"),
        ("Proof", rules.evidence_of_authorization or "(missing)"),
    ]
    if rules.program_policy_reference:
        lines.append(("Program rules", rules.program_policy_reference))
    return [*lines, approval]


def _runner_warning(health: SystemHealth | None) -> str | None:
    """Markup to show before mapping starts, unless a tool runner is known to be up."""

    online = health.tool_runner_online if health is not None else None
    if online:
        return None
    problem = (
        "Cannot tell whether a tool runner is running."
        if online is None
        else "No tool runner is running."
    )
    return (
        f"[bold {COLOR_WARNING}]◆ {problem}[/] [{TEXT_SECONDARY}]Without one, mapping waits "
        "10 minutes and ends incomplete. Start it with:[/]\n"
        "docker compose -f docker-compose.dev.yml --profile asm up -d --build --wait"
    )


def _cve_summary(item: TechnologyCves) -> str:
    """The result for one technology. "None found" never stands alone."""

    if item.status is not CveCheckStatus.CHECKED:
        return _CVE_REASONS[item.status]
    listed = min(len(item.cves), _CVES_PER_TECHNOLOGY)
    parts = [f"{item.total} possible" if item.total else "none known for this version"]
    if item.total > listed:
        parts.append(f"the {listed} most serious are shown")
    if item.version_is_partial:
        parts.append(f"for any {item.version}.x")
    if item.without_versions:
        parts.append(f"{item.without_versions} more name no version")
    if item.list_updated_at is not None:
        parts.append(f"list of {item.list_updated_at:%Y-%m-%d}")
    return ", ".join(parts)


def _cve_note(cve: PossibleCve) -> str:
    notes = []
    if cve.facts.disputed:
        notes.append("Disputed.")
    if cve.requires:
        notes.append(f"Only together with {', '.join(cve.requires[:3])}.")
    text = " ".join([*notes, cve.facts.description])
    return text if len(text) <= 160 else f"{text[:159]}…"


def _endpoint_answer(endpoint: WebEndpoint) -> str:
    """What the address answered, or why nobody knows."""

    if endpoint.status_code is not None:
        return str(endpoint.status_code)
    if endpoint.scope_status is not ScopeStatus.IN_SCOPE:
        return "out of scope"
    if endpoint.source is EndpointSource.FORM:
        return "form, not sent"
    return "no answer"


def _run_summary(stage: MappingStage) -> str:
    """Runs by outcome. A run without one is waiting or running, never left out."""

    if not stage.runs:
        return "—"
    counts = Counter(
        item.run.status.value.lower()
        if item.run is not None
        else {"QUEUED": "waiting", "CLAIMED": "running"}.get(item.status, "unknown")
        for item in stage.runs
    )
    return ", ".join(f"{count} {name}" for name, count in sorted(counts.items()))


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


_MODERN_SPLASH_STEPS: tuple[str, ...] = (
    "Initializing operator shell",
    "Binding typed contract boundary",
    "Arming scope & policy guardrails",
    "Preparing isolated API session",
    "Opening live assessment workspace",
)
_SPLASH_TAGLINE = "Evidence-driven · Policy-controlled · Black-box assessment workstation"


class KairosModernSplash(KairosSplash):
    """Codex-inspired animated startup splash screen for the Kairos TUI."""

    _DURATION = 1.65
    _TICK = 0.035
    _READY_HOLD = 0.28

    def __init__(self) -> None:
        super().__init__()
        self._elapsed = 0.0
        self._phase = 0.0
        self._frame = 0
        self._ready = False
        self._hold_elapsed = 0.0
        self._splash_width = 120
        self._splash_height = 36
        self._anim_timer: Timer | None = None
        self._settle_timer: Timer | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="splash-container"):
            with Horizontal(id="modern-splash-ribbon"):
                yield Static("◆ KAIROS // WORKSTATION", id="modern-splash-ribbon-left")
                yield Static("v0.1.0 · API-ISOLATED", id="modern-splash-ribbon-right")
            with Vertical(id="modern-splash-hero"):
                yield Static("", id="modern-splash-emblem")
                yield Static("", id="modern-splash-wordmark")
                yield Static(
                    f"[bold {ACCENT_CYAN}]SECURITY ENGINEERING WORKSTATION[/]",
                    id="modern-splash-role",
                )
                yield Static("", id="modern-splash-desc")
            yield Static("─" * 56, id="modern-splash-rule")
            yield Static("", id="modern-splash-steps")
            yield Static("", id="splash-bar")
            yield Static("", id="modern-splash-ready")
            yield Static(
                f"[{TEXT_MUTED}]Press [bold {ACCENT_CYAN}]Space[/] / "
                f"[bold {ACCENT_CYAN}]Enter[/] / [bold {ACCENT_CYAN}]Esc[/] or click to skip[/]",
                id="splash-hint",
            )

    def on_mount(self) -> None:
        self._sync_splash_size(self.size.width, self.size.height)
        container = self.query_one("#splash-container", Vertical)
        container.styles.opacity = 0.0
        container.styles.offset = ScalarOffset.from_offset((0, 1))
        container.styles.animate("opacity", value=1.0, duration=0.22, easing="out_cubic")

        def _settle() -> None:
            if container.is_mounted:
                container.styles.offset = ScalarOffset.from_offset((0, 0))

        self._settle_timer = self.set_timer(0.06, _settle)
        self._render_frame()
        self._anim_timer = self.set_interval(self._TICK, self._tick)

    def on_resize(self, event: Resize) -> None:
        self._sync_splash_size(event.size.width, event.size.height)
        self._render_frame()

    def _sync_splash_size(self, width: int, height: int) -> None:
        self._splash_width = max(40, width)
        self._splash_height = max(16, height)
        self.set_class(width < 84, "-compact")
        self.set_class(width < 60, "-narrow")
        self.set_class(height < 32, "-short")
        self.set_class(height < 25, "-tiny")
        self.set_class(height < 19, "-micro")
        try:
            rule_len = max(24, min(60, width - 20))
            self.query_one("#modern-splash-rule", Static).update("─" * rule_len)
        except NoMatches:
            pass

    def on_unmount(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        if self._settle_timer is not None:
            self._settle_timer.stop()
            self._settle_timer = None
        super().on_unmount()

    def _tick(self) -> None:
        if self._dismissing or self._dismissed:
            return
        self._elapsed += self._TICK
        self._phase += 0.42
        self._frame += 1
        if self._elapsed >= self._DURATION:
            if not self._ready:
                self._ready = True
            self._hold_elapsed += self._TICK
            self._render_frame()
            if self._hold_elapsed >= self._READY_HOLD:
                self._begin_dismiss()
            return
        self._render_frame()

    def _render_frame(self) -> None:
        if self._dismissing or not self.is_mounted:
            return
        linear = min(1.0, self._elapsed / self._DURATION)
        eased = 1.0 if self._ready else 1.0 - (1.0 - linear) ** 3
        reveal = min(1.0, linear / 0.28)
        type_ratio = min(1.0, max(0.0, (linear - 0.10) / 0.36))
        total_steps = len(_MODERN_SPLASH_STEPS)
        completed = total_steps if self._ready else min(total_steps - 1, int(eased * total_steps))
        active_idx = -1 if self._ready else completed

        compact_mode = self._splash_width < 84
        compact_sigil = self._splash_height < 28 or compact_mode

        try:
            self.query_one("#modern-splash-emblem", Static).update(
                render_codex_sigil(self._frame, eased, compact=compact_sigil)
            )
            wordmark = self.query_one("#modern-splash-wordmark", Static)
            if self._splash_width >= 66 and self._splash_height >= 26:
                wordmark.update(render_codex_wordmark(LOGO_FULL, self._phase, reveal=reveal))
            elif self._splash_width >= 44:
                wordmark.update(render_codex_wordmark(LOGO_COMPACT, self._phase, reveal=reveal))
            else:
                wordmark.update(f"[bold {TEXT_PRIMARY}]K  A  I  R  O  S[/]")

            shown_chars = max(1, round(len(_SPLASH_TAGLINE) * type_ratio))
            cursor = f"[{ACCENT_CYAN}]▌[/]" if type_ratio < 0.99 else ""
            tagline_slice = _SPLASH_TAGLINE[:shown_chars]
            self.query_one("#modern-splash-desc", Static).update(
                f"[{TEXT_SECONDARY}]{escape(tagline_slice)}[/]{cursor}"
            )

            self.query_one("#modern-splash-steps", Static).update(
                render_codex_boot_steps(
                    _MODERN_SPLASH_STEPS,
                    active_idx,
                    completed,
                    self._frame,
                    compact=compact_mode,
                )
            )
            bar_width = max(16, min(42, self._splash_width - 28))
            self.query_one("#splash-bar", Static).update(
                render_progress_bar(eased, width=bar_width, show_percent=True)
            )
            self._render_ready(self._ready)
        except NoMatches:
            return

    def _render_ready(self, ready: bool) -> None:
        if self._dismissing:
            return
        try:
            band = self.query_one("#modern-splash-ready", Static)
            hint = self.query_one("#splash-hint", Static)
            ribbon_right = self.query_one("#modern-splash-ribbon-right", Static)
        except NoMatches:
            return
        if ready:
            band.add_class("is-ready")
            band.update(
                f"[bold {COLOR_SUCCESS}]● WORKSPACE ARMED[/]   "
                f"[{TEXT_PRIMARY}]Opening live assessment shell[/]"
            )
            hint.update(f"[{COLOR_SUCCESS}]Launching KAIROS…[/]")
            ribbon_right.update(
                f"[bold {COLOR_SUCCESS}]READY · {self._splash_width}x{self._splash_height}[/]"
            )
        else:
            band.remove_class("is-ready")
            band.update(f"[{TEXT_MUTED}]○ INITIALIZING WORKSTATION…[/]")
            ribbon_right.update(
                f"[{ACCENT_TEAL}]v0.1.0 · {self._splash_width}x{self._splash_height}[/]"
            )

    def _begin_dismiss(self) -> None:
        if self._dismissing or self._dismissed:
            return
        self._dismissing = True
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        if not self.is_mounted:
            return
        frame = self.query_one("#splash-container", Vertical)
        frame.styles.animate(
            "opacity",
            value=0.0,
            duration=0.16,
            easing="in_quad",
            on_complete=self._safe_dismiss,
        )

    def action_skip(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        self._dismissing = True
        self._safe_dismiss()


MAX_AUTHORIZATION_HOURS = 876_000


class KairosApp(App[None]):
    """A live client of the Application API; no target or repository access."""

    CSS_PATH = "app.tcss"
    TITLE = "KAIROS"
    SUB_TITLE = "Black-Box Assessment Shell"

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("1", "show_tab('assessments')", "Assessments", show=True),
        Binding("2", "show_tab('detail')", "Detail", show=True),
        Binding("3", "show_tab('events')", "Events", show=True),
        Binding("4", "show_tab('evidence')", "Evidence", show=True),
        Binding("5", "show_tab('audit')", "Audit", show=True),
        Binding("6", "show_tab('reports')", "Reports", show=True),
        Binding("7", "show_tab('proxy')", "Proxy", show=True),
        Binding("8", "show_tab('gateway')", "Gateway", show=True),
        Binding("9", "show_tab('create')", "Create", show=True),
        Binding("0", "show_tab('help')", "Help", show=False),
        Binding("question_mark", "show_tab('help')", "Help", show=True),
        Binding("slash", "focus_filter", "Filter", show=False),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("s", "start", "Start", show=True),
        Binding("p", "pause", "Pause", show=True),
        Binding("u", "resume", "Resume", show=True),
        Binding("c", "cancel", "Cancel", show=True),
        Binding("x", "revoke", "Revoke", show=True),
        Binding("k", "policy_check", "Policy", show=True),
        Binding("m", "open_models", "Models", show=True),
        Binding("bracketleft", "prev_tab", "Prev Tab", show=False),
        Binding("bracketright", "next_tab", "Next Tab", show=False),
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
        self._replay_by_finding: dict[str, FindingReplay] = {}
        self._gateway_by_id: dict[str, AuditEvent] = {}
        self._audit_by_id: dict[str, AuditEvent] = {}
        self._audit_last_verified: bool | None = None
        self._audit_last_reason: str | None = None
        self._events_by_id: dict[str, OutboxMessage] = {}
        self._events_order: list[OutboxMessage] = []
        self._events_payload_cache: dict[str, str] = {}
        self._event_filter = ""
        self._event_category = "ALL"
        self._create_scan_profile: ScanProfile = ScanProfile.PASSIVE
        self._create_engagement_type: EngagementType = EngagementType.LAB
        self._evidence_view_mode: str = "pretty"
        self._current_evidence_view: Any = None
        self._findings_list: list[Finding] = []
        self._findings_filter_query = ""
        self._findings_filter_severity = "ALL"
        self._reports_list: list[ReportArtifact] = []
        self._proxy_items: list[ProxyExchange] = []
        self._proxy_total: int = 0
        self._proxy_filter_query = ""
        self._proxy_filter_decision = "ALL"
        self._proxy_scope_selected = False
        self._proxy_last_query_key: tuple[str, str, str | None] | None = None
        self._assessment_summaries: list[AssessmentSummary] = []
        self._assessment_filter_query = ""
        self._assessment_filter_group = "ALL"
        self._event_task: asyncio.Task[None] | None = None
        self._stream_state: str = "idle"  # idle | connecting | live | error
        self._available = False
        self._last_health: SystemHealth | None = None
        self._last_audit_response: AuditEventListResponse | None = None
        self._gateway_dirty = True
        self._proxy_dirty = True
        self._table_columns: dict[str, tuple[str, ...]] = {}
        self._refresh_in_flight = False
        self._sync_timer: Timer | None = None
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
        with TabbedContent(initial="assessments", id="tabs"):
            with (
                TabPane("1 Assessments", id="assessments"),
                VerticalScroll(id="assessments-scroll", classes="tab-scroll"),
            ):
                yield Static(id="health-banner", classes="banner")
                with Grid(id="stat-row"):
                    yield Static("—\nassessments", id="stat-assessments", classes="stat stat-info")
                    yield Static("—\nactive", id="stat-active", classes="stat stat-teal")
                    yield Static("—\naudit chain", id="stat-audit", classes="stat stat-ok")
                    yield Static("—\nengine", id="stat-engine", classes="stat stat-indigo")
                with Vertical(id="dashboard-panel"):
                    yield Static(
                        f"[{TEXT_MUTED}]Loading operational overview from Application API…[/]",
                        id="dashboard-head",
                    )
                    with Horizontal(id="dashboard-grid"):
                        yield Static("", id="dashboard-lifecycle", classes="dash-col")
                        yield Static("", id="dashboard-severity", classes="dash-col")
                yield Static("Assessments", id="assessments-title", classes="section-title")
                with Vertical(id="assessments-toolbar"):
                    with Horizontal(id="assessments-search-row"):
                        yield Input(
                            id="assessments-search",
                            placeholder="Search assessment name, ID, origin, or state… (press /)",
                        )
                        yield Button("Clear", id="assessments-filter-clear")
                    with Horizontal(id="assessments-filter-chips"):
                        for group_id, label in (
                            ("all", "ALL"),
                            ("active", "ACTIVE"),
                            ("paused", "PAUSED"),
                            ("done", "DONE"),
                            ("failed", "FAILED"),
                        ):
                            chip_classes = (
                                "filter-chip -active" if group_id == "all" else "filter-chip"
                            )
                            yield Button(label, id=f"asmt-filter-{group_id}", classes=chip_classes)
                yield DataTable(id="assessments-table", classes="status-table", cursor_type="row")
                with Vertical(id="assessments-inspector"):
                    yield Static(
                        f"[{TEXT_MUTED}]Select an assessment row to inspect lifecycle progress, "
                        f"scope, and request budget.[/]",
                        id="assessments-inspector-head",
                    )
                    yield Static("", id="assessments-stepper")
                    yield Static("", id="assessments-budget")
                    with Horizontal(id="assessments-meta-grid"):
                        yield Static("", id="assessments-meta-left", classes="asmt-meta-col")
                        yield Static("", id="assessments-meta-right", classes="asmt-meta-col")
                yield Static(id="assessments-note", classes="footnote")

            with (
                TabPane("2 Detail", id="detail"),
                VerticalScroll(id="detail-scroll", classes="tab-scroll"),
            ):
                yield Static(id="detail-banner", classes="banner")
                yield Static(id="detail-metrics", classes="metrics-strip")
                with Vertical(id="detail-pair-scope", classes="detail-pair"):
                    with Vertical(classes="section-card"):
                        yield Static("Scope", id="scope-title", classes="section-title")
                        yield Static(id="scope-status", classes="footnote-tight")
                        yield DataTable(
                            id="scope-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                    with Vertical(classes="section-card"):
                        yield Static("Policy Checks", id="policy-title", classes="section-title")
                        yield Static(id="policy-status", classes="footnote-tight")
                        yield DataTable(
                            id="policy-history-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                with Vertical(classes="section-card"):
                    yield Static("Authentication", id="auth-title", classes="section-title")
                    yield DataTable(
                        id="auth-table", classes="status-table compact-table", cursor_type="row"
                    )
                with Vertical(id="detail-pair-exec", classes="detail-pair"):
                    with Vertical(classes="section-card"):
                        yield Static("Tasks", id="tasks-title", classes="section-title")
                        yield DataTable(
                            id="tasks-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                    with Vertical(classes="section-card"):
                        yield Static("Executions", id="executions-title", classes="section-title")
                        yield DataTable(
                            id="executions-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                with Vertical(classes="section-card"):
                    yield Static("Asset mapping", id="mapping-title", classes="section-title")
                    yield Static(id="mapping-status", classes="footnote-tight")
                    yield DataTable(
                        id="mapping-table", classes="status-table compact-table", cursor_type="row"
                    )
                    yield DataTable(id="assets-table", classes="status-table", cursor_type="row")
                with Vertical(classes="section-card"):
                    yield Static("Crawled endpoints", id="endpoints-title", classes="section-title")
                    yield Static(id="endpoints-status", classes="footnote-tight")
                    yield DataTable(id="endpoints-table", classes="status-table", cursor_type="row")
                with Vertical(classes="section-card"):
                    yield Static("Possible CVEs", id="cves-title", classes="section-title")
                    yield Static(id="cves-status", classes="footnote-tight")
                    yield DataTable(id="cves-table", classes="status-table", cursor_type="row")
                with Vertical(classes="section-card"):
                    yield Static("Discovered routes", id="routes-title", classes="section-title")
                    yield DataTable(id="routes-table", classes="status-table", cursor_type="row")
                with Vertical(classes="section-card"):
                    yield Static("Parameters", id="parameters-title", classes="section-title")
                    yield DataTable(
                        id="parameters-table", classes="status-table", cursor_type="row"
                    )
                with Vertical(id="detail-pair-inv", classes="detail-pair"):
                    with Vertical(classes="section-card"):
                        yield Static("Forms", id="forms-title", classes="section-title")
                        yield DataTable(
                            id="forms-table",
                            classes="status-table compact-table",
                            cursor_type="row",
                        )
                    with Vertical(classes="section-card"):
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
                with Horizontal(id="events-categories"):
                    for cat_id, cat_label in (
                        ("all", "ALL"),
                        ("assessment", "ASSESSMENT"),
                        ("policy", "POLICY"),
                        ("evidence", "EVIDENCE"),
                        ("report", "REPORT"),
                        ("gateway", "GATEWAY"),
                        ("tool", "TOOL"),
                    ):
                        chip_cls = "filter-chip -active" if cat_id == "all" else "filter-chip"
                        yield Button(cat_label, id=f"evt-cat-{cat_id}", classes=chip_cls)
                yield DataTable(
                    id="events-table", classes="status-table tall-table", cursor_type="row"
                )
                with Vertical(id="event-inspector", classes="workspace-inspector"):
                    yield Static(
                        f"[{TEXT_MUTED}]Select an event row to inspect its structured JSON payload.[/]",
                        id="event-inspector-head",
                    )
                    yield Static("", id="event-inspector-json")
                yield Static(id="events-note", classes="footnote")

            with (
                TabPane("4 Evidence", id="evidence"),
                Vertical(id="evidence-body"),
            ):
                with Vertical(id="evidence-list", classes="panel"):
                    yield Static("Captured artifacts", id="evidence-title", classes="panel-title")
                    yield DataTable(id="evidence-table", cursor_type="row")
                with VerticalScroll(id="evidence-detail", classes="panel"):
                    yield Static("Artifact inspector", classes="panel-title")
                    yield Static(
                        f"[{TEXT_MUTED}]Select an evidence row to inspect its verified integrity "
                        f"and redacted HTTP exchange.[/]",
                        id="evidence-preview",
                        classes="panel-body",
                    )
                    with Horizontal(id="evidence-mode-bar"):
                        for mode_id, mode_label in (
                            ("pretty", "Pretty"),
                            ("raw", "Raw"),
                            ("hex", "Hex"),
                        ):
                            mode_cls = (
                                "filter-chip -selected" if mode_id == "pretty" else "filter-chip"
                            )
                            yield Button(mode_label, id=f"ev-mode-{mode_id}", classes=mode_cls)
                    with Horizontal(id="evidence-http-grid"):
                        yield Static("", id="evidence-req-pane", classes="evidence-http-pane")
                        yield Static("", id="evidence-res-pane", classes="evidence-http-pane")

            with (
                TabPane("5 Audit", id="audit"),
                VerticalScroll(id="audit-scroll", classes="tab-scroll"),
            ):
                yield Static(id="audit-banner", classes="banner")
                yield DataTable(
                    id="audit-table", classes="status-table tall-table", cursor_type="row"
                )
                with Vertical(id="audit-inspector", classes="workspace-inspector"):
                    yield Static(
                        f"[{TEXT_MUTED}]Select an audit row to inspect its hash-chain trace.[/]",
                        id="audit-inspector-head",
                    )
                    yield Static("", id="audit-inspector-chain")
                    yield Static("", id="audit-inspector-meta")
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
                with Vertical(classes="section-card"):
                    yield Static("Findings", id="reports-findings-title", classes="section-title")
                    with Vertical(id="findings-toolbar"):
                        yield Input(
                            id="findings-search",
                            placeholder="Filter findings by title, CWE, OWASP, or URL…",
                        )
                        with Horizontal(id="findings-sev-chips"):
                            for sev_id, sev_label in (
                                ("all", "ALL"),
                                ("critical", "CRIT"),
                                ("high", "HIGH"),
                                ("medium", "MED"),
                                ("low", "LOW"),
                            ):
                                chip_cls = (
                                    "filter-chip -active" if sev_id == "all" else "filter-chip"
                                )
                                yield Button(sev_label, id=f"fnd-sev-{sev_id}", classes=chip_cls)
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
                    with Vertical(id="finding-inspector", classes="workspace-inspector"):
                        yield Static(
                            f"[{TEXT_MUTED}]Select a finding row to inspect severity, "
                            f"verification state, and remediation.[/]",
                            id="finding-inspector-head",
                        )
                        with Horizontal(classes="inspector-meta-grid"):
                            yield Static(
                                "", id="finding-inspector-left", classes="inspector-meta-col"
                            )
                            yield Static(
                                "", id="finding-inspector-right", classes="inspector-meta-col"
                            )
                        yield Static("", id="finding-inspector-body")
                with Vertical(classes="section-card"):
                    yield Static(
                        "Report artifacts", id="reports-artifacts-title", classes="section-title"
                    )
                    yield DataTable(
                        id="reports-table", classes="status-table compact-table", cursor_type="row"
                    )
                    with Vertical(id="report-inspector", classes="workspace-inspector"):
                        yield Static(
                            f"[{TEXT_MUTED}]Select a report artifact to inspect metadata "
                            f"or press Enter to preview stored bytes.[/]",
                            id="report-inspector-head",
                        )
                        yield Static("", id="report-inspector-meta")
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
                    f"[bold {ACCENT_TEAL}]PROXY TRAFFIC · HTTP HISTORY[/]  "
                    f"[{TEXT_SECONDARY}]·  server-filtered egress proxy exchanges (raw logs, unverified)[/]",
                    id="proxy-title",
                    classes="section-title",
                )
                with Vertical(id="proxy-toolbar"):
                    with Horizontal(id="proxy-search-row"):
                        yield Input(
                            id="proxy-search",
                            placeholder="Search URL, method, error, or assessment… (press /)",
                        )
                        yield Button("Clear", id="proxy-clear")
                    with Horizontal(id="proxy-filter-chips"):
                        for dec_id, dec_label in (
                            ("all", "ALL"),
                            ("allow", "ALLOW"),
                            ("deny", "DENY"),
                        ):
                            chip_cls = "filter-chip -active" if dec_id == "all" else "filter-chip"
                            yield Button(dec_label, id=f"px-dec-{dec_id}", classes=chip_cls)
                        yield Button("THIS ASMT", id="proxy-scope-chip", classes="filter-chip")
                with Horizontal(id="proxy-split"):
                    with Vertical(id="proxy-list-pane"):
                        yield DataTable(
                            id="proxy-table",
                            classes="status-table tall-table",
                            cursor_type="row",
                        )
                    with Vertical(id="proxy-inspector-pane", classes="workspace-inspector"):
                        yield Static(
                            f"[{TEXT_MUTED}]Select a proxy exchange to inspect redacted "
                            f"headers and body previews.[/]",
                            id="proxy-inspector-head",
                        )
                        yield Static("", id="proxy-inspector-meta")
                        yield Static("", id="proxy-inspector-req")
                        yield Static("", id="proxy-inspector-res")
                yield Static(id="proxy-note", classes="footnote")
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
                        yield Input(id="create-origin", placeholder="https://target.example")
                        yield Label("Allowed path", classes="field-label")
                        yield Input(id="create-path", value="/", placeholder="/")
                        yield Label("Assessment profile", classes="field-label")
                        with Horizontal(id="create-profile-bar"):
                            for prof_id, prof_label in (
                                ("passive", "PASSIVE"),
                                ("active", "ACTIVE"),
                                ("deep", "DEEP"),
                            ):
                                prof_cls = (
                                    "filter-chip -active" if prof_id == "passive" else "filter-chip"
                                )
                                yield Button(
                                    prof_label, id=f"create-prof-{prof_id}", classes=prof_cls
                                )
                        yield Static(
                            f"[{TEXT_MUTED}]Distinct from the KAIROS API URL; port 80/443 is "
                            f"filled in automatically. "
                            f"Docker labs: http://crapi-web:80, http://juice-shop:3000, "
                            f"http://aegis-shop:8000 (enable private range). "
                            f"External: https://example.com.[/]",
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
                            value=LAB_NETWORK,
                            placeholder=LAB_NETWORK,
                            disabled=True,
                        )
                        yield Label("Engagement mode", classes="field-label")
                        with Horizontal(id="create-engagement-mode-bar"):
                            for mode_id, mode_label in (
                                ("lab", "LAB"),
                                ("real_world", "REAL WORLD"),
                            ):
                                mode_cls = (
                                    "filter-chip -active" if mode_id == "lab" else "filter-chip"
                                )
                                yield Button(
                                    mode_label, id=f"create-mode-{mode_id}", classes=mode_cls
                                )
                        yield Label("Program name", classes="field-label")
                        yield Input(
                            id="create-program-name",
                            placeholder="e.g. Myntra Bug Bounty Program",
                        )
                        yield Label("Authorization source", classes="field-label")
                        yield Input(
                            id="create-auth-source",
                            placeholder="e.g. HackerOne, Bugcrowd, direct email",
                        )
                        yield Label("Program policy reference", classes="field-label")
                        yield Input(
                            id="create-policy-ref",
                            placeholder="link to the program rules (optional)",
                        )
                        yield Label("Evidence of authorization", classes="field-label")
                        yield Input(
                            id="create-auth-evidence",
                            placeholder="https://... or a document, e.g. SEC-1042",
                        )
                    with Vertical(classes="form-col"):
                        yield Label("Domains to map (optional)", classes="field-label")
                        yield Input(id="create-domains", placeholder="example.com, example.org")
                        yield Label("Never touch these hosts", classes="field-label")
                        yield Input(id="create-excluded", placeholder="pay.example.com")
                        yield Static(
                            f"[{TEXT_MUTED}]Looks for names below these domains before the scan. "
                            f"Pasted URLs are reduced to their hostname. Only the target origin "
                            f"above is visited; other hosts are listed, not scanned.[/]",
                            classes="form-hint",
                        )
                        yield Label("Normal user (optional)", classes="field-label")
                        yield Input(id="create-user-name", placeholder="user name")
                        yield Input(
                            id="create-user-password", placeholder="password", password=True
                        )
                        yield Label("Admin (optional)", classes="field-label")
                        yield Input(id="create-admin-name", placeholder="user name")
                        yield Input(
                            id="create-admin-password", placeholder="password", password=True
                        )
                        yield Label("Where the login is sent", classes="field-label")
                        yield Input(id="create-login-path", placeholder="/api/login")
                        yield Checkbox("The login sends JSON", id="create-login-json", value=False)
                        yield Label("Names of the two login fields", classes="field-label")
                        yield Input(id="create-login-fields", value="username, password")
                        yield Label("A page only for logged-in users", classes="field-label")
                        yield Input(id="create-login-check", placeholder="/api/me")
                        yield Label("Name of the session cookie", classes="field-label")
                        yield Input(id="create-login-cookie", placeholder="session")
                        yield Label("Pre-login session page (optional)", classes="field-label")
                        yield Input(id="create-login-init", placeholder="/api/session")
                        yield Static(
                            f"[{TEXT_MUTED}]Use test accounts. With both, Kairos checks if the "
                            f"normal user can open admin pages. Passwords go to the encrypted "
                            f"vault, never to logs or reports.[/]",
                            classes="form-hint",
                        )
                yield Static(id="create-preview", classes="preview-card")
                with Horizontal(id="create-actions"):
                    yield Button("Create assessment", id="create-submit", variant="primary")
                    yield Button("Reset form", id="create-reset")
                yield Static(id="create-note", classes="footnote")

            with TabPane("0 Help", id="help"), VerticalScroll(id="help-scroll"):
                with Vertical(id="runtime-settings-card"):
                    yield Static(
                        f"[{TEXT_MUTED}]Loading safe read-only runtime summary…[/]",
                        id="runtime-settings-body",
                    )
                yield Markdown(HELP_MARKDOWN, id="help-markdown")
        yield Footer()

    def _is_live_http(self) -> bool:
        return isinstance(self._client, HttpKairosClient) and not isinstance(
            getattr(self._client._client, "_transport", None), httpx.MockTransport
        )

    def _sync_header_subtitle(self) -> None:
        summary = self._find_summary(self._selected_id)
        if summary is None:
            self.sub_title = "Black-Box Assessment Shell"
            return
        state_val = summary.assessment.state.value
        paused_tag = " · PAUSED" if summary.paused else ""
        stream_tag = " · LIVE" if self._stream_state == "live" else ""
        self.sub_title = f"{summary.assessment.name} [{state_val}{paused_tag}]{stream_tag}"

    def _render_unselected_placeholders(self) -> None:
        if self._selected_id is not None:
            return
        try:
            self.query_one("#detail-banner", Static).update(
                f"[bold {ACCENT_CYAN}]ASSESSMENT DETAIL[/]\n"
                f"[{TEXT_MUTED}]Select or create an assessment on Tab 1 (Assessments) or Tab 9 (Create).[/]"
            )
            self.query_one("#detail-metrics", Static).update(
                f"[{TEXT_MUTED}]No assessment selected.[/]"
            )
            self.query_one("#events-banner", Static).update(
                f"[bold {ACCENT_CYAN}]ORDERED EVENTS[/]   [{TEXT_MUTED}]○ NO ASSESSMENT SELECTED[/]\n"
                f"[{TEXT_MUTED}]Select an assessment on Tab 1 to stream its ordered outbox events.[/]"
            )
            self.query_one("#reports-banner", Static).update(
                f"[bold {ACCENT_CYAN}]FINDINGS, REPORTS & REPLAY[/]\n"
                f"[{TEXT_MUTED}]Select an assessment on Tab 1 to inspect findings and generate reports.[/]"
            )
        except NoMatches:
            return

    # ---------------------------------------------------------------- lifecycle
    async def on_mount(self) -> None:
        self._apply_responsive_classes(self.size.width, self.size.height)
        self._update_create_preview()
        self._render_unselected_placeholders()
        if not self._skip_splash:
            self.screen.add_class("-splash-active")
            self.run_worker(self._show_splash(), exclusive=True)
        else:
            self._refresh_all()

    async def _show_splash(self) -> None:
        """Show exclusive modern splash screen, then reveal workspace and load live data."""

        try:
            await self.push_screen_wait(KairosModernSplash())
        finally:
            self.screen.remove_class("-splash-active")
        self._refresh_all()
        self._start_pulse()
        self._start_live_sync()
        self._animate_tab_entrance("assessments")

    def on_unmount(self) -> None:
        if self._pulse_timer is not None:
            self._pulse_timer.stop()
            self._pulse_timer = None
        if self._sync_timer is not None:
            self._sync_timer.stop()
            self._sync_timer = None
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

    def _start_live_sync(self) -> None:
        if self._sync_timer is None and self._is_live_http() and not self._skip_splash:
            self._sync_timer = self.set_interval(5.0, self._on_live_sync_tick)

    def _on_live_sync_tick(self) -> None:
        if (
            not self.is_running
            or self._refresh_in_flight
            or len(self.screen_stack) > 1
            or not self._is_live_http()
        ):
            return
        self.run_worker(self._refresh_all_async(notify_user=False), exclusive=False)

    def _on_pulse_tick(self) -> None:
        if not self.is_running or len(self.screen_stack) > 1:
            return
        self._pulse_index = (self._pulse_index + 1) % len(PULSE_FRAMES)
        try:
            active_tab = self.query_one("#tabs", TabbedContent).active
            if active_tab == "assessments" and self._available and self._last_health is not None:
                self._render_health_banner(self._last_health)
            elif active_tab == "events" and self._selected_id is not None:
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
        if tab_id and tab_id != self._last_tab:
            self._last_tab = tab_id
            self._animate_tab_entrance(tab_id)
        if tab_id == "assessments" and self._available and self._last_health is not None:
            self._render_health_banner(self._last_health)
        elif tab_id == "events" and self._selected_id is not None:
            self._render_events_banner(self._selected_id, self._last_seq)
        elif tab_id == "proxy" and self._proxy_dirty:
            self._refresh_proxy_traffic()
        elif tab_id == "gateway" and self._gateway_dirty:
            self._refresh_gateway()

    # ------------------------------------------------------------------ actions
    def action_show_tab(self, tab_id: str) -> None:
        if tab_id in TAB_IDS:
            self.query_one("#tabs", TabbedContent).active = tab_id

    def action_prev_tab(self) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        idx = TAB_IDS.index(tabs.active) if tabs.active in TAB_IDS else 0
        tabs.active = TAB_IDS[(idx - 1) % len(TAB_IDS)]

    def action_next_tab(self) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        idx = TAB_IDS.index(tabs.active) if tabs.active in TAB_IDS else 0
        tabs.active = TAB_IDS[(idx + 1) % len(TAB_IDS)]

    def action_focus_filter(self) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        if tabs.active == "assessments":
            self.query_one("#assessments-search", Input).focus()
            return
        if tabs.active == "reports":
            self.query_one("#findings-search", Input).focus()
            return
        if tabs.active == "proxy":
            self.query_one("#proxy-search", Input).focus()
            return
        if tabs.active != "events":
            tabs.active = "events"
        self.query_one("#events-filter", Input).focus()

    def action_open_models(self) -> None:
        """Open the universal AI provider and model manager modal."""

        self.push_screen(ModelManagerScreen(self._client))

    def action_refresh(self) -> None:
        if self._is_live_http():
            if self._refresh_in_flight:
                return
            self.run_worker(self._refresh_all_async(notify_user=True), exclusive=False)
            return
        self._refresh_all()
        self.notify(
            "Refreshed from API" if self._available else "API unavailable",
            severity="warning" if not self._available else "information",
        )

    async def _refresh_all_async(self, *, notify_user: bool = False) -> None:
        if self._refresh_in_flight:
            return
        self._refresh_in_flight = True
        try:
            try:
                health, summary = await asyncio.gather(
                    asyncio.to_thread(self._client.health),
                    asyncio.to_thread(self._client.list_assessments),
                )
            except KairosClientError as exc:
                self._apply_unavailable_state(exc)
                if notify_user:
                    self.notify("API unavailable", severity="warning")
                return

            self._apply_health_and_summary(health, summary)
            selected_id = self._selected_id
            if selected_id is None and summary.items:
                self._select_assessment(summary.items[0].assessment.assessment_id)
            elif selected_id is not None:
                self._load_detail(selected_id)
                self._refresh_events(selected_id)
                self._refresh_reports(selected_id)
                self._render_assessment_inspector(self._find_summary(selected_id))
            else:
                self._render_unselected_placeholders()
            audit_res = await asyncio.to_thread(self._fetch_audit_pair)
            self._apply_audit_pair(audit_res)
            self._refresh_proxy_traffic(force=True)
            self._render_dashboard()
            self._sync_header_subtitle()
            if notify_user:
                self.notify("Refreshed from API", severity="information")
        finally:
            self._refresh_in_flight = False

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
            ConfirmStartScreen(
                detail.assessment.name,
                detail.rules.target.origins,
                permission=_permission_lines(detail.rules),
                warning=self._mapping_warning() if detail.rules.discovery is not None else None,
            ),
            _after_confirm,
        )

    def _mapping_warning(self) -> str | None:
        """Ask again: a runner may have started or stopped since the last refresh."""

        try:
            return _runner_warning(self._client.health())
        except KairosClientError:
            return _runner_warning(None)

    def action_pause(self) -> None:
        self._mutate(self._client.pause, "paused")

    def action_resume(self) -> None:
        self._mutate(self._client.resume, "resumed")

    def action_cancel(self) -> None:
        self._mutate(self._client.cancel, "cancelled")

    def action_revoke(self) -> None:
        """Revoke the engagement authorization (terminal; prompts for a reason)."""

        def _after_reason(reason: str | None) -> None:
            if not reason:
                return
            self._mutate(
                lambda assessment_id: self._client.revoke(assessment_id, reason), "revoked"
            )

        self.push_screen(
            RevokeReasonScreen(),
            _after_reason,
        )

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
            audit_res = self._refresh_audit()
            self._refresh_gateway(audit_response=audit_res)

        self.push_screen(PolicyCheckScreen(origin, path), _after_request)

    # ------------------------------------------------------------ UI callbacks
    @on(DataTable.RowSelected, "#assessments-table")
    def _on_assessment_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        assessment_id = str(event.row_key.value)
        self._select_assessment(assessment_id)

    @on(DataTable.RowHighlighted, "#assessments-table")
    def _on_assessment_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        try:
            assessment_id = str(event.row_key.value)
            self._render_assessment_inspector(self._find_summary(assessment_id))
        except NoMatches:
            return

    @on(Input.Changed, "#assessments-search")
    def _on_assessments_search_changed(self, event: Input.Changed) -> None:
        self._assessment_filter_query = event.value.strip().lower()
        self._render_assessments_table()

    @on(Button.Pressed, "#assessments-filter-clear")
    def _on_assessments_filter_clear(self) -> None:
        self._assessment_filter_query = ""
        self._assessment_filter_group = "ALL"
        self.query_one("#assessments-search", Input).value = ""
        self._sync_assessment_filter_chips()
        self._render_assessments_table()

    @on(
        Button.Pressed,
        "#asmt-filter-all, #asmt-filter-active, #asmt-filter-paused, "
        "#asmt-filter-done, #asmt-filter-failed",
    )
    def _on_assessments_filter_chip(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        group = button_id.removeprefix("asmt-filter-").upper()
        if group:
            self._assessment_filter_group = group
            self._sync_assessment_filter_chips()
            self._render_assessments_table()

    @on(DataTable.RowSelected, "#evidence-table")
    def _on_evidence_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        self._load_evidence_inspector(str(event.row_key.value))

    @on(DataTable.RowHighlighted, "#evidence-table")
    def _on_evidence_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        try:
            self._load_evidence_inspector(str(event.row_key.value))
        except NoMatches:
            return

    @on(Button.Pressed, "#ev-mode-pretty, #ev-mode-raw, #ev-mode-hex")
    def _on_evidence_mode_pressed(self, event: Button.Pressed) -> None:
        mode_map = {
            "ev-mode-pretty": "pretty",
            "ev-mode-raw": "raw",
            "ev-mode-hex": "hex",
        }
        selected = mode_map.get(event.button.id or "")
        if selected is None:
            return
        self._evidence_view_mode = selected
        for bid, mode in mode_map.items():
            self.query_one(f"#{bid}", Button).set_class(mode == selected, "-selected")
        if self._current_evidence_view is not None:
            self._render_evidence_http_panes(self._current_evidence_view)

    def _render_evidence_http_panes(self, view: Any) -> None:
        req_pane = self.query_one("#evidence-req-pane", Static)
        res_pane = self.query_one("#evidence-res-pane", Static)
        mode_label = self._evidence_view_mode.upper()
        if view.redacted_request_preview:
            req_pane.update(
                f"[bold {ACCENT_INDIGO}]SANITIZED REQUEST ({mode_label})[/]\n"
                + render_evidence_http(
                    view.redacted_request_preview,
                    mode=self._evidence_view_mode,
                    is_response=False,
                )
            )
        else:
            req_pane.update(
                f"[bold {ACCENT_INDIGO}]SANITIZED REQUEST ({mode_label})[/]\n"
                f"[{TEXT_MUTED}](unavailable or empty)[/]"
            )
        if view.redacted_response_preview:
            res_pane.update(
                f"[bold {ACCENT_TEAL}]SANITIZED RESPONSE ({mode_label})[/]\n"
                + render_evidence_http(
                    view.redacted_response_preview,
                    mode=self._evidence_view_mode,
                    is_response=True,
                )
            )
        else:
            res_pane.update(
                f"[bold {ACCENT_TEAL}]SANITIZED RESPONSE ({mode_label})[/]\n"
                f"[{TEXT_MUTED}](no response artifact captured)[/]"
            )

    def _load_evidence_inspector(self, evidence_id: str) -> None:
        preview = self.query_one("#evidence-preview", Static)
        req_pane = self.query_one("#evidence-req-pane", Static)
        res_pane = self.query_one("#evidence-res-pane", Static)
        try:
            view = self._client.get_evidence(evidence_id)
        except KairosClientError as exc:
            self._current_evidence_view = None
            preview.update(
                f"[bold {COLOR_DANGER}]▲ EVIDENCE UNAVAILABLE[/]   {markup(evidence_id)}\n"
                f"[{TEXT_SECONDARY}]{markup(exc)}[/]"
            )
            req_pane.update(f"[{TEXT_MUTED}]Request preview unavailable.[/]")
            res_pane.update(f"[{TEXT_MUTED}]Response preview unavailable.[/]")
            self.notify(str(exc), severity="error", markup=False)
            return

        self._current_evidence_view = view
        ev = view.evidence
        badge = (
            f"[bold {COLOR_SUCCESS}]✓ SHA-256 VERIFIED[/]"
            if view.integrity_verified
            else f"[bold {COLOR_DANGER}]▲ INTEGRITY NOT VERIFIED[/]"
        )
        skill_label = (
            f"{ev.context.skill_id}@{ev.context.skill_version}" if ev.context.skill_id else "—"
        )
        parsed_req = parse_evidence_http_message(
            view.redacted_request_preview or "", is_response=False
        )
        if parsed_req.parsed_structured and parsed_req.method and parsed_req.url:
            req_summary = f"{parsed_req.method} {parsed_req.url}"
        elif view.redacted_request_preview:
            req_summary = view.redacted_request_preview.splitlines()[0][:120]
        else:
            req_summary = "—"
        preview.update(
            "\n".join(
                [
                    f"[bold {ACCENT_CYAN}]{markup(ev.evidence_id)}[/]   {badge}",
                    kv("Assessment", ev.assessment_id, 14) + "   " + kv("Task", ev.task_id, 8),
                    kv("Type", ev.type.value, 14)
                    + "   "
                    + kv("Observed", short_timestamp(ev.observed_at.isoformat()), 10),
                    kv("Target", f"{ev.target.method} {ev.target.url}", 14),
                    kv("Request", req_summary, 14),
                    kv("Auth profile", ev.context.auth_profile, 14)
                    + "   "
                    + kv("Skill", skill_label, 8),
                    kv("Algorithm", ev.integrity.algorithm, 14),
                    kv("Req SHA-256", ev.integrity.request_hash, 14),
                    kv("Res SHA-256", ev.integrity.response_hash or "—", 14),
                    f"[{TEXT_MUTED}]Note: Integrity verified confirms stored artifact hashes, "
                    f"not vulnerability confirmation. Previews are server-redacted and capped.[/]",
                ]
            )
        )
        self._render_evidence_http_panes(view)

    @on(DataTable.RowSelected, "#audit-table")
    def _on_audit_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        audit_id = str(event.row_key.value)
        audit_event = self._audit_by_id.get(audit_id)
        if audit_event is None:
            self.notify("Audit event is no longer loaded; refresh first.", severity="warning")
            return
        self._render_audit_inspector(audit_event)
        self._open_detail(
            f"Audit event {audit_event.event_id}",
            _contract_fields(audit_event),
            subtitle="append-only hash-chained audit record",
        )

    @on(DataTable.RowHighlighted, "#audit-table")
    def _on_audit_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        try:
            self._render_audit_inspector(self._audit_by_id.get(str(event.row_key.value)))
        except NoMatches:
            return

    def _render_audit_inspector(self, audit_event: AuditEvent | None) -> None:
        head = self.query_one("#audit-inspector-head", Static)
        chain = self.query_one("#audit-inspector-chain", Static)
        meta = self.query_one("#audit-inspector-meta", Static)
        if audit_event is None:
            head.update(f"[{TEXT_MUTED}]Select an audit row to inspect its hash-chain trace.[/]")
            chain.update("")
            meta.update("")
            return
        if self._audit_last_verified is True:
            verify_badge = status_badge("VERIFIED")
        elif self._audit_last_verified is False:
            verify_badge = status_badge("INVALID")
        else:
            verify_badge = status_badge("UNAVAILABLE")
        head.update(
            f"[bold {ACCENT_CYAN}]{markup(audit_event.event_id)}[/]  "
            f"[{TEXT_MUTED}]·[/]  {markup(audit_event.event_type)}  "
            f"[{TEXT_MUTED}]·[/]  {verify_badge}"
        )
        chain.update(
            kv("Prev hash", audit_event.prev_hash, 12)
            + "\n"
            + kv("Event hash", audit_event.hash, 12)
        )
        meta.update(
            "\n".join(
                [
                    kv("Actor", audit_event.actor, 12)
                    + "   "
                    + kv("Action", audit_event.action, 10),
                    kv("Assessment", audit_event.assessment_id or "—", 12)
                    + "   "
                    + kv("Decision", audit_event.decision or "—", 10),
                    kv("Timestamp", short_timestamp(audit_event.timestamp.isoformat()), 12)
                    + "   "
                    + kv("Policy ver", audit_event.policy_version or "—", 10),
                ]
            )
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
        self._refresh_proxy_traffic(force=True)

    @on(Input.Submitted, "#proxy-search")
    def _on_proxy_search_submitted(self, event: Input.Submitted) -> None:
        self._proxy_filter_query = event.value.strip()
        self._refresh_proxy_traffic()

    @on(Input.Changed, "#proxy-search")
    def _on_proxy_search_changed(self, event: Input.Changed) -> None:
        self._proxy_filter_query = event.value.strip()

    @on(Button.Pressed, "#proxy-clear")
    def _on_proxy_clear(self) -> None:
        self._proxy_filter_query = ""
        self._proxy_filter_decision = "ALL"
        self._proxy_scope_selected = False
        self.query_one("#proxy-search", Input).value = ""
        self._sync_proxy_filter_chips()
        self._refresh_proxy_traffic(force=True)

    @on(Button.Pressed, "#px-dec-all, #px-dec-allow, #px-dec-deny")
    def _on_proxy_decision_chip(self, event: Button.Pressed) -> None:
        dec = (event.button.id or "").removeprefix("px-dec-").upper()
        if dec:
            self._proxy_filter_decision = dec
            self._sync_proxy_filter_chips()
            self._refresh_proxy_traffic()

    @on(Button.Pressed, "#proxy-scope-chip")
    def _on_proxy_scope_chip(self) -> None:
        self._proxy_scope_selected = not self._proxy_scope_selected
        self._sync_proxy_filter_chips()
        self._refresh_proxy_traffic()

    def _sync_proxy_filter_chips(self) -> None:
        active = self._proxy_filter_decision.lower()
        for dec_id in ("all", "allow", "deny"):
            self.query_one(f"#px-dec-{dec_id}", Button).set_class(dec_id == active, "-active")
        self.query_one("#proxy-scope-chip", Button).set_class(self._proxy_scope_selected, "-active")

    @on(DataTable.RowHighlighted, "#proxy-table")
    def _on_proxy_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        exchange_id = str(event.row_key.value)
        exchange = next((e for e in self._proxy_items if e.exchange_id == exchange_id), None)
        if exchange is not None:
            try:
                self._render_proxy_inspector(exchange)
            except NoMatches:
                return

    @on(DataTable.RowSelected, "#proxy-table")
    def _on_proxy_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        exchange_id = str(event.row_key.value)
        try:
            exchange = self._client.get_proxy_traffic(exchange_id)
        except Exception:
            self.notify("Proxy exchange unavailable. Refresh and try again.", severity="warning")
            return
        self._render_proxy_inspector(exchange)
        fields: list[tuple[str, object]] = [
            ("Exchange ID", exchange.exchange_id),
            ("Assessment", exchange.assessment_id),
            ("Action", exchange.action_id or "—"),
            ("Method", exchange.method),
            ("URL", exchange.url),
            ("Status Code", exchange.status_code or "—"),
            ("Decision", exchange.decision.value),
            ("Error Code", exchange.error_code or "—"),
            ("Resolved IPs", ", ".join(exchange.resolved_ips) or "—"),
            ("Created At", short_timestamp(exchange.created_at.isoformat())),
        ]
        if exchange.request_headers:
            fields.append(
                (
                    "Request Headers (redacted)",
                    json.dumps(redact_headers(exchange.request_headers), indent=2),
                )
            )
        if exchange.request_body_b64:
            req_body, req_trunc = decode_safe_body_preview(exchange.request_body_b64)
            label = "Request Body (redacted, truncated)" if req_trunc else "Request Body (redacted)"
            fields.append((label, req_body))
        if exchange.response_headers:
            fields.append(
                (
                    "Response Headers (redacted)",
                    json.dumps(redact_headers(exchange.response_headers), indent=2),
                )
            )
        if exchange.response_body_b64:
            res_body, res_trunc = decode_safe_body_preview(exchange.response_body_b64)
            label = (
                "Response Body (redacted, truncated)" if res_trunc else "Response Body (redacted)"
            )
            fields.append((label, res_body))
        self._open_detail(
            f"Proxy Exchange {exchange.exchange_id[:12]}",
            fields,
            subtitle="captured by egress proxy · raw proxy log (not integrity-verified)",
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
        self._event_category = "ALL"
        self._sync_event_category_chips()
        self._render_events_table()

    @on(
        Button.Pressed,
        "#evt-cat-all, #evt-cat-assessment, #evt-cat-policy, #evt-cat-evidence, "
        "#evt-cat-report, #evt-cat-gateway, #evt-cat-tool",
    )
    def _on_event_category_chip(self, event: Button.Pressed) -> None:
        cat = (event.button.id or "").removeprefix("evt-cat-").upper()
        if cat:
            self._event_category = cat
            self._sync_event_category_chips()
            self._render_events_table()

    def _sync_event_category_chips(self) -> None:
        active = self._event_category.lower()
        for cat_id in ("all", "assessment", "policy", "evidence", "report", "gateway", "tool"):
            self.query_one(f"#evt-cat-{cat_id}", Button).set_class(cat_id == active, "-active")

    @on(Input.Changed, "#findings-search")
    def _on_findings_search_changed(self, event: Input.Changed) -> None:
        self._findings_filter_query = event.value.strip().lower()
        self._render_findings_table()

    @on(
        Button.Pressed,
        "#fnd-sev-all, #fnd-sev-critical, #fnd-sev-high, #fnd-sev-medium, #fnd-sev-low",
    )
    def _on_findings_severity_chip(self, event: Button.Pressed) -> None:
        sev = (event.button.id or "").removeprefix("fnd-sev-").upper()
        if sev:
            self._findings_filter_severity = sev
            for sev_id in ("all", "critical", "high", "medium", "low"):
                self.query_one(f"#fnd-sev-{sev_id}", Button).set_class(
                    sev_id == sev.lower(), "-active"
                )
            self._render_findings_table()

    @on(DataTable.RowHighlighted, "#reports-findings-table")
    def _on_finding_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        finding_id = str(event.row_key.value)
        finding = next((f for f in self._findings_list if f.finding_id == finding_id), None)
        try:
            self._render_finding_inspector(finding)
        except NoMatches:
            return

    @on(DataTable.RowHighlighted, "#reports-table")
    def _on_report_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        report_id = str(event.row_key.value)
        artifact = next((r for r in self._reports_list if r.report_id == report_id), None)
        try:
            self._render_report_inspector(artifact)
        except NoMatches:
            return

    @on(Checkbox.Changed, "#create-private")
    def _on_private_changed(self, event: Checkbox.Changed) -> None:
        cidr_input = self.query_one("#create-cidr", Input)
        cidr_input.disabled = not event.value
        self._clear_create_note()
        self._update_create_preview()

    @on(Checkbox.Changed, "#create-login-json")
    @on(
        Input.Changed,
        "#create-user-name, #create-user-password, #create-admin-name, #create-admin-password, "
        "#create-login-path, #create-login-fields, #create-login-check, #create-login-cookie, "
        "#create-login-init, "
        "#create-name, #create-origin, #create-path, #create-approver, #create-hours, "
        "#create-cidr, #create-domains, #create-excluded, "
        "#create-program-name, #create-auth-source, #create-policy-ref, #create-auth-evidence",
    )
    def _on_create_input_changed(self, _event: Input.Changed | Checkbox.Changed) -> None:
        self._clear_create_note()
        self._update_create_preview()

    @on(Button.Pressed, "#create-prof-passive, #create-prof-active, #create-prof-deep")
    def _on_create_profile_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        profile_map = {
            "create-prof-passive": ScanProfile.PASSIVE,
            "create-prof-active": ScanProfile.ACTIVE,
            "create-prof-deep": ScanProfile.DEEP,
        }
        selected = profile_map.get(button_id)
        if selected is None:
            return
        self._create_scan_profile = selected
        for bid, prof in profile_map.items():
            self.query_one(f"#{bid}", Button).set_class(prof is selected, "-active")
        self._clear_create_note()
        self._update_create_preview()

    @on(Button.Pressed, "#create-mode-lab, #create-mode-real_world")
    def _on_create_mode_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        mode_map = {
            "create-mode-lab": EngagementType.LAB,
            "create-mode-real_world": EngagementType.REAL_WORLD,
        }
        selected = mode_map.get(button_id)
        if selected is None:
            return
        self._create_engagement_type = selected
        for bid, mode in mode_map.items():
            self.query_one(f"#{bid}", Button).set_class(mode is selected, "-active")
        self._clear_create_note()
        self._update_create_preview()

    @on(Button.Pressed, "#create-reset")
    def _reset_create_form(self) -> None:
        self.query_one("#create-name", Input).value = ""
        self.query_one("#create-origin", Input).value = ""
        self.query_one("#create-path", Input).value = "/"
        self.query_one("#create-approver", Input).value = ""
        self.query_one("#create-hours", Input).value = "24"
        self.query_one("#create-private", Checkbox).value = False
        self.query_one("#create-cidr", Input).value = LAB_NETWORK
        self.query_one("#create-cidr", Input).disabled = True
        self.query_one("#create-domains", Input).value = ""
        self.query_one("#create-excluded", Input).value = ""
        self.query_one("#create-program-name", Input).value = ""
        self.query_one("#create-auth-source", Input).value = ""
        self.query_one("#create-policy-ref", Input).value = ""
        self.query_one("#create-auth-evidence", Input).value = ""
        for field in ("path", "check", "cookie", "init"):
            self.query_one(f"#create-login-{field}", Input).value = ""
        self.query_one("#create-login-fields", Input).value = "username, password"
        self.query_one("#create-login-json", Checkbox).value = False
        for role in ("user", "admin"):
            self.query_one(f"#create-{role}-name", Input).value = ""
        self._forget_passwords()
        self._create_scan_profile = ScanProfile.PASSIVE
        self._create_engagement_type = EngagementType.LAB
        for bid in ("create-prof-passive", "create-prof-active", "create-prof-deep"):
            self.query_one(f"#{bid}", Button).set_class(bid == "create-prof-passive", "-active")
        for bid, mode in (
            ("create-mode-lab", EngagementType.LAB),
            ("create-mode-real_world", EngagementType.REAL_WORLD),
        ):
            self.query_one(f"#{bid}", Button).set_class(
                mode is self._create_engagement_type, "-active"
            )
        self._clear_create_note()
        self._update_create_preview()

    def _forget_passwords(self) -> None:
        for role in ("user", "admin"):
            self.query_one(f"#create-{role}-password", Input).value = ""

    def _create_logins(self) -> list[AuthProfileDraft]:
        """The accounts from the form. Raises ValueError with the problem and its field."""

        def text(field: str) -> str:
            return self.query_one(f"#create-{field}", Input).value.strip()

        accounts = {
            role: (text(f"{role}-name"), text(f"{role}-password")) for role in ("user", "admin")
        }
        accounts = {role: account for role, account in accounts.items() if any(account)}
        for role, (name, password) in accounts.items():
            if not name:
                raise ValueError(f"the {role} login needs a user name", f"#create-{role}-name")
            if not password:
                raise ValueError(f"the {role} login needs a password", f"#create-{role}-password")
        if len({name for name, _password in accounts.values()}) < len(accounts):
            raise ValueError("the admin must be a different account", "#create-admin-name")
        if not accounts:
            return []
        for field in ("path", "check", *(("init",) if text("login-init") else ())):
            try:
                validate_path(text(f"login-{field}"))
            except ValueError as exc:
                raise ValueError(f"login page: {exc}", f"#create-login-{field}") from None
        fields = self._create_list("#create-login-fields")
        if len(fields) != 2:
            raise ValueError("write two field names: user name, password", "#create-login-fields")
        if not text("login-cookie"):
            raise ValueError("the login needs the session cookie name", "#create-login-cookie")
        sends_json = self.query_one("#create-login-json", Checkbox).value
        origin = normalize_origin(self.query_one("#create-origin", Input).value)
        try:
            return [
                AuthProfileDraft(
                    profile_id=role,
                    name=role,
                    role=role,
                    login_type=LoginType.API_JSON if sends_json else LoginType.UI_FORM,
                    login_url=f"{origin}{text('login-path')}",
                    session_probe_path=text("login-check"),
                    username=name,
                    password=password,
                    username_field=fields[0],
                    password_field=fields[1],
                    # A form often answers with a redirect; the page above proves the login.
                    success_statuses=[200, 201, 204, 302, 303],
                    session_token_source=SessionTokenSource.COOKIE,
                    session_token_name=text("login-cookie"),
                    session_header="Cookie",
                    session_init_path=text("login-init") or None,
                )
                for role, (name, password) in accounts.items()
            ]
        except ValidationError as exc:
            message = str(exc.errors()[0].get("msg", "")).removeprefix("Value error, ")
            raise ValueError(f"login: {message}", "#create-login-fields") from None

    def _create_form_problem(self) -> tuple[str, str] | None:
        """Return the first invalid create field and its selector, if any."""

        name = self.query_one("#create-name", Input).value.strip()
        if not name:
            return "name is required", "#create-name"
        if len(name) > 200:
            return "name must be at most 200 characters", "#create-name"
        origin = normalize_origin(self.query_one("#create-origin", Input).value)
        if "*" in origin:
            return "wildcard origins are not supported by this form", "#create-origin"
        path = self.query_one("#create-path", Input).value.strip() or "/"
        try:
            validate_path(path)
        except ValueError as exc:
            return str(exc), "#create-path"
        approver = self.query_one("#create-approver", Input).value.strip()
        if not approver:
            return "approved by is required", "#create-approver"
        if len(approver) > 200:
            return "approved by must be at most 200 characters", "#create-approver"
        hours_raw = self.query_one("#create-hours", Input).value.strip() or "24"
        try:
            hours = int(hours_raw)
        except ValueError:
            return "authorization hours must be a whole number", "#create-hours"
        if not 1 <= hours <= MAX_AUTHORIZATION_HOURS:
            return (
                f"authorization hours must be between 1 and {MAX_AUTHORIZATION_HOURS}",
                "#create-hours",
            )
        allow_private = self.query_one("#create-private", Checkbox).value
        cidr_raw = self.query_one("#create-cidr", Input).value.strip()
        cidrs: list[str] = []
        if allow_private:
            if not cidr_raw:
                return "an allowed private CIDR is required", "#create-cidr"
            try:
                ipaddress.ip_network(cidr_raw, strict=False)
            except ValueError:
                return "allowed private CIDR is not a valid network range", "#create-cidr"
            cidrs = [cidr_raw]
        target_kind, target_msg = classify_target_origin(
            origin,
            allow_private_ranges=allow_private,
            allowed_private_cidrs=cidrs,
        )
        if target_kind in {"EMPTY", "INVALID", "BLOCKED", "PRIVATE_NEEDS_OPT_IN"}:
            return target_msg, "#create-origin"
        if self._create_engagement_type is EngagementType.LAB and (
            problem := lab_mode_problem(origin, target_kind)
        ):
            return problem, "#create-origin"
        raw_domains = self._create_list("#create-domains")
        raw_excluded = self._create_list("#create-excluded")
        domains = [normalize_domain_input(item) for item in raw_domains]
        excluded = [normalize_domain_input(item) for item in raw_excluded]
        for raw, domain in zip(raw_domains, domains, strict=True):
            try:
                validate_root_domain(domain)
            except ValueError as exc:
                return f"domains to map: {raw!r} is not a valid domain ({exc})", "#create-domains"
        for raw, host in zip(raw_excluded, excluded, strict=True):
            try:
                normalize_hostname(host)
            except ValueError as exc:
                return (
                    f"hosts to leave alone: {raw!r} is not a valid host ({exc})",
                    "#create-excluded",
                )
        if excluded and not domains:
            return "hosts to leave alone need a domain to map", "#create-domains"
        if domains:
            try:
                refuse_shared_root_domains(
                    DiscoveryScope(root_domains=domains, excluded_hosts=excluded)
                )
            except ValidationError as exc:
                first = exc.errors()[0]
                message = str(first.get("msg", "invalid domain mapping")).removeprefix(
                    "Value error, "
                )
                location = ".".join(str(part) for part in first.get("loc", ()))
                selector = (
                    "#create-excluded"
                    if "excluded" in location or "excluded" in message
                    else "#create-domains"
                )
                return message, selector
            except ValueError as exc:
                return str(exc), "#create-domains"
        if self._create_engagement_type is EngagementType.REAL_WORLD:
            missing = proof_problems(
                program_name=self.query_one("#create-program-name", Input).value,
                authorization_source=self.query_one("#create-auth-source", Input).value,
                evidence_of_authorization=self.query_one("#create-auth-evidence", Input).value,
                program_policy_reference=self.query_one("#create-policy-ref", Input).value,
            )
            if missing:
                field = missing[0].split(" ", 1)[0]
                selector = {
                    "program_name": "#create-program-name",
                    "authorization_source": "#create-auth-source",
                    "evidence_of_authorization": "#create-auth-evidence",
                    "program_policy_reference": "#create-policy-ref",
                }.get(field, "#create-program-name")
                return f"REAL_WORLD needs proof of permission: {missing[0]}", selector
        try:
            self._create_logins()
        except ValueError as exc:
            message, selector = exc.args
            return message, selector
        return None

    def _set_create_note(self, message: str, *, error: bool = False) -> None:
        note = self.query_one("#create-note", Static)
        if not message:
            note.update("")
            return
        color = COLOR_DANGER if error else COLOR_SUCCESS
        note.update(f"[{color}]{markup(message)}[/]")

    def _clear_create_note(self) -> None:
        if not self.is_running:
            return
        with contextlib.suppress(NoMatches):
            self._set_create_note("")

    def _create_failed(self, message: str, selector: str | None) -> None:
        self._set_create_note(message, error=True)
        self.notify(message or "invalid assessment form", severity="error", markup=False)
        if selector is not None:
            with contextlib.suppress(NoMatches):
                self.query_one(selector, Input).focus()

    @on(Button.Pressed, "#create-submit")
    def _create_from_form(self) -> None:
        problem = self._create_form_problem()
        if problem is not None:
            self._create_failed(*problem)
            return
        name = self.query_one("#create-name", Input).value.strip()
        origin = normalize_origin(self.query_one("#create-origin", Input).value)
        path = self.query_one("#create-path", Input).value.strip() or "/"
        approver = self.query_one("#create-approver", Input).value.strip()
        hours = int(self.query_one("#create-hours", Input).value.strip() or "24")
        allow_private = self.query_one("#create-private", Checkbox).value
        cidr_raw = self.query_one("#create-cidr", Input).value.strip()
        cidrs = [cidr_raw] if allow_private else []
        domains = [normalize_domain_input(item) for item in self._create_list("#create-domains")]
        excluded = [normalize_domain_input(item) for item in self._create_list("#create-excluded")]
        categories = list(DEFAULT_ALLOWED_CATEGORIES)
        if self._create_scan_profile is not ScanProfile.PASSIVE:
            for cat in ("injection", "access_control"):
                if cat not in categories:
                    categories.append(cat)
        constraints = EngagementConstraints(
            allowed_categories=categories,
            prohibited_categories=["denial_of_service", "persistence"],
            destructive_testing=False,
            state_modification=False,
        )
        try:
            request = CreateAssessmentRequest(
                name=name,
                target_origins=[origin],
                allowed_paths=[path],
                approved_by=approver,
                expires_at=datetime.now(UTC) + timedelta(hours=hours),
                allow_private_ranges=allow_private,
                allowed_private_cidrs=cidrs,
                scan_profile=self._create_scan_profile,
                constraints=constraints,
                program_name=self.query_one("#create-program-name", Input).value.strip(),
                authorization_source=self.query_one("#create-auth-source", Input).value.strip(),
                program_policy_reference=self.query_one("#create-policy-ref", Input).value.strip()
                or None,
                evidence_of_authorization=self.query_one(
                    "#create-auth-evidence", Input
                ).value.strip()
                or None,
                engagement_type=self._create_engagement_type,
                auth_profiles=self._create_logins(),
                discovery=DiscoveryScope(root_domains=domains, excluded_hosts=excluded)
                if domains
                else None,
            )
            detail = self._client.create_assessment(request)
        except ValidationError as exc:
            errors = exc.errors()
            message = errors[0].get("msg", "invalid assessment form") if errors else ""
            self._create_failed(str(message).removeprefix("Value error, "), None)
            return
        except (ValueError, KairosClientError) as exc:
            self._create_failed(str(exc) or "invalid assessment form", None)
            return
        self._forget_passwords()
        self._clear_create_note()
        self._refresh_all()
        self._select_assessment(detail.assessment.assessment_id)
        self.action_show_tab("assessments")
        self.notify("Assessment created", severity="information")

    def _create_list(self, selector: str) -> list[str]:
        """Names from one field, separated by commas or spaces."""

        return self.query_one(selector, Input).value.replace(",", " ").split()

    def _update_create_preview(self) -> None:
        if not self.is_running:
            return
        name = self.query_one("#create-name", Input).value.strip() or "(unnamed)"
        raw_origin = self.query_one("#create-origin", Input).value
        origin = normalize_origin(raw_origin) or "(origin required)"
        path = self.query_one("#create-path", Input).value.strip() or "/"
        approver = self.query_one("#create-approver", Input).value.strip() or "(approver required)"
        hours = self.query_one("#create-hours", Input).value.strip() or "24"
        allow_private = self.query_one("#create-private", Checkbox).value
        cidr = self.query_one("#create-cidr", Input).value.strip()
        cidrs = [cidr] if allow_private and cidr else []
        target_kind, target_msg = classify_target_origin(
            normalize_origin(raw_origin),
            allow_private_ranges=allow_private,
            allowed_private_cidrs=cidrs,
        )
        if self._create_engagement_type is EngagementType.LAB and (
            problem := lab_mode_problem(origin, target_kind)
        ):
            target_kind, target_msg = "BLOCKED", problem
        kind_color = {
            "PUBLIC": COLOR_SUCCESS,
            "PRIVATE_ALLOWED": ACCENT_TEAL,
            "DOCKER_SERVICE": ACCENT_TEAL,
            "PRIVATE_NEEDS_OPT_IN": COLOR_WARNING,
            "BLOCKED": COLOR_DANGER,
            "INVALID": COLOR_DANGER,
            "EMPTY": TEXT_MUTED,
        }.get(target_kind, TEXT_SECONDARY)
        scope_mode = (
            f"[{COLOR_WARNING}]private range allowed ({markup(cidr or 'unset')})[/]"
            if allow_private
            else f"[{COLOR_SUCCESS}]no private range[/]"
        )
        profile_label = self._create_scan_profile.value
        profile_color = (
            ACCENT_CYAN if self._create_scan_profile is ScanProfile.PASSIVE else COLOR_WARNING
        )
        mode_label = self._create_engagement_type.value.title().replace("_", " ")
        mode_color = (
            COLOR_SUCCESS if self._create_engagement_type is EngagementType.LAB else COLOR_WARNING
        )
        auth_status = ""
        if self._create_engagement_type is EngagementType.REAL_WORLD:
            missing = proof_problems(
                program_name=self.query_one("#create-program-name", Input).value,
                authorization_source=self.query_one("#create-auth-source", Input).value,
                evidence_of_authorization=self.query_one("#create-auth-evidence", Input).value,
                program_policy_reference=self.query_one("#create-policy-ref", Input).value,
            )
            auth_status = (
                f"[{COLOR_WARNING}]◆ {markup(missing[0])}[/]"
                if missing
                else f"[{COLOR_SUCCESS}]✓ permission recorded[/]"
            )
        domains = [normalize_domain_input(item) for item in self._create_list("#create-domains")]
        excluded = [normalize_domain_input(item) for item in self._create_list("#create-excluded")]
        mapping = f"[{TEXT_MUTED}]off[/]"
        warning = None
        if domains:
            mapping = f"[{ACCENT_TEAL}]{markup(', '.join(domains))}[/]"
            warning = _runner_warning(self._last_health)
        if excluded:
            mapping += f" [{COLOR_WARNING}]except {markup(', '.join(excluded))}[/]"
        if warning:
            mapping += f"\n{warning}"
        accounts = [
            role
            for role in ("user", "admin")
            if self.query_one(f"#create-{role}-name", Input).value.strip()
        ]
        form_problem = self._create_form_problem()
        readiness = (
            f"[{COLOR_DANGER}]✗ {markup(form_problem[0])}[/]"
            if form_problem is not None
            else f"[{COLOR_SUCCESS}]✓ ready to create[/]"
        )
        self.query_one("#create-preview", Static).update(
            f"[bold {ACCENT_CYAN}]AUTHORIZATION PREVIEW[/]\n"
            f"[{TEXT_SECONDARY}]Name:[/] [bold]{markup(name)}[/]   "
            f"[{TEXT_SECONDARY}]Approver:[/] {markup(approver)}   "
            f"[{TEXT_SECONDARY}]Window:[/] {markup(hours)}h   "
            f"[{TEXT_SECONDARY}]Profile:[/] [bold {profile_color}]{markup(profile_label)}[/] "
            f"[{TEXT_MUTED}](non-destructive)[/]   "
            f"[{TEXT_SECONDARY}]Mode:[/] [bold {mode_color}]{markup(mode_label)}[/] {auth_status}\n"
            f"[{TEXT_SECONDARY}]Scope:[/] [{ACCENT_TEAL}]{markup(origin)}{markup(path)}[/]   "
            f"[{TEXT_SECONDARY}]Network:[/] {scope_mode}\n"
            f"[{TEXT_SECONDARY}]Target check:[/] [bold {kind_color}]{markup(target_kind)}[/] "
            f"[{TEXT_SECONDARY}]— {markup(target_msg)}[/]\n"
            f"[{TEXT_SECONDARY}]Logins:[/] {', '.join(accounts) or 'none'}   "
            f"[{TEXT_SECONDARY}]Mapping:[/] {mapping}\n"
            f"[{TEXT_SECONDARY}]Readiness:[/] {readiness}"
        )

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
                (
                    f"[{TEXT_MUTED}]○ AUDIT:NOT CHECKED[/]"
                    if self._audit_last_verified is None
                    else pill_markup(
                        "AUDIT",
                        self._audit_last_verified,
                        ok_text=f"VALID ({health.audit_event_count})",
                        bad_text="INVALID",
                    )
                ),
                f"[{ACCENT_INDIGO}]◆ ENGINE:{markup(health.workflow_engine)}[/]",
            )
        )
        banner.update(
            f"[bold {title_color}]{dot}[/] "
            f"[bold {ACCENT_CYAN}]APPLICATION API · {escape(status_upper)}[/]   "
            f"[{TEXT_MUTED}]v{escape(health.version)}[/]\n{pills}"
        )

    def _apply_unavailable_state(self, exc: KairosClientError) -> None:
        health_banner = self.query_one("#health-banner", Static)
        self._available = False
        self._last_health = None
        self._assessment_summaries = []
        self._stream_state = "error"
        health_banner.set_class(True, "-error")
        health_banner.set_class(False, "-ok")
        health_banner.update(
            f"[bold {COLOR_DANGER}]▲ API UNAVAILABLE[/]\n[{TEXT_SECONDARY}]{escape(str(exc))}[/]"
        )
        self._set_stat("stat-assessments", "—", "assessments", color=COLOR_DANGER)
        self._set_stat("stat-active", "—", "active", color=COLOR_DANGER)
        self._set_stat("stat-audit", "UNKNOWN", "audit chain", color=COLOR_DANGER)
        self._set_stat("stat-engine", "offline", "engine", color=COLOR_DANGER)
        self.query_one("#assessments-table", DataTable).clear(columns=True)
        self._table_columns.pop("#assessments-table", None)
        self.query_one("#assessments-inspector-head", Static).update(
            f"[bold {COLOR_DANGER}]▲ ASSESSMENT DATA UNAVAILABLE[/]"
        )
        self.query_one("#assessments-stepper", Static).update(
            f"[{TEXT_MUTED}]Lifecycle state unknown while API is unreachable.[/]"
        )
        self.query_one("#assessments-budget", Static).update("")
        self.query_one("#assessments-meta-left", Static).update("")
        self.query_one("#assessments-meta-right", Static).update("")
        self.query_one("#assessments-note", Static).update(
            f"[{COLOR_DANGER}]No live data. Incomplete or failed reads are never shown as clean.[/]"
        )
        self._render_dashboard(stale=True)
        self._render_runtime_settings()
        self._sync_header_subtitle()

    def _apply_health_and_summary(self, health: SystemHealth, summary: Any) -> None:
        self._available = True
        self._last_health = health
        self._render_health_banner(health)
        self._render_runtime_settings()

        self._assessment_summaries = list(summary.items)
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
        self._render_audit_card()
        self._set_stat(
            "stat-engine", health.workflow_engine, "workflow engine", color=ACCENT_INDIGO
        )

        self._render_assessments_table()

    def _render_audit_card(self) -> None:
        """Show the last full check of the audit chain, never a guess."""

        health = self._last_health
        if health is None:
            return
        valid = self._audit_last_verified
        card = self.query_one("#stat-audit", Static)
        card.set_class(valid is True, "stat-ok")
        card.set_class(valid is False, "stat-danger")
        text, color = {
            True: ("✓ valid", COLOR_SUCCESS),
            False: ("▲ INVALID", COLOR_DANGER),
            None: ("not checked", TEXT_MUTED),
        }[valid]
        self._set_stat("stat-audit", text, f"audit · {health.audit_event_count} evt", color=color)
        self._render_health_banner(health)
        self._render_runtime_settings()

    def _refresh_all(self) -> None:
        try:
            health = self._client.health()
            summary = self._client.list_assessments()
        except KairosClientError as exc:
            self._apply_unavailable_state(exc)
            return

        self._apply_health_and_summary(health, summary)
        if self._selected_id is None and summary.items:
            self._select_assessment(summary.items[0].assessment.assessment_id)
        elif self._selected_id is not None:
            self._load_detail(self._selected_id)
            self._refresh_events(self._selected_id)
            self._refresh_reports(self._selected_id)
            self._render_assessment_inspector(self._find_summary(self._selected_id))
        else:
            self._render_unselected_placeholders()
        audit_res = self._refresh_audit()
        self._refresh_gateway(audit_response=audit_res)
        self._refresh_proxy_traffic(force=True)
        self._render_dashboard()
        self._sync_header_subtitle()

    def _render_dashboard(self, *, stale: bool = False) -> None:
        head = self.query_one("#dashboard-head", Static)
        lifecycle = self.query_one("#dashboard-lifecycle", Static)
        severity = self.query_one("#dashboard-severity", Static)
        if stale or not self._available or self._last_health is None:
            head.update(
                f"[bold {COLOR_DANGER}]OPERATIONAL OVERVIEW · UNAVAILABLE[/]  "
                f"[{TEXT_MUTED}]cached/stale values are never shown as current[/]"
            )
            lifecycle.update("")
            severity.update("")
            return

        items = self._assessment_summaries
        total = len(items)
        active = sum(1 for item in items if self._assessment_matches_group(item, "ACTIVE"))
        paused = sum(1 for item in items if item.paused)
        done = sum(1 for item in items if self._assessment_matches_group(item, "DONE"))
        failed = sum(1 for item in items if self._assessment_matches_group(item, "FAILED"))
        allow_cnt = sum(1 for ex in self._proxy_items if ex.decision == Decision.ALLOW)
        deny_cnt = sum(1 for ex in self._proxy_items if ex.decision == Decision.DENY)

        head.update(
            workspace_header_markup(
                "Operational Overview",
                f"returned set: {total} assessment(s)",
                f"proxy window: {allow_cnt} ALLOW / {deny_cnt} DENY",
            )
        )
        lifecycle.update(
            "\n".join(
                [
                    f"[bold {ACCENT_CYAN}]LIFECYCLE (returned set)[/]",
                    f"[{ACCENT_TEAL}]ACTIVE  [/] {bar_meter(active, total, 12, ACCENT_TEAL)} {active}",
                    f"[{COLOR_WARNING}]PAUSED  [/] {bar_meter(paused, total, 12, COLOR_WARNING)} {paused}",
                    f"[{COLOR_SUCCESS}]DONE    [/] {bar_meter(done, total, 12, COLOR_SUCCESS)} {done}",
                    f"[{COLOR_DANGER}]BLK/FAIL[/] {bar_meter(failed, total, 12, COLOR_DANGER)} {failed}",
                ]
            )
        )
        selected_findings = self._findings_list
        sev_counts = {
            sev: sum(1 for f in selected_findings if f.severity.rating.value.upper() == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        }
        ver_cnt = sum(1 for f in selected_findings if f.proof.verified)
        f_total = len(selected_findings)
        scope_label = self._selected_id or "none selected"
        severity.update(
            "\n".join(
                [
                    f"[bold {ACCENT_CYAN}]FINDINGS ({markup(scope_label)})[/]",
                    f"[{COLOR_DANGER}]CRIT[/] {bar_meter(sev_counts['CRITICAL'], f_total, 12, COLOR_DANGER)} {sev_counts['CRITICAL']}   "
                    f"[{COLOR_SUCCESS}]VERIFIED[/] {ver_cnt}/{f_total}",
                    f"[#f5a623]HIGH[/] {bar_meter(sev_counts['HIGH'], f_total, 12, '#f5a623')} {sev_counts['HIGH']}",
                    f"[{COLOR_WARNING}]MED [/] {bar_meter(sev_counts['MEDIUM'], f_total, 12, COLOR_WARNING)} {sev_counts['MEDIUM']}",
                    f"[{ACCENT_CYAN}]LOW [/] {bar_meter(sev_counts['LOW'], f_total, 12, ACCENT_CYAN)} {sev_counts['LOW']}",
                ]
            )
        )

    def _render_runtime_settings(self) -> None:
        body = self.query_one("#runtime-settings-body", Static)
        health = self._last_health
        if health is None:
            body.update(
                f"[bold {ACCENT_CYAN}]READ-ONLY RUNTIME SUMMARY[/]\n"
                f"[{COLOR_WARNING}]API unavailable — runtime configuration cannot be read.[/]\n"
                f"[{TEXT_MUTED}]Secrets, tokens, database URLs, and vault paths are never "
                f"exposed through the public API.[/]"
            )
            return
        body.update(
            "\n".join(
                [
                    f"[bold {ACCENT_CYAN}]READ-ONLY RUNTIME SUMMARY[/]  "
                    f"[{TEXT_MUTED}](allowlisted non-secret /health fields only)[/]",
                    kv("Status", health.status, 18) + "   " + kv("Version", health.version, 14),
                    kv("Workflow engine", health.workflow_engine, 18)
                    + "   "
                    + kv("Active asmt", health.active_assessments, 14),
                    kv("Database", "OK" if health.database_ok else "DOWN", 18)
                    + "   "
                    + kv("Object store", "OK" if health.object_store_ok else "DOWN", 14),
                    kv("Egress proxy", "OK" if health.egress_proxy_ok else "DOWN", 18)
                    + "   "
                    + kv(
                        "Audit chain",
                        {True: "VALID", False: "INVALID", None: "NOT CHECKED"}[
                            self._audit_last_verified
                        ],
                        14,
                    ),
                    f"[{TEXT_MUTED}]Detailed server settings, secrets, tokens, DB credentials, "
                    f"and filesystem paths are not exposed by the public API.[/]",
                ]
            )
        )

    @staticmethod
    def _assessment_matches_group(item: AssessmentSummary, group: str) -> bool:
        if group == "ALL":
            return True
        state = item.assessment.state.value.upper()
        if group == "PAUSED":
            return item.paused
        if group == "DONE":
            return state in {"COMPLETED", "COMPLETED_WITH_LIMITATIONS"}
        if group == "FAILED":
            return state in {"BLOCKED", "FAILED", "CANCELLED", "PARTIAL_FAILURE"}
        if group == "ACTIVE":
            return not item.paused and state not in {
                "COMPLETED",
                "COMPLETED_WITH_LIMITATIONS",
                "BLOCKED",
                "FAILED",
                "CANCELLED",
                "PARTIAL_FAILURE",
            }
        return True

    def _filtered_assessments(self) -> list[AssessmentSummary]:
        needle = self._assessment_filter_query
        group = self._assessment_filter_group
        matched: list[AssessmentSummary] = []
        for item in self._assessment_summaries:
            if not self._assessment_matches_group(item, group):
                continue
            if needle:
                haystack = " ".join(
                    (
                        item.assessment.assessment_id,
                        item.assessment.name,
                        item.assessment.state.value,
                        " ".join(item.origins),
                        "paused" if item.paused else "",
                    )
                ).lower()
                if needle not in haystack:
                    continue
            matched.append(item)
        return matched

    def _find_summary(self, assessment_id: str | None) -> AssessmentSummary | None:
        if assessment_id is None:
            return None
        return next(
            (
                item
                for item in self._assessment_summaries
                if item.assessment.assessment_id == assessment_id
            ),
            None,
        )

    def _sync_assessment_filter_chips(self) -> None:
        active = self._assessment_filter_group.lower()
        for group_id in ("all", "active", "paused", "done", "failed"):
            chip = self.query_one(f"#asmt-filter-{group_id}", Button)
            chip.set_class(group_id == active, "-active")

    def _render_assessments_table(self) -> None:
        filtered = self._filtered_assessments()
        total = len(self._assessment_summaries)
        filter_active = (
            bool(self._assessment_filter_query) or self._assessment_filter_group != "ALL"
        )
        title_text = (
            f"{self._section_heading('Assessments', len(filtered))}  "
            f"[{TEXT_MUTED}]of {total} · filter {markup(self._assessment_filter_group)}[/]"
            if filter_active
            else self._section_heading("Assessments", total)
        )
        self.query_one("#assessments-title", Static).update(title_text)

        self._fill_table(
            "#assessments-table",
            (
                "Assessment",
                "State",
                "Origins",
                "Tasks",
                "Evidence",
                "Findings",
                "Requests",
                "Paused",
            ),
            [
                (
                    Text(item.assessment.name, style=f"bold {TEXT_PRIMARY}"),
                    state_text(item.assessment.state.value),
                    Text(", ".join(item.origins), style=ACCENT_CYAN),
                    Text(str(item.task_count), style=TEXT_SECONDARY),
                    Text(str(item.evidence_count), style=TEXT_SECONDARY),
                    Text(str(item.finding_count), style=f"bold {COLOR_WARNING}")
                    if item.finding_count > 0
                    else Text("0", style=TEXT_MUTED),
                    render_budget_bar(item.requests_used, item.max_total_requests),
                    Text("◆ paused", style=f"bold {COLOR_WARNING}")
                    if item.paused
                    else Text("no", style=TEXT_MUTED),
                )
                for item in filtered
            ],
            keys=[item.assessment.assessment_id for item in filtered],
        )

        if filter_active:
            self.query_one("#assessments-note", Static).update(
                f"[{TEXT_SECONDARY}]Showing {len(filtered)} of {total} assessment(s) "
                f"(group={markup(self._assessment_filter_group)}"
                + (
                    f", query={markup(self._assessment_filter_query)}"
                    if self._assessment_filter_query
                    else ""
                )
                + f") · [bold {ACCENT_CYAN}]s[/] start · [bold {ACCENT_CYAN}]p[/] pause · "
                f"[bold {ACCENT_CYAN}]u[/] resume · [bold {ACCENT_CYAN}]c[/] cancel · "
                f"[bold {ACCENT_CYAN}]k[/] policy check · [bold {ACCENT_CYAN}]r[/] refresh[/]"
            )
        else:
            self.query_one("#assessments-note", Static).update(
                f"[{TEXT_MUTED}]Select a row for detail · "
                f"[bold {ACCENT_CYAN}]/[/] search · "
                f"[bold {ACCENT_CYAN}]s[/] start · "
                f"[bold {ACCENT_CYAN}]p[/] pause · "
                f"[bold {ACCENT_CYAN}]u[/] resume · "
                f"[bold {ACCENT_CYAN}]c[/] cancel · "
                f"[bold {ACCENT_CYAN}]k[/] policy check · "
                f"[bold {ACCENT_CYAN}]r[/] refresh[/]"
            )

        selected = self._find_summary(self._selected_id)
        if selected is not None and any(
            item.assessment.assessment_id == selected.assessment.assessment_id for item in filtered
        ):
            self._render_assessment_inspector(selected)
        elif filtered:
            self._render_assessment_inspector(filtered[0])
        else:
            self._render_assessment_inspector(None)

    def _render_assessment_inspector(self, item: AssessmentSummary | None) -> None:
        head = self.query_one("#assessments-inspector-head", Static)
        stepper = self.query_one("#assessments-stepper", Static)
        budget = self.query_one("#assessments-budget", Static)
        meta_left = self.query_one("#assessments-meta-left", Static)
        meta_right = self.query_one("#assessments-meta-right", Static)

        if item is None:
            head.update(
                f"[{TEXT_MUTED}]No assessments match the active filter. "
                f"Press Clear or adjust the search query.[/]"
            )
            stepper.update("")
            budget.update("")
            meta_left.update("")
            meta_right.update("")
            return

        assessment = item.assessment
        state_val = assessment.state.value
        head.update(
            workspace_header_markup(
                assessment.name,
                assessment.assessment_id,
                f"engagement {assessment.engagement_id}",
            )
            + "   "
            + status_badge(state_val, paused=item.paused)
        )
        stepper.update(lifecycle_stepper(state_val, paused=item.paused))

        safe_used = max(0, int(item.requests_used))
        safe_max = max(0, int(item.max_total_requests))
        if safe_max > 0:
            pct = min(100, round((safe_used / safe_max) * 100))
            meter_color = COLOR_DANGER if pct >= 90 else COLOR_WARNING if pct >= 70 else ACCENT_CYAN
            meter = bar_meter(safe_used, safe_max, width=22, color=meter_color)
            budget.update(
                f"[{TEXT_MUTED}]REQUEST BUDGET[/]  {meter}  "
                f"[{TEXT_PRIMARY}]{safe_used}/{safe_max}[/] "
                f"[{TEXT_SECONDARY}]({pct}%)[/]"
            )
        else:
            meter = bar_meter(0, 0, width=22)
            budget.update(
                f"[{TEXT_MUTED}]REQUEST BUDGET[/]  {meter}  "
                f"[{TEXT_MUTED}]{safe_used}/— (limit unset)[/]"
            )

        origins_str = ", ".join(item.origins) if item.origins else "—"
        meta_left.update(
            "\n".join(
                [
                    kv("Origins", origins_str, 12),
                    kv("State", state_val, 12),
                    kv("Paused", "yes" if item.paused else "no", 12),
                    kv(
                        "Engine",
                        self._last_health.workflow_engine if self._last_health else "—",
                        12,
                    ),
                ]
            )
        )
        meta_right.update(
            "\n".join(
                [
                    kv("Tasks", item.task_count, 12),
                    kv("Evidence", item.evidence_count, 12),
                    kv("Findings", item.finding_count, 12),
                    kv("Updated", short_timestamp(assessment.updated_at.isoformat()), 12),
                ]
            )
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
        if changed:
            self._last_seq = 0
            self._events_by_id.clear()
            self._events_order.clear()
            self._events_payload_cache.clear()
            events = self.query_one("#events-table", DataTable)
            events.clear()
        self._load_detail(assessment_id)
        self._refresh_events(assessment_id)
        self._replay_by_finding.clear()
        self._refresh_reports(assessment_id)
        self._render_assessment_inspector(self._find_summary(assessment_id))
        self._sync_header_subtitle()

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
            self.notify(str(exc), severity="error", markup=False)
            return
        self._detail = detail
        banner = self.query_one("#detail-banner", Static)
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
        mode = detail.rules.engagement_type.value.replace("_", " ").title()
        mode_line = f"[{COLOR_SUCCESS if detail.rules.engagement_type.value == 'LAB' else COLOR_WARNING}]{escape(mode)}[/]"
        program_line = ""
        if detail.rules.program_name:
            program_line = (
                f" · [{TEXT_SECONDARY}]Program:[/] {escape(detail.rules.program_name)}"
                f" · [{TEXT_SECONDARY}]Auth:[/] {escape(detail.rules.authorization_source or '—')}"
            )
        max_reqs = detail.rules.constraints.max_total_requests
        budget_text = render_budget_bar(detail.requests_used, max_reqs, width=10).markup
        banner.update(
            f"[bold {ACCENT_CYAN}]{escape(detail.assessment.name)}[/]   "
            f"{state_text(detail.assessment.state.value).markup}{pause_badge}\n"
            f"[{TEXT_SECONDARY}]{escape(assessment_id)} · "
            f"{escape(detail.assessment.engagement_id)} · {mode_line}{program_line} · "
            f"requests [/]{budget_text}"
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

        self._load_mapping(assessment_id)
        self._load_endpoints(assessment_id)
        self._load_cves(assessment_id)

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

    def _load_mapping(self, assessment_id: str) -> None:
        """Asset mapping. A failed read is shown as unknown, never as empty."""

        status = self.query_one("#mapping-status", Static)
        title = self.query_one("#mapping-title", Static)
        assets: list[Asset] = []
        total = 0
        try:
            mapping = self._client.get_mapping(assessment_id)
            if mapping.status is not MappingStatus.NOT_REQUESTED:
                for kind in _ASSET_ORDER:
                    page = self._client.list_assets(assessment_id, kind=kind)
                    assets += page.items
                    total += page.total
        except KairosClientError as exc:
            title.update(self._section_heading("Asset mapping", 0))
            status.update(
                f"[bold {COLOR_DANGER}]▲ Mapping is unknown, not empty:[/] {escape(str(exc))}"
            )
            self._fill_table("#mapping-table", _MAPPING_COLUMNS, [])
            self._fill_table("#assets-table", _ASSET_COLUMNS, [])
            return
        title.update(self._section_heading("Asset mapping", total))
        lines = [state_text(mapping.status.value).markup]
        if mapping.status is MappingStatus.NOT_REQUESTED:
            lines[0] = f"[{TEXT_MUTED}]No domain to map was given for this assessment.[/]"
        elif mapping.status is MappingStatus.INCOMPLETE:
            lines[0] += f" [{COLOR_WARNING}]Assets may be missing below.[/]"
        elif mapping.status is not MappingStatus.COMPLETE:
            warning = _runner_warning(self._last_health)
            if warning:
                lines.append(warning)
        lines += [
            f"[{COLOR_WARNING}]{escape(stage.tool_id)}: {escape(stage.limitation)}[/]"
            for stage in mapping.stages
            if stage.limitation
        ]
        if total > len(assets):
            lines.append(f"[{COLOR_WARNING}]Showing {len(assets)} of {total} assets.[/]")
        status.update("\n".join(lines))
        self._fill_table(
            "#mapping-table",
            _MAPPING_COLUMNS,
            [
                (
                    Text(stage.tool_id, style=ACCENT_CYAN),
                    state_text(stage.status.value),
                    Text(_run_summary(stage), style=TEXT_SECONDARY),
                    Text(stage.objective or "—", style=TEXT_PRIMARY),
                )
                for stage in mapping.stages
            ],
            keys=[stage.tool_id for stage in mapping.stages],
        )
        self._fill_table(
            "#assets-table",
            _ASSET_COLUMNS,
            [
                (
                    Text(asset.kind.value, style=ACCENT_INDIGO),
                    Text(asset.canonical_key, style=ACCENT_CYAN),
                    Text(
                        _ASSET_STATES.get(asset.state, asset.state.value.lower()),
                        style=TEXT_PRIMARY,
                    ),
                    Text(asset.scope_status.value.replace("_", " ").lower(), style=TEXT_SECONDARY),
                    Text(short_timestamp(asset.last_seen_at.isoformat()), style=TEXT_MUTED),
                )
                for asset in assets
            ],
            keys=[asset.asset_id for asset in assets],
        )

    def _load_cves(self, assessment_id: str) -> None:
        """CVEs that fit an announced version. What was not compared is shown as well."""

        status = self.query_one("#cves-status", Static)
        title = self.query_one("#cves-title", Static)
        try:
            items = self._client.list_possible_cves(assessment_id).items
        except KairosClientError as exc:
            title.update(self._section_heading("Possible CVEs", 0))
            status.update(
                f"[bold {COLOR_DANGER}]▲ Possible CVEs are unknown, not empty:[/] "
                f"{escape(str(exc))}"
            )
            self._fill_table("#cves-table", _CVE_COLUMNS, [])
            return
        title.update(self._section_heading("Possible CVEs", sum(item.total for item in items)))
        note = (
            f"[{TEXT_MUTED}]Possible, not confirmed: only the announced version was compared. "
            "Servers often fix a problem without changing it, and new CVEs join the list late.[/]"
        )
        if not items:
            note += f"\n[{TEXT_MUTED}]No technology was recognised, so nothing was compared.[/]"
        if any(item.status is CveCheckStatus.NO_DATA for item in items):
            note += (
                f"\n[bold {COLOR_WARNING}]▲ The CVE list is missing. Download it with "
                "'kairos-api update-cves'.[/]"
            )
        if any(item.list_is_old for item in items):
            note += (
                f"\n[bold {COLOR_WARNING}]▲ The CVE list is older than 30 days. Update it with "
                "'kairos-api update-cves'.[/]"
            )
        status.update(note)
        rows: list[tuple[Text, ...]] = []
        for item in items:
            name = f"{item.technology} {item.version or ''}".strip()
            checked = item.status is CveCheckStatus.CHECKED
            rows.append(
                (
                    Text(name, style=ACCENT_CYAN),
                    Text("—" if checked else "?", style=TEXT_MUTED),
                    Text("", style=TEXT_MUTED),
                    Text("", style=TEXT_MUTED),
                    Text(_cve_summary(item), style=TEXT_PRIMARY if checked else COLOR_WARNING),
                )
            )
            for cve in item.cves[:_CVES_PER_TECHNOLOGY]:
                facts = cve.facts
                score = "" if facts.cvss_score is None else f" {facts.cvss_score:.1f}"
                severity = facts.severity.value if facts.severity else "not rated"
                exploited = facts.known_exploited_since
                rows.append(
                    (
                        Text(f"  {name}", style=TEXT_MUTED),
                        Text(facts.cve_id, style=ACCENT_INDIGO),
                        Text(f"{severity}{score}", style=TEXT_PRIMARY),
                        Text(
                            f"since {exploited}" if exploited else "—",
                            style=COLOR_DANGER if exploited else TEXT_MUTED,
                        ),
                        Text(_cve_note(cve), style=TEXT_SECONDARY),
                    )
                )
        self._fill_table("#cves-table", _CVE_COLUMNS, rows)

    def _load_endpoints(self, assessment_id: str) -> None:
        """What the crawler found. A failed read is shown as unknown, never as empty."""

        status = self.query_one("#endpoints-status", Static)
        title = self.query_one("#endpoints-title", Static)
        try:
            page = self._client.list_endpoints(assessment_id)
        except KairosClientError as exc:
            title.update(self._section_heading("Crawled endpoints", 0))
            status.update(
                f"[bold {COLOR_DANGER}]▲ Endpoints are unknown, not empty:[/] {escape(str(exc))}"
            )
            self._fill_table("#endpoints-table", _ENDPOINT_COLUMNS, [])
            return
        title.update(self._section_heading("Crawled endpoints", page.total))
        note = (
            f"[{TEXT_MUTED}]Found by crawling without a login. The scan does not test them. "
            "Links that look like delete, pay or log out are not opened or listed.[/]"
        )
        if page.total > len(page.items):
            note += f"\n[{COLOR_WARNING}]Showing {len(page.items)} of {page.total} endpoints.[/]"
        status.update(note)
        self._fill_table(
            "#endpoints-table",
            _ENDPOINT_COLUMNS,
            [
                (
                    Text(item.method, style=ACCENT_INDIGO),
                    Text(f"{item.origin}{item.path}", style=ACCENT_CYAN),
                    Text(_endpoint_answer(item), style=TEXT_PRIMARY),
                    Text(", ".join(item.parameters) or "—", style=TEXT_SECONDARY),
                    Text(item.linked_from or "start", style=TEXT_MUTED),
                )
                for item in page.items
            ],
            keys=[item.endpoint_id for item in page.items],
        )

    def _fill_table(
        self,
        selector: str,
        columns: Sequence[str],
        rows: Sequence[Sequence[object]],
        keys: Sequence[str] | None = None,
    ) -> None:
        table = self.query_one(selector, DataTable)
        prev_key: str | None = None
        if table.row_count > 0:
            try:
                coord = table.cursor_coordinate
                if 0 <= coord.row < table.row_count:
                    rk = table.coordinate_to_cell_key(coord).row_key
                    if rk is not None and rk.value is not None:
                        prev_key = str(rk.value)
            except Exception:
                prev_key = None

        col_tuple = tuple(columns)
        if self._table_columns.get(selector) != col_tuple or len(table.columns) != len(col_tuple):
            table.clear(columns=True)
            table.add_columns(*col_tuple)
            self._table_columns[selector] = col_tuple
        else:
            table.clear()

        seen_keys: set[str] = set()
        added_keys: list[str] = []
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
                added_keys.append(key)
            cells = [cell if isinstance(cell, Text) else str(cell) for cell in row]
            table.add_row(*cells, key=key)

        if prev_key is not None and prev_key in added_keys:
            table.move_cursor(row=added_keys.index(prev_key), animate=False)

    def _render_events_banner(self, assessment_id: str, cursor_seq: int) -> None:
        dot = PULSE_FRAMES[self._pulse_index % len(PULSE_FRAMES)]
        if self._stream_state == "live":
            stream_badge = f"[bold {COLOR_SUCCESS}]{dot} CONNECTED[/]"
        elif self._stream_state == "connecting":
            stream_badge = f"[bold {COLOR_WARNING}]… CONNECTING[/]"
        elif self._stream_state == "error":
            stream_badge = f"[bold {COLOR_DANGER}]▲ UNAVAILABLE[/]"
        else:
            stream_badge = f"[{TEXT_MUTED}]○ DISCONNECTED[/]"
        total = len(self._events_order)
        self.query_one("#events-banner", Static).update(
            f"[bold {ACCENT_CYAN}]ORDERED EVENTS[/]   {stream_badge}\n"
            f"[{TEXT_SECONDARY}]{escape(assessment_id)} · "
            f"loaded {total} event(s) · cursor seq {cursor_seq}[/]"
        )

    def _event_matches_filters(self, message: OutboxMessage, payload_str: str) -> bool:
        if self._event_category != "ALL" and self._event_category not in message.event_type.upper():
            return False
        needle = self._event_filter
        return not (
            needle
            and needle not in message.event_type.lower()
            and needle not in payload_str.lower()
        )

    def _event_payload_str(self, message: OutboxMessage) -> str:
        cached = self._events_payload_cache.get(message.event_id)
        if cached is None:
            cached = json.dumps(message.payload, sort_keys=True)
            self._events_payload_cache[message.event_id] = cached
        return cached

    def _render_events_table(self) -> None:
        shown_messages: list[OutboxMessage] = []
        rows: list[tuple[Text, ...]] = []
        for message in self._events_order:
            payload_str = self._event_payload_str(message)
            if not self._event_matches_filters(message, payload_str):
                continue
            rows.append(
                (
                    Text(str(message.seq), style=ACCENT_CYAN),
                    event_type_text(message.event_type),
                    Text(message.assessment_id, style=TEXT_MUTED),
                    Text(payload_str[:120], style=TEXT_SECONDARY),
                    Text(short_timestamp(message.created_at.isoformat()), style=TEXT_MUTED),
                )
            )
            shown_messages.append(message)
        self._fill_table(
            "#events-table",
            ("Seq", "Type", "Assessment", "Payload", "Created"),
            rows,
            keys=[message.event_id for message in shown_messages],
        )
        note = self.query_one("#events-note", Static)
        filter_active = bool(self._event_filter) or self._event_category != "ALL"
        if filter_active:
            note.update(
                f"[{TEXT_SECONDARY}]Showing {len(shown_messages)} of {len(self._events_order)} "
                f"event(s) (category={markup(self._event_category)}"
                + (f", query={markup(self._event_filter)}" if self._event_filter else "")
                + ") · press Enter to inspect.[/]"
            )
        elif not self._events_order:
            note.update(
                f"[{TEXT_MUTED}]No events recorded yet for this assessment. "
                f"Live stream updates appear automatically when connected.[/]"
            )
        else:
            note.update(
                f"[{TEXT_MUTED}]Press Enter on any event row to inspect the full outbox payload · "
                f"press [bold {ACCENT_CYAN}]/[/] to filter.[/]"
            )
        self._render_event_inspector(shown_messages[0] if shown_messages else None)

    def _render_event_inspector(self, message: OutboxMessage | None) -> None:
        head = self.query_one("#event-inspector-head", Static)
        body = self.query_one("#event-inspector-json", Static)
        if message is None:
            head.update(f"[{TEXT_MUTED}]No event selected.[/]")
            body.update("")
            return
        head.update(
            f"[bold {ACCENT_CYAN}]{markup(message.event_type)}[/]  "
            f"[{TEXT_MUTED}]·[/]  seq={message.seq}  "
            f"[{TEXT_MUTED}]·[/]  {markup(message.event_id)}  "
            f"[{TEXT_MUTED}]·[/]  {markup(message.assessment_id)}  "
            f"[{TEXT_MUTED}]·[/]  {markup(short_timestamp(message.created_at.isoformat()))}"
        )
        body.update(format_json_preview(message.payload))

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
        payload_str = self._event_payload_str(message)
        if self._event_matches_filters(message, payload_str):
            table = self.query_one("#events-table", DataTable)
            if self._table_columns.get("#events-table") != (
                "Seq",
                "Type",
                "Assessment",
                "Payload",
                "Created",
            ):
                table.clear(columns=True)
                table.add_columns("Seq", "Type", "Assessment", "Payload", "Created")
                self._table_columns["#events-table"] = (
                    "Seq",
                    "Type",
                    "Assessment",
                    "Payload",
                    "Created",
                )
            table.add_row(
                Text(str(message.seq), style=ACCENT_CYAN),
                event_type_text(message.event_type),
                Text(message.assessment_id, style=TEXT_MUTED),
                Text(payload_str[:120], style=TEXT_SECONDARY),
                Text(short_timestamp(message.created_at.isoformat()), style=TEXT_MUTED),
                key=message.event_id,
            )
        if self._selected_id is not None:
            self._render_events_banner(self._selected_id, self._last_seq)

    def _fetch_audit_pair(self) -> tuple[Any, AuditEventListResponse] | KairosClientError:
        try:
            verified = self._client.verify_audit()
            events = self._client.list_audit()
            return verified, events.model_copy(update={"chain_valid": verified.valid})
        except KairosClientError as exc:
            return exc

    def _apply_audit_pair(
        self, pair: tuple[Any, AuditEventListResponse] | KairosClientError
    ) -> AuditEventListResponse | None:
        banner = self.query_one("#audit-banner", Static)
        note = self.query_one("#audit-note", Static)
        if isinstance(pair, KairosClientError):
            self._audit_by_id.clear()
            self._last_audit_response = None
            self._audit_last_verified = None
            self._audit_last_reason = str(pair)
            self._render_audit_card()
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ AUDIT UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(pair))}[/]"
            )
            self._fill_table(
                "#audit-table",
                ("Event ID", "Type", "Action", "Decision", "Actor", "Assessment", "Time"),
                [],
            )
            self._render_audit_inspector(None)
            note.update(
                f"[{COLOR_DANGER}]Audit verification unavailable — never treated as verified.[/]"
            )
            self._refresh_gateway(audit_error=pair)
            return None

        result, events = pair
        self._last_audit_response = events
        self._audit_by_id = {event.event_id: event for event in events.items}
        self._audit_last_verified = bool(result.valid)
        self._audit_last_reason = result.reason
        self._render_audit_card()

        banner.set_class(not result.valid, "-error")
        banner.set_class(result.valid, "-ok")
        if result.valid:
            status_badge_str = f"[bold {COLOR_SUCCESS}]✓ CHAIN VERIFIED[/]"
        else:
            broken = (
                f" · broken at {escape(result.broken_event_id)}" if result.broken_event_id else ""
            )
            status_badge_str = f"[bold {COLOR_DANGER}]▲ CHAIN BROKEN{broken}[/]"
        banner.update(
            f"[bold {ACCENT_CYAN}]AUDIT HASH CHAIN[/]   {status_badge_str}\n"
            f"[{TEXT_SECONDARY}]{result.verified_events}/{result.total_events} events verified[/]"
        )
        rows = [
            (
                Text(event.event_id, style=ACCENT_CYAN),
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
            ("Event ID", "Type", "Action", "Decision", "Actor", "Assessment", "Time"),
            rows or [("—", "—", "no audit events", "—", "—", "—", "—")],
            keys=[event.event_id for event in events.items] if events.items else None,
        )
        self._render_audit_inspector(events.items[0] if events.items else None)
        if events.total > len(events.items):
            note.update(
                f"[bold {COLOR_WARNING}]⚠ Audit window truncated: loaded {len(events.items)} of "
                f"{events.total} events.[/]"
            )
        else:
            note.update(
                f"[{TEXT_MUTED}]Press Enter on any row to inspect the full hash-chained "
                f"audit record · rows served from session cache.[/]"
            )
        self._refresh_gateway(audit_response=events)
        return events

    def _refresh_audit(self) -> AuditEventListResponse | None:
        self._gateway_dirty = True
        return self._apply_audit_pair(self._fetch_audit_pair())

    def _refresh_gateway(
        self,
        *,
        audit_response: AuditEventListResponse | None = None,
        audit_error: KairosClientError | None = None,
    ) -> None:
        """Render tool-gateway and tool-run activity from the append-only audit trail."""

        banner = self.query_one("#gateway-banner", Static)
        title = self.query_one("#gateway-title", Static)
        note = self.query_one("#gateway-note", Static)
        footnote = self.query_one("#gateway-footnote", Static)
        if audit_error is not None:
            result = None
            err: KairosClientError | None = audit_error
        elif audit_response is not None:
            result = audit_response
            err = None
        else:
            try:
                result = self._client.list_audit()
                err = None
            except KairosClientError as exc:
                result = None
                err = exc

        if err is not None or result is None:
            self._gateway_by_id.clear()
            self._gateway_dirty = True
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ TOOL GATEWAY ACTIVITY UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(err))}[/]"
            )
            self._fill_table(
                "#gateway-table",
                ("Time", "Signal", "Tool", "Target", "Decision / outcome", "Assessment"),
                [],
            )
            title.update(self._section_heading("Tool gateway activity", 0))
            note.update(
                f"[{COLOR_DANGER}]Failed audit read; gateway activity is unknown, not empty.[/]"
            )
            footnote.update(
                f"[{TEXT_MUTED}]Source: audit trail via Application API · press r to retry[/]"
            )
            return

        self._gateway_dirty = False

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
        banner.set_class(result.chain_valid is False, "-error")
        banner.set_class(result.chain_valid is True, "-ok")
        chain_badge = {
            True: f"   [bold {COLOR_SUCCESS}]✓ AUDIT CHAIN VALID[/]",
            False: f"   [bold {COLOR_DANGER}]▲ AUDIT CHAIN INVALID[/]",
            None: f"   [{TEXT_MUTED}]audit chain not checked[/]",
        }[result.chain_valid]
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

    def _refresh_proxy_traffic(self, *, force: bool = False) -> None:
        """Load proxy traffic with server-side filters into the dual-pane proxy tab."""
        decision = (
            self._proxy_filter_decision
            if self._proxy_filter_decision in {"ALLOW", "DENY"}
            else None
        )
        assessment_id = self._selected_id if self._proxy_scope_selected else None
        search = self._proxy_filter_query or None
        query_key = (search or "", decision or "ALL", assessment_id)
        if not force and query_key == self._proxy_last_query_key:
            return
        try:
            result = self._client.list_proxy_traffic(
                limit=100,
                offset=0,
                assessment_id=assessment_id,
                decision=decision,
                search=search,
            )
        except KairosClientError as exc:
            self._proxy_items = []
            self._proxy_total = 0
            self.query_one("#proxy-note", Static).update(f"[{COLOR_DANGER}]▲ {escape(str(exc))}[/]")
            self.query_one("#proxy-banner", Static).update(
                f"[bold {COLOR_DANGER}]▲ PROXY TRAFFIC UNAVAILABLE[/]"
            )
            self.query_one("#proxy-table", DataTable).clear(columns=True)
            self._render_proxy_inspector(None)
            return

        self._proxy_last_query_key = query_key
        self._proxy_dirty = False
        self._proxy_items = list(reversed(result.items))
        self._proxy_total = result.total
        self._fill_table(
            "#proxy-table",
            ("Time", "Method", "URL", "Status", "Assessment", "Decision", "Error"),
            [
                (
                    Text(short_timestamp(entry.created_at.isoformat()), style=TEXT_SECONDARY),
                    Text(entry.method, style=ACCENT_CYAN),
                    Text(entry.url, style=TEXT_PRIMARY, no_wrap=False),
                    Text(str(entry.status_code or "—"), style=TEXT_SECONDARY),
                    Text(entry.assessment_id[:16], style=TEXT_MUTED),
                    Text(
                        entry.decision.value,
                        style=COLOR_SUCCESS if entry.decision == Decision.ALLOW else COLOR_DANGER,
                    ),
                    Text(
                        entry.error_code or "—",
                        style=COLOR_DANGER if entry.error_code else TEXT_MUTED,
                    ),
                )
                for entry in self._proxy_items
            ],
            keys=[entry.exchange_id for entry in self._proxy_items],
        )
        filter_desc = f"decision={markup(decision or 'ALL')}"
        if search:
            filter_desc += f", search={markup(search)}"
        if assessment_id:
            filter_desc += f", asmt={markup(assessment_id)}"
        self.query_one("#proxy-banner", Static).update(
            f"[bold {ACCENT_TEAL}]PROXY TRAFFIC[/] · showing {len(self._proxy_items)} of "
            f"{result.total} exchange(s) ({filter_desc})"
        )
        if not self._proxy_items:
            self.query_one("#proxy-note", Static).update(
                f"[{TEXT_MUTED}]No proxy exchanges match the active server-side filters.[/]"
            )
        else:
            self.query_one("#proxy-note", Static).update(
                f"[{TEXT_MUTED}]Enter opens full redacted detail · raw proxy logs are NOT "
                f"integrity-verified · [bold {ACCENT_TEAL}]/[/] search · "
                f"[bold {ACCENT_TEAL}]r[/] refresh[/]"
            )
        self._render_proxy_inspector(self._proxy_items[0] if self._proxy_items else None)
        if self._available:
            self._render_dashboard()

    def _render_proxy_inspector(self, exchange: ProxyExchange | None) -> None:
        head = self.query_one("#proxy-inspector-head", Static)
        meta = self.query_one("#proxy-inspector-meta", Static)
        req_widget = self.query_one("#proxy-inspector-req", Static)
        res_widget = self.query_one("#proxy-inspector-res", Static)
        if exchange is None:
            head.update(
                f"[{TEXT_MUTED}]No proxy exchange selected. Raw proxy traffic is not "
                f"integrity-verified.[/]"
            )
            meta.update("")
            req_widget.update("")
            res_widget.update("")
            return

        head.update(
            f"[bold {ACCENT_CYAN}]{markup(exchange.method)} {markup(exchange.url)}[/]  "
            f"{status_badge(exchange.decision.value)}"
        )
        meta.update(
            "\n".join(
                [
                    kv("Exchange", exchange.exchange_id, 12),
                    kv("Assessment", exchange.assessment_id, 12),
                    kv("Status", exchange.status_code or "—", 12)
                    + "   "
                    + kv(
                        "Latency",
                        f"{exchange.response_time_ms}ms"
                        if exchange.response_time_ms is not None
                        else "—",
                        9,
                    ),
                    kv("Error", exchange.error_code or "—", 12),
                    kv("Resolved IP", ", ".join(exchange.resolved_ips) or "—", 12),
                    f"[{COLOR_WARNING}]Raw proxy log · NOT integrity-verified · "
                    f"credentials redacted client-side[/]",
                ]
            )
        )
        req_headers = redact_headers(exchange.request_headers) if exchange.request_headers else {}
        req_body, req_trunc = decode_safe_body_preview(exchange.request_body_b64, max_chars=1200)
        req_parts = [f"[bold {ACCENT_INDIGO}]REQUEST (redacted)[/]"]
        if req_headers:
            req_parts.append(format_json_preview(req_headers))
        if req_body:
            req_parts.append(markup(req_body))
            if req_trunc:
                req_parts.append(f"[{COLOR_WARNING}]… truncated at 1200 chars[/]")
        if not req_headers and not req_body:
            req_parts.append(f"[{TEXT_MUTED}](no request headers/body captured)[/]")
        req_widget.update("\n".join(req_parts))

        res_headers = redact_headers(exchange.response_headers) if exchange.response_headers else {}
        res_body, res_trunc = decode_safe_body_preview(exchange.response_body_b64, max_chars=1200)
        res_parts = [f"[bold {ACCENT_TEAL}]RESPONSE (redacted)[/]"]
        if res_headers:
            res_parts.append(format_json_preview(res_headers))
        if res_body:
            res_parts.append(markup(res_body))
            if res_trunc:
                res_parts.append(f"[{COLOR_WARNING}]… truncated at 1200 chars[/]")
        if not res_headers and not res_body:
            res_parts.append(f"[{TEXT_MUTED}](no response headers/body captured)[/]")
        res_widget.update("\n".join(res_parts))

    def _refresh_reports(self, assessment_id: str) -> None:
        banner = self.query_one("#reports-banner", Static)
        try:
            findings = self._client.list_findings(assessment_id)
            reports = self._client.list_reports(assessment_id)
        except KairosClientError as exc:
            self._findings_list = []
            self._reports_list = []
            banner.set_class(True, "-error")
            banner.set_class(False, "-ok")
            banner.update(
                f"[bold {COLOR_DANGER}]▲ REPORTS UNAVAILABLE[/]\n"
                f"[{TEXT_SECONDARY}]{escape(str(exc))}[/]\n"
                f"[{TEXT_MUTED}]Failed reads are never shown as an empty, clean report.[/]"
            )
            self._render_findings_table()
            self._render_report_inspector(None)
            return
        self._findings_list = list(findings.items)
        self._reports_list = list(reports.items)
        banner.set_class(False, "-error")
        banner.set_class(True, "-ok")
        banner.update(
            f"[bold {ACCENT_CYAN}]FINDINGS, REPORTS & REPLAY[/]\n"
            f"[{TEXT_SECONDARY}]{escape(assessment_id)} · "
            f"{len(findings.items)} finding(s) · {len(reports.items)} artifact(s)[/]"
        )
        self._render_findings_table()
        self.query_one("#reports-artifacts-title", Static).update(
            self._section_heading("Report artifacts", len(reports.items))
        )
        self._fill_table(
            "#reports-table",
            ("Report", "Format", "Version", "Assessment", "Created", "SHA-256"),
            [
                (
                    Text(artifact.report_id, style=ACCENT_CYAN),
                    Text(artifact.format.value, style=ACCENT_INDIGO),
                    Text(f"v{artifact.version}", style=TEXT_PRIMARY),
                    Text(artifact.assessment_id, style=TEXT_MUTED),
                    Text(short_timestamp(artifact.created_at.isoformat()), style=TEXT_MUTED),
                    Text(artifact.sha256[:16], style=TEXT_MUTED),
                )
                for artifact in reports.items
            ],
            keys=[artifact.report_id for artifact in reports.items],
        )
        self._render_report_inspector(reports.items[0] if reports.items else None)
        self.query_one("#reports-note", Static).update(
            f"[{TEXT_MUTED}]Enter on a finding opens its replay · "
            f"Enter on an artifact previews the stored bytes · "
            f"incomplete assessments always render with their limitations.[/]"
        )
        if self._available:
            self._render_dashboard()

    def _render_findings_table(self) -> None:
        needle = self._findings_filter_query
        sev_filter = self._findings_filter_severity
        filtered: list[Finding] = []
        for finding in self._findings_list:
            if sev_filter != "ALL" and finding.severity.rating.value.upper() != sev_filter:
                continue
            if needle:
                haystack = " ".join(
                    (
                        finding.finding_id,
                        finding.title,
                        finding.classification.cwe,
                        finding.classification.owasp_category,
                        finding.affected.url,
                    )
                ).lower()
                if needle not in haystack:
                    continue
            filtered.append(finding)

        total = len(self._findings_list)
        filter_active = bool(needle) or sev_filter != "ALL"
        title_str = (
            f"{self._section_heading('Findings', len(filtered))}  "
            f"[{TEXT_MUTED}]of {total} · severity {markup(sev_filter)}[/]"
            if filter_active
            else self._section_heading("Findings", total)
        )
        self.query_one("#reports-findings-title", Static).update(title_str)
        self._fill_table(
            "#reports-findings-table",
            ("Finding", "Severity", "Confidence", "Verification", "CWE", "Evd", "Title"),
            [
                (
                    Text(finding.finding_id, style=ACCENT_CYAN),
                    state_text(finding.severity.rating.value),
                    state_text(finding.confidence.status.value),
                    Text(
                        "● VERIFIED" if finding.proof.verified else "◆ UNVERIFIED",
                        style=(
                            f"bold {COLOR_SUCCESS}"
                            if finding.proof.verified
                            else f"bold {COLOR_WARNING}"
                        ),
                    ),
                    Text(finding.classification.cwe, style=TEXT_SECONDARY),
                    Text(str(len(finding.proof.evidence_refs)), style=ACCENT_TEAL),
                    Text(finding.title, style=TEXT_PRIMARY),
                )
                for finding in filtered
            ],
            keys=[finding.finding_id for finding in filtered],
        )
        self._render_finding_inspector(filtered[0] if filtered else None)

    def _render_finding_inspector(self, finding: Finding | None) -> None:
        head = self.query_one("#finding-inspector-head", Static)
        left = self.query_one("#finding-inspector-left", Static)
        right = self.query_one("#finding-inspector-right", Static)
        body = self.query_one("#finding-inspector-body", Static)
        if finding is None:
            head.update(
                f"[{TEXT_MUTED}]No findings match the active filter for this assessment.[/]"
            )
            left.update("")
            right.update("")
            body.update("")
            return
        ver_label = "VERIFIED" if finding.proof.verified else "UNVERIFIED"
        head.update(
            f"[bold {TEXT_PRIMARY}]{markup(finding.title)}[/]   "
            f"{sev_badge(finding.severity.rating.value)}   "
            f"{status_badge(ver_label)}"
        )
        cvss = (
            f"{finding.severity.cvss_version} {finding.severity.score}"
            if finding.severity.score is not None
            else "—"
        )
        conf_score = (
            f"{finding.confidence.score:.0f}%" if finding.confidence.score is not None else "—"
        )
        left.update(
            "\n".join(
                [
                    kv("Finding ID", finding.finding_id, 13),
                    kv("Assessment", finding.assessment_id, 13),
                    kv("Confidence", f"{finding.confidence.status.value} ({conf_score})", 13),
                    kv("Proof gate", "verified" if finding.proof.verified else "unverified", 13),
                ]
            )
        )
        right.update(
            "\n".join(
                [
                    kv("CWE", finding.classification.cwe, 13),
                    kv("OWASP", finding.classification.owasp_category, 13),
                    kv("CVSS", cvss, 13),
                    kv("Target", f"{finding.affected.method} {finding.affected.url}", 13),
                ]
            )
        )
        refs = ", ".join(finding.proof.evidence_refs) if finding.proof.evidence_refs else "none"
        body.update(
            "\n\n".join(
                [
                    block_markup("SEVERITY RATIONALE", finding.severity.rationale),
                    block_markup("EVIDENCE REFERENCES", refs),
                    block_markup("REMEDIATION", finding.remediation.summary),
                ]
            )
        )

    def _render_report_inspector(self, artifact: ReportArtifact | None) -> None:
        head = self.query_one("#report-inspector-head", Static)
        meta = self.query_one("#report-inspector-meta", Static)
        if artifact is None:
            head.update(
                f"[{TEXT_MUTED}]No report artifacts generated yet. "
                f"Use the buttons below to generate JSON, Markdown, HTML, PDF, or SARIF.[/]"
            )
            meta.update("")
            return
        head.update(
            workspace_header_markup(
                artifact.report_id,
                f"{artifact.format.value} v{artifact.version}",
                artifact.assessment_id,
            )
        )
        meta.update(
            "\n".join(
                [
                    kv("Report ID", artifact.report_id, 14)
                    + "   "
                    + kv("Format", artifact.format.value, 10),
                    kv("Assessment", artifact.assessment_id, 14)
                    + "   "
                    + kv("Version", f"v{artifact.version}", 10),
                    kv("Created", short_timestamp(artifact.created_at.isoformat()), 14),
                    kv("SHA-256", artifact.sha256, 14),
                    kv("Object ref", artifact.object_ref, 14),
                    f"[{TEXT_MUTED}]Completeness is evaluated at preview/replay time; "
                    f"press Enter to inspect stored bytes and verify integrity.[/]",
                ]
            )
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
        self._render_event_inspector(message)
        self._open_detail(
            f"Outbox event {message.event_id}",
            _contract_fields(message),
            subtitle=f"ordered outbox stream · seq {message.seq}",
        )

    @on(DataTable.RowHighlighted, "#events-table")
    def _on_event_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        try:
            self._render_event_inspector(self._events_by_id.get(str(event.row_key.value)))
        except NoMatches:
            return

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
