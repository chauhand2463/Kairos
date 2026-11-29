"""Kairos Phase 0 console — a read-only Textual client for local artifacts."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Markdown,
    Static,
    TabbedContent,
    TabPane,
)

from tui.phase0 import Adr, Phase0Error, Phase0Report, load_phase0_report, model_docstring

TAB_IDS = ("dashboard", "contracts", "status", "adrs", "labs", "help")

HELP_MARKDOWN = """\
# Kairos Phase 0 Console

This console renders **what is actually in the repository**. It has no live
assessment data, because Phase 0 has no agents, workers or workflow engine yet.
Anything that looked like progress here would be fabricated.

## Keys

| Key | Action |
|---|---|
| `1` … `6` | Jump to a screen |
| `Tab` / `Shift+Tab` | Move focus |
| `↑` / `↓` | Select a table row |
| `r` | Re-read `STATUS.md`, contracts and ADRs |
| `?` | Open this help |
| `q` | Quit |

## What each screen reads

| Screen | Source |
|---|---|
| Dashboard | Phase tables parsed from `STATUS.md` |
| Contracts | `contracts.registry`, Pydantic JSON Schemas |
| Status | `STATUS.md`, rendered as Markdown |
| ADRs | `docs/adr/*.md` |
| Labs | Canonical `lab-net` endpoints from ADR 009 |

## Boundary

- **No sockets.** This app imports no worker and opens no connection.
- **No target traffic.** Lab rows are documentation, not a reachability probe.
- **No secrets.** Only obvious lab defaults exist elsewhere; none are shown here.
- **No fabricated state.** Phase 1 live screens must be fed by the Application
  API with an event cursor (`since_seq`), never by this console.

## Invariants on display

1. No target without a recorded, unexpired authorization.
2. Agents propose; they never execute or confirm.
3. `Confirmed` requires stored, hashed, Validator-checked evidence.
4. Incomplete runs are never rendered as clean.
5. Workers are network-isolated behind the scope-aware egress proxy.
6. Credentials are references (`secret://…`), never values.
"""


def _status(value: str) -> Text:
    normalized = value.strip().lower()
    if normalized.startswith("met"):
        return Text(value, style="bold #3fb950")
    if normalized.startswith("partial"):
        return Text(value, style="bold #d29922")
    if normalized.startswith(("not", "stub", "fail")):
        return Text(value, style="bold #f85149")
    if normalized.startswith(("done", "healthy", "pass")):
        return Text(value, style="bold #3fb950")
    return Text(value, style="#8b949e")


def _stat(value: str, label: str) -> Text:
    return Text.from_markup(f"[bold #58a6ff]{value}[/]\n[#8b949e]{label}[/]")


def _truncate(value: str, limit: int) -> str:
    """Keep dashboard rows on one line; full text lives on the detail screens."""

    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


class KairosApp(App[None]):
    """The Phase 0 console.

    Construction performs only local, bounded file reads (contracts, ADRs and
    one Markdown file), so the first frame never waits on I/O inside a screen
    handler and the app can be exercised headlessly in tests.
    """

    CSS_PATH = "app.tcss"
    TITLE = "KAIROS"
    SUB_TITLE = "Phase 0 · Architecture & Contracts"

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("1", "show_tab('dashboard')", "Dashboard", show=True),
        Binding("2", "show_tab('contracts')", "Contracts", show=True),
        Binding("3", "show_tab('status')", "Status", show=True),
        Binding("4", "show_tab('adrs')", "ADRs", show=True),
        Binding("5", "show_tab('labs')", "Labs", show=True),
        Binding("6", "show_tab('help')", "Help", show=False),
        Binding("question_mark", "show_tab('help')", "Help", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(self, root: Path | str | None = None) -> None:
        super().__init__()
        self._root = Path(root) if root is not None else None
        self._report: Phase0Report | None = None
        self._load_error: str | None = None
        self._adrs: dict[str, Adr] = {}
        try:
            self._report = load_phase0_report(self._root)
        except Phase0Error as exc:  # pragma: no cover - exercised by the CLI
            self._load_error = str(exc)

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with TabbedContent(initial="dashboard", id="tabs"):
            with TabPane("1 · Dashboard", id="dashboard"), VerticalScroll(id="dashboard-scroll"):
                yield Static(id="phase-banner", classes="banner")
                with Horizontal(id="stat-row"):
                    yield Static(_stat("—", "contract models"), id="stat-models", classes="stat")
                    yield Static(_stat("—", "JSON schemas"), id="stat-schemas", classes="stat")
                    yield Static(_stat("—", "enums"), id="stat-enums", classes="stat")
                    yield Static(_stat("—", "ADRs"), id="stat-adrs", classes="stat")
                    yield Static(_stat("—", "golden fixtures"), id="stat-fixtures", classes="stat")
                    yield Static(_stat("—", "lab benchmarks"), id="stat-labs", classes="stat")
                yield Static("Phase 0 tracks", classes="section-title")
                yield DataTable(id="tracks-table", classes="status-table")
                yield Static("Exit criteria", classes="section-title")
                yield DataTable(id="criteria-table", classes="status-table")
                yield Static(id="dashboard-note", classes="footnote")

            with TabPane("2 · Contracts", id="contracts"):
                yield Static(id="contracts-summary", classes="banner")
                with Horizontal(id="contracts-body"):
                    with Vertical(id="contracts-list", classes="panel"):
                        yield Static("Exported contracts", classes="panel-title")
                        yield DataTable(id="contracts-table")
                    with VerticalScroll(id="contract-detail", classes="panel"):
                        yield Markdown(id="contract-detail-body")

            with TabPane("3 · Status", id="status"):
                yield Markdown(id="status-markdown")

            with TabPane("4 · ADRs", id="adrs"):
                yield Static(id="adr-summary", classes="banner")
                with Horizontal(id="adr-body"):
                    with Vertical(id="adr-list", classes="panel"):
                        yield Static("Architecture decisions", classes="panel-title")
                        yield DataTable(id="adr-table")
                    with VerticalScroll(id="adr-detail", classes="panel"):
                        yield Markdown(id="adr-body-md")

            with TabPane("5 · Labs", id="labs"):
                yield Static(id="lab-summary", classes="banner")
                yield DataTable(id="lab-table", classes="lab-table")
                yield Static(id="lab-note", classes="footnote")

            with TabPane("6 · Help", id="help"):
                yield Markdown(HELP_MARKDOWN, id="help-markdown")
        yield Footer()

    def on_mount(self) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        tabs.active = "dashboard"
        if self._report is None:
            self.query_one("#phase-banner", Static).update(
                f"[bold #f85149]Cannot load Phase 0 artifacts[/]\n[#8b949e]{self._load_error}[/]"
            )
            self.notify(self._load_error or "Phase 0 artifacts unavailable", severity="error")
            return
        self._populate()

    # ------------------------------------------------------------------ actions
    def action_show_tab(self, tab_id: str) -> None:
        if tab_id in TAB_IDS:
            self.query_one("#tabs", TabbedContent).active = tab_id

    def action_refresh(self) -> None:
        try:
            self._report = load_phase0_report(self._root)
        except Phase0Error as exc:
            self.notify(str(exc), severity="error")
            return
        self._populate()
        self.notify("Re-read STATUS.md, contracts and ADRs", timeout=2)

    # ------------------------------------------------------------------ populate
    def _populate(self) -> None:
        report = self._report
        if report is None:
            return

        banner = (
            "[bold #58a6ff]PHASE 0 · ARCHITECTURE & CONTRACTS[/]\n"
            "[#8b949e]Read-only artifact console · no network · no target traffic[/]\n"
            "[#3fb950]●[/] [dim]source: STATUS.md · contracts/ · docs/adr/[/]"
        )
        self.query_one("#phase-banner", Static).update(banner)

        self.query_one("#stat-models", Static).update(
            _stat(str(len(report.models)), "contract models")
        )
        self.query_one("#stat-schemas", Static).update(
            _stat(str(len(report.schemas)), "JSON schemas")
        )
        self.query_one("#stat-enums", Static).update(_stat(str(len(report.enums)), "enums"))
        self.query_one("#stat-adrs", Static).update(_stat(str(len(report.adrs)), "ADRs"))
        self.query_one("#stat-fixtures", Static).update(
            _stat(str(report.golden_fixtures), "golden fixtures")
        )
        self.query_one("#stat-labs", Static).update(_stat("3", "lab benchmarks"))

        self._populate_tracks(report)
        self._populate_criteria(report)
        self._populate_contracts(report)
        self._populate_adrs(report)
        self._populate_labs(report)

        self.query_one("#status-markdown", Markdown).update(
            report.status_markdown
            or "# STATUS.md is missing\n\nThis repository should contain exactly one status file."
        )
        self.query_one("#dashboard-note", Static).update(
            "[#8b949e]Parsed live from the repository. "
            "Use [bold]r[/bold] to re-read; open [bold]3 · Status[/bold] for the full document.[/]"
        )

    def _populate_tracks(self, report: Phase0Report) -> None:
        table = self.query_one("#tracks-table", DataTable)
        table.clear(columns=True)
        track = report.table_for(section="phase 0 track", header="State") or report.table_for(
            header="State"
        )
        if track is None:
            table.add_columns("Status")
            table.add_row("STATUS.md is missing its Phase 0 track table")
            return
        table.add_columns(*track.headers)
        for row in track.rows:
            styled = [
                _status(track.cell(row, header))
                if header.lower() == "state"
                else _truncate(cell, 58 if header.lower() == "where" else 80)
                for header, cell in zip(track.headers, row, strict=True)
            ]
            table.add_row(*styled)

    def _populate_criteria(self, report: Phase0Report) -> None:
        table = self.query_one("#criteria-table", DataTable)
        table.clear(columns=True)
        criteria = report.table_for(section="exit criteria", header="Status")
        if criteria is None:
            table.add_columns("Status")
            table.add_row("STATUS.md is missing its exit-criteria table")
            return
        table.add_columns(*criteria.headers)
        for row in criteria.rows:
            styled: list[Any] = []
            for header, cell in zip(criteria.headers, row, strict=True):
                if header.lower() == "status":
                    styled.append(_status(_truncate(cell, 58)))
                elif header.lower() == "criterion":
                    styled.append(Text(_truncate(cell, 62), style="#e6edf3"))
                else:
                    styled.append(cell)
            table.add_row(*styled)

    def _populate_contracts(self, report: Phase0Report) -> None:
        summary = self.query_one("#contracts-summary", Static)
        summary.update(
            "[bold #58a6ff]FROZEN CONTRACT SURFACE[/]\n"
            f"[#8b949e]{len(report.models)} exported models · {len(report.schemas)} schemas · "
            f"{len(report.enums)} enums · schema v{report.schema_version} · "
            'extra="forbid", frozen, versioned[/]'
        )

        table = self.query_one("#contracts-table", DataTable)
        table.clear(columns=True)
        table.add_columns("Model", "Fields", "Required", "Schema")
        for name in report.models:
            table.add_row(
                name,
                str(len(report.models[name])),
                str(len(report.required[name])),
                _stem(name),
                key=name,
            )
        table.add_row(
            "Enums",
            str(len(report.enums)),
            "—",
            "enums",
            key="__enums__",
        )
        table.move_cursor(row=0)
        self._show_contract(next(iter(report.models)))

    def _show_contract(self, name: str) -> None:
        report = self._report
        if report is None:
            return
        detail = self.query_one("#contract-detail-body", Markdown)
        if name == "__enums__":
            lines = [
                "# Enums",
                "",
                f"{len(report.enums)} closed enums, schema v{report.schema_version}.",
                "",
            ]
            for enum_name, values in report.enums.items():
                rendered = ", ".join(f"`{value}`" for value in values)
                lines.append(f"- **{enum_name}** — {rendered}")
            detail.update("\n".join(lines))
            return

        fields = report.models.get(name, ())
        required = set(report.required.get(name, ()))
        stem = _stem(name)
        version = report.schemas.get(stem, {}).get("x-schema-version", "?")
        lines = [
            f"# {name}",
            "",
            model_docstring(name),
            "",
            f"**Schema file:** `contracts/schemas/{stem}.json`  ",
            f"**Schema version:** `{version}`  ",
            f"**Fields:** {len(fields)} · **Required:** {len(required)}",
            "",
            "## Fields",
            "",
        ]
        for field_name in fields:
            marker = "required" if field_name in required else "optional"
            lines.append(f"- `{field_name}` — {marker}")
        detail.update("\n".join(lines))

    def _populate_adrs(self, report: Phase0Report) -> None:
        self._adrs = {str(adr.path): adr for adr in report.adrs}
        summary = self.query_one("#adr-summary", Static)
        summary.update(
            "[bold #58a6ff]ARCHITECTURE DECISION RECORDS[/]\n"
            f"[#8b949e]{len(report.adrs)} decisions · docs/adr/ · "
            "read directly from checked-in Markdown[/]"
        )
        table = self.query_one("#adr-table", DataTable)
        table.clear(columns=True)
        table.add_columns("#", "Title", "Status", "Date")
        for adr in report.adrs:
            table.add_row(
                adr.number,
                _truncate(adr.title, 48),
                _status(adr.status),
                adr.date,
                key=str(adr.path),
            )
        if report.adrs:
            table.move_cursor(row=0)
            self._show_adr(str(report.adrs[0].path))

    def _show_adr(self, key: str) -> None:
        adr = self._adrs.get(key)
        detail = self.query_one("#adr-body-md", Markdown)
        if adr is None:
            detail.update("# No ADR selected")
            return
        detail.update(adr.body)

    def _populate_labs(self, report: Phase0Report) -> None:
        self.query_one("#lab-summary", Static).update(
            "[bold #58a6ff]BLACK-BOX BENCHMARKS[/]\n"
            "[#8b949e]Canonical internal endpoints from ADR 009 · "
            "lab-net is internal: no host ports, no default route[/]"
        )
        table = self.query_one("#lab-table", DataTable)
        table.clear(columns=True)
        table.add_columns("Target", "Internal URL", "Kind", "Notes")
        for lab in report.labs:
            table.add_row(lab.name, lab.url, lab.kind, lab.notes)
        self.query_one("#lab-note", Static).update(
            "[#8b949e]This screen is documentation, not a health probe. "
            "Workers reach these targets only through the scope-aware egress proxy "
            "and only under an authorized, unexpired engagement.[/]"
        )

    # ------------------------------------------------------------------ events
    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        table_id = event.control.id
        key = event.row_key.value
        if key is None:
            return
        if table_id == "contracts-table":
            self._show_contract(str(key))
        elif table_id == "adr-table":
            self._show_adr(str(key))


def _stem(model_name: str) -> str:
    """Mirror contracts.schema_export.snake_case without importing the script."""

    import re

    first_pass = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", model_name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", first_pass).lower()


def run_app(root: Path | str | None = None) -> None:
    KairosApp(root=root).run()
