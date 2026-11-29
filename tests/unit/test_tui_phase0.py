"""Tests for the read-only Phase 0 TUI console."""

from __future__ import annotations

from pathlib import Path

from textual.widgets import DataTable, Markdown, TabbedContent
from tui.app import TAB_IDS, KairosApp
from tui.phase0 import find_repo_root, load_phase0_report, parse_markdown_tables

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_markdown_tables_keep_their_section() -> None:
    markdown = """\
## Tracks

| Track | State |
|---|---|
| A · Things | **Done** |
| B · Other | Stub |

## Notes

No table here.
"""
    tables = parse_markdown_tables(markdown)
    assert len(tables) == 1
    table = tables[0]
    assert table.section == "Tracks"
    assert table.headers == ("Track", "State")
    assert table.rows == (("A · Things", "Done"), ("B · Other", "Stub"))
    assert table.cell(table.rows[1], "State") == "Stub"
    assert table.cell(table.rows[0], "missing") == ""


def test_report_reads_real_phase0_artifacts() -> None:
    report = load_phase0_report(REPO_ROOT)

    assert report.root == REPO_ROOT
    assert find_repo_root(REPO_ROOT / "apps") == REPO_ROOT
    assert report.schema_version == "1.0"
    assert len(report.models) >= 17
    assert len(report.schemas) >= 18
    assert len(report.enums) >= 19
    assert len(report.adrs) == 9
    assert report.adrs[0].number == "001"
    assert report.adrs[-1].status == "Accepted"
    assert report.golden_fixtures > 0
    assert "Phase 0" in report.status_markdown


def test_status_tables_supply_the_dashboard() -> None:
    report = load_phase0_report(REPO_ROOT)

    tracks = report.table_for(header="Phase 0 track")
    criteria = report.table_for(section="exit criteria", header="Status")
    assert tracks is not None
    assert criteria is not None
    assert tracks.headers == ("Phase 0 track", "State", "Where")
    assert criteria.headers[0] == "#"
    assert len(criteria.rows) >= 8


async def test_app_mounts_every_screen_with_populated_tables() -> None:
    app = KairosApp(root=REPO_ROOT)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        tabs = app.query_one("#tabs", TabbedContent)

        assert tabs.active == "dashboard"
        assert app.query_one("#contracts-table", DataTable).row_count > 0
        assert app.query_one("#adr-table", DataTable).row_count == len(
            load_phase0_report(REPO_ROOT).adrs
        )
        assert app.query_one("#lab-table", DataTable).row_count == 5
        assert app.query_one("#status-markdown", Markdown).source

        for key, tab_id in zip("123456", TAB_IDS, strict=True):
            await pilot.press(key)
            await pilot.pause()
            assert tabs.active == tab_id
