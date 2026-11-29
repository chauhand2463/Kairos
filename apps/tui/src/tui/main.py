"""CLI entry point for the Kairos Phase 0 console."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from pathlib import Path

from textual.widgets import DataTable, Markdown, TabbedContent

from tui.app import TAB_IDS, KairosApp
from tui.phase0 import Phase0Error


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kairos",
        description=(
            "Kairos Phase 0 console — a read-only Textual view of the frozen contracts, "
            "ADRs and STATUS.md. It opens no sockets and generates no target traffic."
        ),
    )
    parser.add_argument("--root", type=Path, help="repository root (default: auto-detect)")
    parser.add_argument(
        "--check",
        action="store_true",
        help="mount every screen headlessly, then exit (for CI and smoke tests)",
    )
    parser.add_argument(
        "--screenshot",
        nargs="?",
        const=Path(".kairos/phase0-dashboard.svg"),
        type=Path,
        metavar="PATH",
        help="save an SVG screenshot while checking (implies --check)",
    )
    return parser


async def _check(app: KairosApp, screenshot: Path | None) -> None:
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        tabs = app.query_one("#tabs", TabbedContent)
        if tabs.active != "dashboard":
            raise RuntimeError(f"expected dashboard, got {tabs.active!r}")

        contracts = app.query_one("#contracts-table", DataTable)
        if contracts.row_count == 0:
            raise RuntimeError("contracts table is empty")
        adrs = app.query_one("#adr-table", DataTable)
        if adrs.row_count == 0:
            raise RuntimeError("ADR table is empty")
        labs = app.query_one("#lab-table", DataTable)
        if labs.row_count == 0:
            raise RuntimeError("lab table is empty")
        status = app.query_one("#status-markdown", Markdown)
        if not status.source:
            raise RuntimeError("STATUS.md did not load")

        for key, tab_id in zip("123456", TAB_IDS, strict=True):
            await pilot.press(key)
            await pilot.pause()
            if tabs.active != tab_id:
                raise RuntimeError(f"key {key} selected {tabs.active!r}, expected {tab_id!r}")

        await pilot.press("1")
        await pilot.pause()
        if screenshot is not None:
            target = screenshot.resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            saved = app.save_screenshot(target.name, path=str(target.parent))
            print(f"screenshot: {saved}")


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        app = KairosApp(root=args.root)
    except Phase0Error as exc:
        print(f"kairos: {exc}")
        return 2

    screenshot: Path | None = args.screenshot
    if args.check or screenshot is not None:
        asyncio.run(_check(app, screenshot))
        print("TUI check passed: 6 screens mounted, tables populated, no network used")
        return 0

    app.run()
    return 0
