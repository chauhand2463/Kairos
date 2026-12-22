"""CLI entry point for the API-backed Kairos assessment shell."""

from __future__ import annotations

import argparse
import asyncio
import os
from collections.abc import Sequence
from pathlib import Path

from textual.widgets import DataTable, TabbedContent

from tui.app import TAB_IDS, KairosApp, build_client
from tui.client import FakeKairosClient, KairosClientError


def _parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="kairos",
        description=(
            "Kairos assessment shell — an API-backed Textual client. "
            "It never contacts a target directly."
        ),
    )


def _add_check_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--check",
        action="store_true",
        help="mount every screen headlessly with a fake client, then exit (CI smoke test)",
    )
    parser.add_argument(
        "--screenshot",
        nargs="?",
        const=Path(".kairos/assessments.svg"),
        type=Path,
        metavar="PATH",
        help="save an SVG screenshot while checking (implies --check)",
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    _add_check_args(parser)
    args = parser.parse_args(argv)

    skip_splash = (
        args.check or args.screenshot is not None or os.environ.get("KAIROS_TUI_FAKE") == "1"
    )

    if args.check or args.screenshot is not None:
        client = FakeKairosClient.demo()
        app = KairosApp(client=client, skip_splash=skip_splash)
        asyncio.run(_check(app, args.screenshot))
        print("TUI check passed: 10 screens mounted with the fake client; no network used")
        return 0

    try:
        app = KairosApp(client=build_client(), skip_splash=skip_splash)
    except KairosClientError as exc:
        print(f"kairos: {exc}")
        return 2
    app.run()
    return 0


async def _check(app: KairosApp, screenshot: Path | None) -> None:
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        tabs = app.query_one("#tabs", TabbedContent)
        if tabs.active != "assessments":
            raise RuntimeError(f"expected assessments, got {tabs.active!r}")
        assessments = app.query_one("#assessments-table", DataTable)
        if assessments.row_count != 1:
            raise RuntimeError(
                f"fake API should provide one assessment, got {assessments.row_count}"
            )

        for key, tab_id in zip("1234567890", TAB_IDS, strict=True):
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
