"""A real browser for tests: the installed Chrome or Edge behind Playwright's own server."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator

import pytest
from playwright._impl._driver import compute_driver_executable
from playwright.sync_api import Error, sync_playwright

from workers import browser


def _installed_channel() -> str | None:
    with sync_playwright() as playwright:
        for channel in ("chrome", "msedge"):
            try:
                playwright.chromium.launch(channel=channel).close()
            except Error:
                continue
            return channel
    return None


@pytest.fixture(scope="session")
def browser_server() -> Iterator[str]:
    channel = _installed_channel()
    if channel is None:
        if os.environ.get("CI"):
            pytest.fail("CI must run the browser tests, but found no Chrome")
        pytest.skip("neither Chrome nor Edge is installed")
    server = subprocess.Popen(  # noqa: S603 - fixed command
        # Not "python -m playwright": stopping that leaves the real server running on Windows.
        [*compute_driver_executable(), "run-server", "--host", "127.0.0.1", "--port", "0"],
        stdin=subprocess.PIPE,  # The server stops when its input closes.
        stdout=subprocess.PIPE,
        text=True,
    )
    assert server.stdin is not None
    assert server.stdout is not None
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setitem(browser.LAUNCH_OPTIONS, "channel", channel)
            yield server.stdout.readline().split()[-1]
    finally:
        server.kill()
        server.wait()
        server.stdin.close()
        server.stdout.close()
