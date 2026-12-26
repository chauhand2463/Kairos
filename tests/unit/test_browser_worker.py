"""The browser stays off until all of its traffic goes through the egress proxy."""

from __future__ import annotations

import asyncio

import pytest

from contracts.enums import ActionType, ErrorCode, ExecutionStatus
from tests.unit import test_egress_proxy as proxy_tests
from workers.browser import (
    BackendUnavailable,
    BrowserBackend,
    BrowserWorker,
    ObscuraBackend,
    PlaywrightBackend,
)
from workers.cli import browser_worker_main


@pytest.mark.parametrize(
    "backend", [PlaywrightBackend(), ObscuraBackend("http://obscura:9222", "token")]
)
def test_no_browser_can_be_started(backend: BrowserBackend) -> None:
    with pytest.raises(BackendUnavailable, match="egress proxy"):
        asyncio.run(backend.connect())


def test_a_browser_job_fails_instead_of_looking_done() -> None:
    intent = proxy_tests._intent().model_copy(update={"action_type": ActionType.BROWSER_NAVIGATE})
    worker = BrowserWorker(PlaywrightBackend(), clock=lambda: proxy_tests.UNIT_TEST_NOW)
    result = asyncio.run(worker.execute(intent, proxy_tests._rules()))
    assert (result.status, result.error_code) == (
        ExecutionStatus.FAILED,
        ErrorCode.WORKER_FAILURE,
    )
    assert result.navigation_events == ()


def test_the_command_says_why_it_does_not_start() -> None:
    with pytest.raises(SystemExit, match="egress proxy"):
        browser_worker_main()
