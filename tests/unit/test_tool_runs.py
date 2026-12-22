"""What a finished tool run is worth, and which runs may be asked for (ADR 017)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from api.services.tool_run_service import count_records, judge
from policy_engine.gateway import TOOL_BUILDS, tool_input_violations
from pydantic import ValidationError

from contracts.assessment import (
    AuthorizationGrant,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import RunnerOutcome, ToolRunStatus
from contracts.runner import GatewayReport, ToolJob, ToolJobResult

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
RUNNER = Path(__file__).resolve().parents[2] / "workers" / "tool-runner"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _job(**changes: object) -> ToolJob:
    values: dict[str, object] = {
        "tool_run_id": "trn_1",
        "tool_id": "dnsx",
        "inputs": ["app.example.test"],
        "requests_per_second": 3,
        "concurrency": 2,
        "timeout_seconds": 60,
        "max_output_bytes": 1000,
    }
    return ToolJob.model_validate(values | changes)


def _report(**changes: object) -> GatewayReport:
    counts = dict.fromkeys(
        ("completed", "denied", "unresolved", "failed", "truncated", "unrecorded"), 0
    )
    return GatewayReport.model_validate({"grant_id": "grt_1", "complete": True} | counts | changes)


def _result(**changes: object) -> ToolJobResult:
    build = TOOL_BUILDS["dnsx"]
    values: dict[str, object] = {
        "tool_run_id": "trn_1",
        "tool_version": build.version,
        "image_digest": build.image_digest,
        "outcome": RunnerOutcome.EXITED,
        "exit_code": 0,
        "started_at": NOW,
        "finished_at": NOW,
        "output_sha256": EMPTY_SHA256,
        "gateway_report": _report(),
    }
    return ToolJobResult.model_validate(values | changes)


@pytest.mark.parametrize(
    ("changes", "status", "limitation"),
    [
        ({}, ToolRunStatus.SUCCEEDED, None),
        ({"gateway_report": None}, ToolRunStatus.PARTIAL, "traffic is unknown"),
        ({"gateway_report": _report(grant_id="grt_2")}, ToolRunStatus.PARTIAL, "another session"),
        (
            {"gateway_report": _report(complete=False, denied=2)},
            ToolRunStatus.PARTIAL,
            "2 denied",
        ),
        (
            {"outcome": RunnerOutcome.OUTPUT_LIMIT, "exit_code": None, "detail": "full"},
            ToolRunStatus.PARTIAL,
            "cut off at 1000 bytes",
        ),
        (
            {"outcome": RunnerOutcome.TIMED_OUT, "exit_code": None, "detail": "slow"},
            ToolRunStatus.TIMED_OUT,
            "stopped after 60 seconds",
        ),
        (
            {"outcome": RunnerOutcome.NOT_STARTED, "exit_code": None, "detail": "missing"},
            ToolRunStatus.FAILED,
            "did not start: missing",
        ),
        ({"exit_code": 1, "detail": "bad flag"}, ToolRunStatus.FAILED, "exit code 1: bad flag"),
        # Killed by a signal: there is no exit code, and it is not a clean end.
        ({"exit_code": None}, ToolRunStatus.FAILED, "exit code None"),
        ({"tool_version": "9.9.9"}, ToolRunStatus.FAILED, "unapproved build"),
    ],
)
def test_every_doubt_lowers_the_status(
    changes: dict[str, object], status: ToolRunStatus, limitation: str | None
) -> None:
    outcome = judge(_job(), _result(**changes), grant_id="grt_1", rejected=0, active=True)
    assert outcome.status is status
    assert (limitation is None) == (outcome.limitation is None)
    assert limitation is None or limitation in str(outcome.limitation)


def test_unreadable_lines_make_a_run_partial() -> None:
    assert count_records(b'{"a":1}\n\n[1]\nnot json\n\xff\n{"b":2}') == (2, 3)
    outcome = judge(_job(), _result(), grant_id="grt_1", rejected=3, active=True)
    assert outcome.status is ToolRunStatus.PARTIAL


def test_a_stopped_assessment_cancels_only_unfinished_work() -> None:
    cut = _result(gateway_report=_report(complete=False, denied=1))
    assert judge(_job(), cut, grant_id="grt_1", rejected=0, active=False).status is (
        ToolRunStatus.CANCELLED
    )
    assert judge(_job(), _result(), grant_id="grt_1", rejected=0, active=False).status is (
        ToolRunStatus.SUCCEEDED
    )


@pytest.mark.parametrize("value", ["", "-o=/etc/x", "a.test\nb.test", "a b", "é.test", "a\x00b"])
def test_an_input_is_one_plain_value(value: str) -> None:
    with pytest.raises(ValidationError):
        _job(inputs=[value])


def _rules() -> EngagementRules:
    return EngagementRules(
        engagement_id="eng_1",
        target=EngagementTarget(origins=["https://app.example.test:443"], allowed_paths=["/"]),
        authorization=AuthorizationGrant(
            approved=True, approved_by="owner", expires_at=NOW + timedelta(hours=1)
        ),
        constraints=EngagementConstraints(allowed_categories=["recon"]),
        discovery=DiscoveryScope(root_domains=["example.test"], excluded_hosts=["hr.example.test"]),
    )


@pytest.mark.parametrize(
    ("tool_id", "value", "allowed"),
    [
        ("subfinder", "example.test", True),
        ("subfinder", "other.test", False),
        ("dnsx", "new.example.test", True),
        ("dnsx", "hr.example.test", False),
        ("dnsx", "x" * 300, False),
        ("httpx", "https://app.example.test:443", True),
        # Discovered, but nobody authorized a connection to it.
        ("httpx", "https://new.example.test:443", False),
        # Approved for the gateway, but the runner has no build of it yet.
        ("katana", "https://app.example.test:443", False),
        ("nmap", "app.example.test", False),
    ],
)
def test_inputs_are_checked_before_a_run_is_queued(tool_id: str, value: str, allowed: bool) -> None:
    violations = tool_input_violations(_rules(), tool_id, [value], now=NOW)
    assert (not violations) is allowed


def test_the_runner_image_contains_the_approved_builds() -> None:
    pinned = json.loads((RUNNER / "tools.json").read_text(encoding="utf-8"))
    assert pinned == {
        tool_id: {"version": build.version, "image_digest": build.image_digest}
        for tool_id, build in TOOL_BUILDS.items()
    }
    dockerfile = (RUNNER / "Dockerfile").read_text(encoding="utf-8")
    copied = re.findall(r"COPY --from=projectdiscovery/(\w+)@(sha256:[0-9a-f]{64})", dockerfile)
    assert dict(copied) == {tool_id: build.image_digest for tool_id, build in TOOL_BUILDS.items()}
