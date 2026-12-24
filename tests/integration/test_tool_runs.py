"""Tool runs on PostgreSQL, and the real runner and gateway end to end (ADR 017).

The end-to-end test needs ``KAIROS_GATEWAY_BINARY`` and ``KAIROS_RUNNER_BINARY``.
It uses a stand-in tool and contacts only servers that the test itself starts.
"""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from api.app import create_app
from api.services.gateway_service import GatewayService, GrantRejected
from api.services.tool_run_service import ClaimedJob, ToolRunRefused, ToolRunService
from evidence.object_store import LocalContentObjectStore
from fastapi.testclient import TestClient
from orchestrator.tool_runs import queue_tool_run
from policy_engine.gateway import TOOL_BUILDS
from sqlalchemy import Engine

from aihacker_database import UnitOfWorkFactory
from contracts.asm import ToolRun
from contracts.enums import (
    AssessmentState,
    Decision,
    ErrorCode,
    GatewayOutcome,
    RunnerOutcome,
    ToolRunStatus,
)
from contracts.gateway import GatewayQuestion, GatewayResult, GatewayWebRequest
from contracts.runner import (
    CrawlLimits,
    DnsAnswer,
    FoundHost,
    GatewayReport,
    PageAnswer,
    PageForm,
    ToolJob,
    ToolJobResult,
    ToolRecord,
    WebAnswer,
    WildcardProbe,
)
from tests.integration.test_tool_gateway import (
    GATEWAY_TOKEN,
    RUNNER_TOKEN,
    _audit,
    _create,
    _settings,
    _Stack,
    factory,
    stack,
)

__all__ = ["factory", "stack"]  # fixtures

pytestmark = pytest.mark.integration

SITE = "https://app.example.test:443"
OUTPUT = b'{"host":"app.example.test"}\n'


def _dns(line: int, host: str = "app.example.test") -> ToolRecord:
    return ToolRecord(
        line=line, dns=DnsAnswer(host=host, status="NOERROR", addresses=["203.0.113.10"])
    )


@pytest.fixture
def runs(factory: UnitOfWorkFactory, tmp_path: Path) -> ToolRunService:
    return ToolRunService(factory, GatewayService(factory), LocalContentObjectStore(tmp_path))


def _run(factory: UnitOfWorkFactory, tool_run_id: str) -> ToolRun | None:
    with factory() as unit:
        return unit.tool_runs.get("eng_1", tool_run_id)


def _result(
    factory: UnitOfWorkFactory,
    claimed: ClaimedJob,
    output: bytes = OUTPUT,
    records: list[ToolRecord] | None = None,
    probes: list[WildcardProbe] | None = None,
) -> ToolJobResult:
    grant_id = GatewayService(factory).session(claimed.token).grant_id
    build = TOOL_BUILDS[claimed.job.tool_id]
    now = datetime.now(UTC)
    return ToolJobResult(
        tool_run_id=claimed.job.tool_run_id,
        tool_version=build.version,
        image_digest=build.image_digest,
        outcome=RunnerOutcome.EXITED,
        exit_code=0,
        started_at=now,
        finished_at=now,
        output_base64=base64.b64encode(output).decode(),
        output_sha256=hashlib.sha256(output).hexdigest(),
        records=[_dns(1)] if records is None else records,
        wildcard_probes=probes or [],
        gateway_report=GatewayReport(
            grant_id=grant_id,
            complete=True,
            completed=1,
            denied=0,
            unresolved=0,
            failed=0,
            truncated=0,
            unrecorded=0,
        ),
    )


def test_a_finished_run_is_stored_once(
    factory: UnitOfWorkFactory, runs: ToolRunService, tmp_path: Path
) -> None:
    _create(factory)
    tool_run_id = runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"])
    assert _run(factory, tool_run_id) is None, "a queued run has no outcome yet"
    claimed = runs.claim()
    assert claimed is not None
    assert claimed.token not in repr(claimed)
    assert runs.claim() is None, "a job goes to one runner only"

    result = _result(factory, claimed)
    runs.finish(claimed.token, result)
    runs.finish(claimed.token, result)
    run = _run(factory, tool_run_id)
    assert run is not None
    assert (run.status, run.records_parsed) == (ToolRunStatus.SUCCEEDED, 1)
    assert run.output_ref is not None
    assert (tmp_path / run.output_ref.removeprefix("object://")).read_bytes() == OUTPUT
    with pytest.raises(GrantRejected):
        GatewayService(factory).session(claimed.token)
    events = _audit(factory)
    assert events == [
        ("POLICY_DECISION", "ALLOW", "tool_submit"),
        ("POLICY_DECISION", "ALLOW", "tool_grant"),
        ("TOOL_RUN_FINISHED", None, "tool_run"),
    ]


def _assets(factory: UnitOfWorkFactory) -> dict[str, tuple[str, str]]:
    with factory() as unit:
        return {
            asset.canonical_key: (asset.state.value, asset.scope_status.value)
            for asset in unit.assets.list("eng_1")
        }


def test_a_run_saves_what_it_found(factory: UnitOfWorkFactory, runs: ToolRunService) -> None:
    _create(factory)
    found = FoundHost(host="app.example.test", sources=["crtsh"])
    probes = [WildcardProbe(zone="example.test", host=f"k{n}.example.test") for n in (1, 2)]
    unknown = [
        ToolRecord(line=line, dns=DnsAnswer(host=probe.host, status="NXDOMAIN"))
        for line, probe in enumerate(probes, 2)
    ]
    for tool_id, target, records in (
        ("subfinder", "example.test", [ToolRecord(line=1, found=found)]),
        ("dnsx", "app.example.test", [_dns(1), *unknown]),
        # Seen again by a weaker source: the resolved state stays.
        ("subfinder", "example.test", [ToolRecord(line=1, found=found)]),
    ):
        runs.submit("asmt_1", "task_1", tool_id, [target])
        claimed = runs.claim()
        assert claimed is not None
        asked = probes if tool_id == "dnsx" else []
        output = OUTPUT * len(records)
        runs.finish(claimed.token, _result(factory, claimed, output, records, asked))
    assert _assets(factory) == {
        "app.example.test": ("RESOLVED", "IN_SCOPE"),
        "example.test": ("CANDIDATE", "IN_SCOPE"),
        "203.0.113.10": ("CANDIDATE", "UNKNOWN"),
    }
    with factory() as unit:
        host = next(a for a in unit.assets.list("eng_1") if a.canonical_key == "app.example.test")
        history = unit.asset_observations.list("eng_1", host.asset_id)
        assert [item.source for item in history].count("subfinder") == 2
        links = unit.asset_relationships.list("eng_1", asset_id=host.asset_id)
        assert {link.type.value: len(link.observation_refs) for link in links} == {
            "SUBDOMAIN_OF": 3,
            "RESOLVES_TO": 1,
        }


@pytest.mark.parametrize(
    ("changes", "status", "reason"),
    [
        ({"completed": 1, "unresolved": 1}, None, "1 not found"),
        ({"completed": 0}, None, "no public source answered"),
        ({}, 502, "1 answered with an error"),
        ({}, 200, None),
    ],
)
def test_silent_public_sources_are_not_an_empty_result(
    factory: UnitOfWorkFactory,
    runs: ToolRunService,
    changes: dict[str, int],
    status: int | None,
    reason: str | None,
) -> None:
    _create(factory)
    tool_run_id = runs.submit("asmt_1", "task_1", "subfinder", ["example.test"])
    claimed = runs.claim()
    assert claimed is not None
    if status is not None:
        GatewayService(factory).record(
            claimed.token,
            GatewayResult(
                decision_id="dec_1",
                outcome=GatewayOutcome.COMPLETED,
                http_status=status,
                duration_ms=1,
            ),
        )
    result = _result(factory, claimed, b"", [])
    assert result.gateway_report is not None
    report = result.gateway_report.model_copy(update=changes)
    runs.finish(claimed.token, result.model_copy(update={"gateway_report": report}))
    run = _run(factory, tool_run_id)
    assert run is not None
    if reason is None:
        assert run.status is ToolRunStatus.SUCCEEDED
        return
    assert run.status is ToolRunStatus.PARTIAL
    assert reason in (run.limitation or "")


def test_a_failed_tool_adds_no_assets(factory: UnitOfWorkFactory, runs: ToolRunService) -> None:
    _create(factory)
    tool_run_id = runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"])
    claimed = runs.claim()
    assert claimed is not None
    failed = _result(factory, claimed).model_copy(update={"exit_code": 1, "detail": "broken"})
    runs.finish(claimed.token, failed)
    run = _run(factory, tool_run_id)
    assert run is not None
    assert (run.status, run.output_ref is not None) == (ToolRunStatus.FAILED, True)
    assert _assets(factory) == {}


def test_every_output_line_must_be_accounted_for(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    _create(factory)
    tool_run_id = runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"])
    claimed = runs.claim()
    assert claimed is not None
    for output, records in (
        (OUTPUT * 2, [_dns(1)]),
        (OUTPUT, []),
        (OUTPUT, [_dns(9)]),
        (b"\n \r\n", [_dns(1)]),
    ):
        with pytest.raises(ValueError, match="every output line"):
            runs.finish(claimed.token, _result(factory, claimed, output, records))
    assert _run(factory, tool_run_id) is None
    assert _assets(factory) == {}


def test_a_run_out_of_scope_is_never_queued(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    _create(factory)
    with pytest.raises(ToolRunRefused, match="SCOPE_VIOLATION"):
        runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test", "other.test"])
    assert runs.claim() is None
    assert _audit(factory) == [("POLICY_DECISION", "DENY", "tool_submit")]


def test_a_slow_engagement_cannot_run_tools(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    _create(factory, max_requests_per_second=0.5)
    with pytest.raises(ToolRunRefused, match="one request per second"):
        runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"])


def test_a_stopped_assessment_blocks_its_queued_runs(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    _create(factory)
    ids = [runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"]) for _ in range(2)]
    with factory() as unit:
        unit.assessments.transition(
            "asmt_1",
            expected=[AssessmentState.EXECUTION],
            new_state=AssessmentState.CANCELLED,
            terminal_reason="stopped",
        )
    assert runs.claim() is None
    for tool_run_id in ids:
        run = _run(factory, tool_run_id)
        assert run is not None
        assert run.status is ToolRunStatus.BLOCKED
        assert run.error_code is ErrorCode.ASSESSMENT_INTERRUPTED


def test_a_runner_that_disappears_leaves_a_failed_run(
    factory: UnitOfWorkFactory, tmp_path: Path
) -> None:
    _create(factory)
    objects = LocalContentObjectStore(tmp_path)
    now = datetime.now(UTC)
    early = ToolRunService(factory, GatewayService(factory), objects, clock=lambda: now)
    tool_run_id = early.submit("asmt_1", "task_1", "dnsx", ["app.example.test"], timeout_seconds=60)
    claimed = early.claim()
    assert claimed is not None
    result = _result(factory, claimed)

    later = now + timedelta(seconds=300)
    late = ToolRunService(factory, GatewayService(factory), objects, clock=lambda: later)
    assert late.claim() is None
    run = _run(factory, tool_run_id)
    assert run is not None
    assert (run.status, run.error_code) == (ToolRunStatus.FAILED, ErrorCode.WORKER_FAILURE)
    # A report after that changes nothing: the record is final.
    late.finish(claimed.token, result)
    assert _run(factory, tool_run_id) == run


def test_a_report_must_match_its_job(factory: UnitOfWorkFactory, runs: ToolRunService) -> None:
    _create(factory)
    for _ in range(2):
        runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"], max_output_bytes=len(OUTPUT))
    first, second = runs.claim(), runs.claim()
    assert first is not None
    assert second is not None
    with pytest.raises(GrantRejected):
        runs.finish(first.token, _result(factory, second))
    with pytest.raises(ValueError, match="larger than"):
        runs.finish(first.token, _result(factory, first, OUTPUT * 2))
    wrong = _result(factory, first).model_copy(update={"output_sha256": "0" * 64})
    with pytest.raises(ValueError, match="SHA-256"):
        runs.finish(first.token, wrong)
    assert _run(factory, first.job.tool_run_id) is None


def test_the_endpoints_need_both_credentials(
    migrated_engine: Engine, factory: UnitOfWorkFactory, runs: ToolRunService, tmp_path: Path
) -> None:
    _create(factory)
    app = create_app(_settings(migrated_engine, tmp_path))
    app.state.tool_run_service = runs
    client = TestClient(app)
    gateway = {"X-Kairos-Gateway-Token": GATEWAY_TOKEN}
    both = gateway | {"X-Kairos-Runner-Token": RUNNER_TOKEN}
    assert client.post("/gateway/runner/claim", headers=both).status_code == 204
    runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"])
    for wrong in (gateway, gateway | {"X-Kairos-Runner-Token": GATEWAY_TOKEN}):
        assert client.post("/gateway/runner/claim", headers=wrong).status_code == 401

    answer = client.post("/gateway/runner/claim", headers=both)
    assert answer.status_code == 200
    token = answer.headers["X-Kairos-Tool-Grant"]
    assert token not in answer.text
    # Larger than the API accepts from anybody else.
    output = b"{}" + b"\n" * 1_500_000
    result = _result(
        factory, ClaimedJob(ToolJob.model_validate(answer.json()), token), output
    ).model_dump_json()
    headers = both | {"X-Kairos-Tool-Grant": token, "Content-Type": "application/json"}
    assert (
        client.post("/gateway/runner/results", headers=headers, content=result).status_code == 204
    )


def test_a_tool_runs_end_to_end(stack: _Stack, tmp_path: Path) -> None:
    binary = os.environ.get("KAIROS_RUNNER_BINARY")
    if not binary:
        pytest.skip("KAIROS_RUNNER_BINARY is not set")
    origin = f"http://app.example.test:{stack.target_port}"
    script = """#!/usr/bin/perl
use IO::Socket::INET;
open(F, "$ENV{HOME}/config.yaml"); my ($user, $gateway) = <F> =~ m{http://(.*)@(.*)};
open(I, "$ENV{HOME}/inputs"); chomp(my $origin = <I>);
# Base64 by hand: a minimal Perl has no MIME::Base64.
my $auth = pack("u", $user); $auth =~ s/^.//mg; $auth =~ s/\\n//g;
$auth =~ tr{` -_}{AA-Za-z0-9+/};
my $pad = (3 - length($user) % 3) % 3; $auth =~ s/.{$pad}$/"=" x $pad/e;
for my $path ("/", @EXTRA@) {
  my $s = IO::Socket::INET->new($gateway) or die "no gateway";
  print $s "GET $origin$path HTTP/1.1\\r\\nHost: x\\r\\nProxy-Authorization: Basic $auth\\r\\nConnection: close\\r\\n\\r\\n";
  my $answer = join("", <$s>);
  print "{\\"url\\":\\"$origin\\",\\"status_code\\":200}\\n" if $answer =~ /hello$/;
}
"""

    def once(extra: str) -> ToolRun:
        tool_run_id = stack.runs.submit("asmt_1", "task_1", "httpx", [origin])
        folder = tmp_path / tool_run_id
        (folder / "scratch").mkdir(parents=True)
        tool = folder / "httpx"
        tool.write_text(script.replace("@EXTRA@", extra), encoding="utf-8")
        tool.chmod(0o755)
        ended = subprocess.run(  # noqa: S603 - the binary under test
            [binary],
            env={
                "KAIROS_RUNNER_GATEWAY": f"127.0.0.1:{stack.gateway_port}",
                "KAIROS_RUNNER_TOKEN": RUNNER_TOKEN,
                "KAIROS_RUNNER_SCRATCH": str(folder / "scratch"),
                "KAIROS_RUNNER_TOOLS": str(folder),
            },
            timeout=60,
            check=False,
        )
        assert ended.returncode == 0
        run = _run(stack.factory, tool_run_id)
        assert run is not None
        return run

    clean = once("")
    assert (clean.status, clean.records_parsed, clean.limitation) == (
        ToolRunStatus.SUCCEEDED,
        1,
        None,
    )
    curious = once('"/admin"')
    assert (curious.status, curious.records_parsed) == (ToolRunStatus.PARTIAL, 1)
    assert "1 denied" in str(curious.limitation)
    assert stack.paths == ["/", "/"], "the excluded path was never requested"
    assert _assets(stack.factory) == {
        origin: ("HTTP_LIVE", "IN_SCOPE"),
        "app.example.test": ("CANDIDATE", "IN_SCOPE"),
        "example.test": ("CANDIDATE", "IN_SCOPE"),
    }


def _web_run(
    factory: UnitOfWorkFactory,
    runs: ToolRunService,
    outcomes: dict[str, GatewayOutcome],
    **counts: int,
) -> ToolRun:
    """Run httpx for all hosts; the gateway reports the given outcomes."""

    _create(factory, origins=[f"https://{host}:443" for host in ("live.example.test", *outcomes)])
    rules_inputs = [f"https://{host}:443" for host in ("live.example.test", *outcomes)]
    tool_run_id = runs.submit("asmt_1", "task_1", "httpx", rules_inputs)
    claimed = runs.claim()
    assert claimed is not None
    gateway = GatewayService(factory)
    for host, outcome in outcomes.items():
        web = GatewayWebRequest(
            method="GET", scheme="https", host=host, port=443, path="/", resolved_ips=["1.1.1.1"]
        )
        verdict = gateway.decide(claimed.token, GatewayQuestion(web=web))
        assert verdict.decision is Decision.ALLOW, verdict.reasons
        gateway.record(
            claimed.token,
            GatewayResult(
                decision_id=verdict.decision_id, outcome=outcome, duration_ms=1, detail="scripted"
            ),
        )
    live = ToolRecord(line=1, web=WebAnswer(origin=rules_inputs[0], status_code=200))
    result = _result(factory, claimed, OUTPUT, [live])
    assert result.gateway_report is not None
    totals = {
        "refused": sum(value is GatewayOutcome.REFUSED for value in outcomes.values()),
        "failed": sum(value is GatewayOutcome.FAILED for value in outcomes.values()),
    } | counts
    gaps = totals["failed"] + totals.get("denied", 0)
    report = result.gateway_report.model_copy(update=totals | {"complete": gaps == 0})
    runs.finish(claimed.token, result.model_copy(update={"gateway_report": report}))
    run = _run(factory, tool_run_id)
    assert run is not None
    return run


def test_a_refused_connection_means_no_web_server(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    run = _web_run(factory, runs, {"mail.example.test": GatewayOutcome.REFUSED})
    assert (run.status, run.limitation) == (ToolRunStatus.SUCCEEDED, None)
    assert _assets(factory)["https://mail.example.test:443"] == ("NO_HTTP", "IN_SCOPE")


def test_a_silent_host_leaves_only_itself_unknown(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    run = _web_run(
        factory,
        runs,
        {"mail.example.test": GatewayOutcome.REFUSED, "slow.example.test": GatewayOutcome.FAILED},
    )
    assert run.status is ToolRunStatus.PARTIAL, "one unknown host is still a gap"
    assert run.limitation == "no clear answer from 1 of 3 origins: https://slow.example.test:443"
    assets = _assets(factory)
    assert assets["https://live.example.test:443"][0] == "HTTP_LIVE"
    assert assets["https://mail.example.test:443"][0] == "NO_HTTP"
    assert assets["https://slow.example.test:443"][0] == "CANDIDATE"


@pytest.mark.parametrize("counts", [{"failed": 2}, {"denied": 1}])
def test_an_unexplained_gap_proves_nothing_for_any_host(
    factory: UnitOfWorkFactory, runs: ToolRunService, counts: dict[str, int]
) -> None:
    run = _web_run(
        factory,
        runs,
        {"mail.example.test": GatewayOutcome.REFUSED, "slow.example.test": GatewayOutcome.FAILED},
        **counts,
    )
    assert run.status is ToolRunStatus.PARTIAL
    assert "gateway:" in (run.limitation or "")
    assert "https://mail.example.test:443" not in _assets(factory)


def _page(path: str, status: int | None = 200, **more: object) -> PageAnswer:
    values = {"origin": SITE, "path": path, "method": "GET", "status_code": status} | more
    return PageAnswer.model_validate(values)


def _crawl(
    factory: UnitOfWorkFactory,
    runs: ToolRunService,
    pages: list[PageAnswer],
    requests: dict[tuple[str, str], int | None],
) -> ToolRun:
    """Crawl one site. ``requests`` maps host and path to an answer, None if refused."""

    with factory() as unit:
        tool_run_id = queue_tool_run(
            unit,
            "asmt_1",
            "task_1",
            "katana",
            [SITE],
            now=datetime.now(UTC),
            crawl=CrawlLimits(
                allowed_paths=["/"], excluded_paths=["/admin"], max_depth=5, max_pages=50
            ),
        ).tool_run_id
    claimed = runs.claim()
    assert claimed is not None
    gateway = GatewayService(factory)
    for (host, path), status in requests.items():
        web = GatewayWebRequest(
            method="GET", scheme="https", host=host, port=443, path=path, resolved_ips=["1.1.1.1"]
        )
        verdict = gateway.decide(claimed.token, GatewayQuestion(web=web))
        assert (verdict.decision is Decision.DENY) is (status is None), verdict.reasons
        if status is not None:
            gateway.record(
                claimed.token,
                GatewayResult(
                    decision_id=verdict.decision_id,
                    outcome=GatewayOutcome.COMPLETED,
                    duration_ms=1,
                    http_status=status,
                ),
            )
    records = [ToolRecord(line=line, page=page) for line, page in enumerate(pages, 1)]
    result = _result(factory, claimed, OUTPUT * len(records), records)
    assert result.gateway_report is not None
    denied = sum(status is None for status in requests.values())
    report = result.gateway_report.model_copy(update={"denied": denied, "complete": not denied})
    runs.finish(claimed.token, result.model_copy(update={"gateway_report": report}))
    run = _run(factory, tool_run_id)
    assert run is not None
    return run


def test_a_crawl_saves_what_each_address_itself_answered(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    _create(factory)
    form = PageForm(method="POST", origin=SITE, path="/save", fields=["b"])
    run = _crawl(
        factory,
        runs,
        [_page("/", parameters=["a"], forms=[form]), _page("/old"), _page("/out", None)],
        {
            ("app.example.test", "/"): 200,
            ("app.example.test", "/old"): 301,
            ("app.example.test", "/out"): 302,
            # Where the redirects led. Out of scope, so nothing of this site is missing.
            ("app.example.test", "/admin"): None,
            ("sso.example.org", "/in"): None,
        },
    )
    assert (run.status, run.limitation) == (ToolRunStatus.SUCCEEDED, None)
    assert run.options["max_pages"] == 50

    def saved() -> dict[str, tuple[str, int | None, list[str]]]:
        with factory() as unit:
            found = unit.web_endpoints.list("asmt_1")
            assert unit.web_endpoints.count("asmt_1") == len(found)
        return {item.path: (item.method, item.status_code, item.parameters) for item in found}

    assert saved() == {
        "/": ("GET", 200, ["a"]),
        "/old": ("GET", 301, []),
        "/out": ("GET", 302, []),
        "/save": ("POST", None, ["b"]),
    }
    assert _assets(factory)[SITE] == ("HTTP_LIVE", "IN_SCOPE")

    # A second, poorer crawl adds what is new and takes nothing away.
    poorer = _crawl(factory, runs, [_page("/", None, parameters=["c"])], {})
    assert poorer.status is ToolRunStatus.PARTIAL
    assert "no page of the site could be read" in str(poorer.limitation)
    assert saved()["/"] == ("GET", 200, ["a", "c"])
    assert len(saved()) == 4


def test_an_idle_runner_is_online_until_it_stops_asking(
    factory: UnitOfWorkFactory, runs: ToolRunService
) -> None:
    now = datetime.now(UTC)

    def online(after: timedelta) -> bool:
        with factory() as unit:
            return unit.tool_jobs.runner_is_online(now + after)

    assert not online(timedelta())
    assert runs.claim() is None
    assert online(timedelta(seconds=90))
    assert not online(timedelta(minutes=3))
    _create(factory)
    runs.submit("asmt_1", "task_1", "dnsx", ["app.example.test"])
    assert runs.claim() is not None
    assert online(timedelta(minutes=30)), "a working runner does not ask for more"
