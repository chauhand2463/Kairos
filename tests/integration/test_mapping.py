"""Asset mapping from start to finish on PostgreSQL, with a scripted runner (ADR 019)."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest
from api.services.assessment_service import AssessmentService
from api.services.gateway_service import GatewayService
from api.services.tool_run_service import ClaimedJob, ToolRunService
from evidence.object_store import LocalContentObjectStore
from fastapi.testclient import TestClient
from orchestrator.runner import Phase1Runner
from orchestrator.worker_client import WorkerClient
from policy_engine.gateway import TOOL_BUILDS
from policy_engine.secrets import EncryptedLocalSecretStore
from sqlalchemy import Engine

from aihacker_database import UnitOfWorkFactory, make_session_factory
from contracts.api_models import (
    CancelAssessmentRequest,
    CreateAssessmentRequest,
    LifecycleRequest,
    MappingSnapshot,
    ScopeUpdateRequest,
)
from contracts.assessment import DiscoveryScope, EngagementConstraints, EngagementTarget
from contracts.enums import (
    AssessmentState,
    CveCheckStatus,
    MappingStatus,
    RunnerOutcome,
    TaskStatus,
    ToolRunStatus,
)
from contracts.runner import (
    DnsAnswer,
    FoundHost,
    GatewayReport,
    PageAnswer,
    PageForm,
    ToolJobResult,
    ToolRecord,
    WebAnswer,
    WildcardProbe,
)
from orchestrator import mapping
from tests.integration.test_api import api_client, auth

__all__ = ["api_client", "auth"]  # fixtures

pytestmark = pytest.mark.integration

REAL = "203.0.113.10"
PARKED = "203.0.113.99"


class _Lab:
    """The API, the orchestrator and one tool runner whose answers a test scripts."""

    def __init__(self, engine: Engine, folder: Path) -> None:
        self.now = datetime.now(UTC)
        self.factory = UnitOfWorkFactory(make_session_factory(engine))
        objects = LocalContentObjectStore(folder / "objects")
        secrets = EncryptedLocalSecretStore(folder / "vault.bin", folder / "vault.key")
        clock: Callable[[], datetime] = lambda: self.now  # noqa: E731
        self.api = AssessmentService(self.factory, secrets, objects, clock=clock)
        self.tools = ToolRunService(
            self.factory, GatewayService(self.factory, clock=clock), objects, clock=clock
        )
        # Mapping never calls the scan worker.
        self.runner = Phase1Runner(self.factory, cast("WorkerClient", None), clock=clock)
        # Names below ``*.wild.example.test`` all lead to a parking page.
        self.names = ["www.example.test", "old.example.test", "a.wild.example.test"]
        self.jobs: list[ClaimedJob] = []
        self.id = ""

    def begin(self, **constraints: object) -> None:
        limits = {"allowed_categories": ["recon"], "max_requests_per_second": 50.0} | constraints
        detail = self.api.create(
            CreateAssessmentRequest(
                name="mapping",
                target_origins=["https://app.example.test:443", "https://*.example.test:443"],
                allow_wildcard_origins=True,
                approved_by="owner",
                expires_at=self.now + timedelta(hours=8),
                constraints=EngagementConstraints.model_validate(limits),
                discovery=DiscoveryScope(
                    root_domains=["example.test"], excluded_hosts=["hr.example.test"]
                ),
            )
        )
        self.id = detail.assessment.assessment_id
        with self.factory() as unit:
            for before, after in (
                (AssessmentState.CREATED, AssessmentState.PREFLIGHT),
                (AssessmentState.PREFLIGHT, AssessmentState.AUTHORIZED),
            ):
                unit.assessments.transition(self.id, expected=[before], new_state=after)

    @property
    def state(self) -> AssessmentState:
        return self.api.get_detail(self.id).assessment.state

    @property
    def snapshot(self) -> MappingSnapshot:
        return self.api.mapping(self.id)

    def step(self) -> str:
        return self.runner.process_assessment(self.id)

    def until_waiting(self) -> None:
        """Advance until a job is queued, or until mapping is over."""

        for _ in range(12):
            if self.step() != "DISCOVERY":
                return
            if any(run.run is None for stage in self.snapshot.stages for run in stage.runs):
                return
        raise AssertionError("mapping does not get anywhere")

    def _dns(self, host: str) -> DnsAnswer:
        if host.endswith(".wild.example.test"):
            return DnsAnswer(host=host, status="NOERROR", addresses=[PARKED])
        if host in {"example.test", "app.example.test", "www.example.test"}:
            return DnsAnswer(host=host, status="NOERROR", addresses=[REAL])
        return DnsAnswer(host=host, status="NXDOMAIN")

    @staticmethod
    def _pages(site: str) -> list[PageAnswer]:
        login = PageForm(method="POST", origin=site, path="/login", fields=["user"])
        return [
            PageAnswer(origin=site, path="/", method="GET", status_code=200, forms=[login]),
            PageAnswer(
                origin=site,
                path="/items",
                method="GET",
                status_code=404,
                parameters=["id"],
                linked_from=f"{site}/",
            ),
        ]

    def take(self) -> ClaimedJob | None:
        claimed = self.tools.claim()
        if claimed is not None:
            self.jobs.append(claimed)
        return claimed

    def report(self, claimed: ClaimedJob, *, complete: bool = True) -> None:
        job = claimed.job
        probes = [
            WildcardProbe(zone=zone, host=f"k{index}.{zone}")
            for zone in job.wildcard_zones
            for index in range(2)
        ]
        if job.tool_id == "subfinder":
            records = [
                ToolRecord(line=line, found=FoundHost(host=name, sources=["crtsh"]))
                for line, name in enumerate(self.names, 1)
            ]
        elif job.tool_id == "dnsx":
            records = [
                ToolRecord(line=line, dns=self._dns(host))
                for line, host in enumerate([*job.inputs, *(p.host for p in probes)], 1)
            ]
        elif job.tool_id == "httpx":
            records = [
                ToolRecord(
                    line=line,
                    web=WebAnswer(origin=origin, status_code=200, technologies=["Nginx:1.25.2"]),
                )
                for line, origin in enumerate(job.inputs, 1)
            ]
        else:
            [site] = job.inputs
            records = [
                ToolRecord(line=line, page=page) for line, page in enumerate(self._pages(site), 1)
            ]
        output = b"{}\n" * len(records)
        with self.factory() as unit:
            row = next(j for j in unit.tool_jobs.list(self.id) if j.job == job)
        build = TOOL_BUILDS[job.tool_id]
        self.tools.finish(
            claimed.token,
            ToolJobResult(
                tool_run_id=job.tool_run_id,
                tool_version=build.version,
                image_digest=build.image_digest,
                outcome=RunnerOutcome.EXITED,
                exit_code=0,
                started_at=self.now,
                finished_at=self.now,
                output_base64=base64.b64encode(output).decode(),
                output_sha256=hashlib.sha256(output).hexdigest(),
                records=records,
                wildcard_probes=probes,
                gateway_report=GatewayReport(
                    grant_id=row.grant_id or "",
                    complete=complete,
                    completed=1,
                    denied=0 if complete else 1,
                    unresolved=0,
                    failed=0,
                    truncated=0,
                    unrecorded=0,
                ),
            ),
        )

    def run_tool(self) -> ClaimedJob:
        self.until_waiting()
        claimed = self.take()
        assert claimed is not None
        self.report(claimed)
        return claimed


@pytest.fixture
def lab(migrated_engine: Engine, tmp_path: Path) -> _Lab:
    return _Lab(migrated_engine, tmp_path)


def _states(lab: _Lab) -> dict[str, str]:
    return {item.canonical_key: item.state.value for item in lab.api.list_assets(lab.id).items}


def test_each_tool_starts_from_what_the_last_one_found(lab: _Lab) -> None:
    lab.names.append("pay.hr.example.test")
    lab.begin()
    assert lab.snapshot.status is MappingStatus.WAITING
    passive, dns, web = (lab.run_tool().job for _ in range(3))
    assert (passive.tool_id, passive.inputs) == ("subfinder", ["example.test"])
    assert (dns.tool_id, set(dns.inputs)) == (
        "dnsx",
        {
            "example.test",
            "app.example.test",
            "www.example.test",
            "old.example.test",
            "a.wild.example.test",
        },
    )
    # Never the domain above the root, and never an excluded host.
    assert set(dns.wildcard_zones) == {"example.test", "wild.example.test"}
    # The dead name and the wildcard answer are not worth a visit.
    assert (web.tool_id, set(web.inputs)) == (
        "httpx",
        {"https://app.example.test:443", "https://www.example.test:443"},
    )
    # One crawl for each live site.
    crawls = sorted((lab.run_tool().job for _ in range(2)), key=lambda job: job.inputs)
    assert [(job.tool_id, job.inputs) for job in crawls] == [
        ("katana", ["https://app.example.test:443"]),
        ("katana", ["https://www.example.test:443"]),
    ]
    assert crawls[0].crawl is not None
    assert crawls[0].crawl.allowed_paths == ["/"]
    lab.until_waiting()
    assert lab.state is AssessmentState.EXECUTION
    snapshot = lab.snapshot
    assert snapshot.status is MappingStatus.COMPLETE
    assert sum(count.count for count in snapshot.assets) == lab.api.list_assets(lab.id).total
    states = _states(lab)
    assert states["www.example.test"] == "RESOLVED"
    assert states["old.example.test"] == "UNRESOLVED"
    assert states["a.wild.example.test"] == "WILDCARD_AMBIGUOUS"
    assert states["https://www.example.test:443"] == "HTTP_LIVE"
    assert not any(name.startswith("k0.") for name in states), "random names are not assets"

    endpoints = lab.api.list_endpoints(lab.id)
    assert endpoints.total == 6
    assert [
        (item.method, item.path, item.source.value, item.status_code, item.parameters)
        for item in endpoints.items[:3]
    ] == [
        ("GET", "/", "START", 200, []),
        ("GET", "/items", "LINK", 404, ["id"]),
        ("POST", "/login", "FORM", None, ["user"]),
    ]
    assert lab.api.list_endpoints(lab.id, limit=1, offset=5).total == 6
    [nginx] = lab.api.possible_cves(lab.id).items
    assert (nginx.technology, nginx.version) == ("nginx", "1.25.2")
    assert nginx.origins == ["https://app.example.test:443", "https://www.example.test:443"]
    assert nginx.status is CveCheckStatus.NO_DATA, "no list was downloaded"
    assert lab.api.list_findings(lab.id).total == 0
    with lab.factory() as unit:
        assert unit.routes.list(lab.id) == [], "the scan must not test crawled addresses"


def test_sites_without_budget_are_named_and_not_crawled(lab: _Lab) -> None:
    lab.begin()
    for _ in range(3):
        lab.run_tool()
    with lab.factory() as unit:
        rules = unit.assessments.get_rules(lab.id)
        assert rules is not None
        limits = rules.constraints.model_copy(update={"max_total_requests": 60})
        unit.assessments.set_rules(lab.id, rules.model_copy(update={"constraints": limits}))
    crawl = lab.run_tool().job
    assert crawl.inputs == ["https://app.example.test:443"]
    assert crawl.crawl is not None
    assert crawl.crawl.max_pages == 30, "half of the budget stays for the scan"
    lab.until_waiting()
    assert lab.state is AssessmentState.EXECUTION
    stage = lab.snapshot.stages[3]
    assert stage.status is TaskStatus.FAILED
    assert "1 " in (stage.limitation or "")


def test_without_a_domain_nothing_is_mapped(lab: _Lab) -> None:
    lab.begin()
    with lab.factory() as unit:
        rules = unit.assessments.get_rules(lab.id)
        assert rules is not None
        unit.assessments.set_rules(lab.id, rules.model_copy(update={"discovery": None}))
    assert lab.step() == "EXECUTION"
    assert lab.snapshot.status is MappingStatus.NOT_REQUESTED


def test_a_gap_is_kept_and_the_scan_goes_on(lab: _Lab) -> None:
    lab.begin()
    lab.until_waiting()
    claimed = lab.take()
    assert claimed is not None
    lab.report(claimed, complete=False)
    for _ in range(4):  # dnsx, httpx and two crawls
        lab.run_tool()
    lab.until_waiting()
    assert lab.state is AssessmentState.EXECUTION
    snapshot = lab.snapshot
    assert snapshot.status is MappingStatus.INCOMPLETE
    assert [stage.status for stage in snapshot.stages] == [
        TaskStatus.FAILED,
        TaskStatus.SUCCEEDED,
        TaskStatus.SUCCEEDED,
        TaskStatus.SUCCEEDED,
    ]
    assert "1 denied" in (snapshot.stages[0].limitation or "")
    with lab.factory() as unit:
        gaps = mapping.mapping_gaps(unit.tasks.list(lab.id), lab.id)
    assert gaps is not None
    assert "subfinder: PARTIAL" in gaps


def test_a_missing_runner_is_noticed_once(lab: _Lab) -> None:
    lab.begin()
    lab.until_waiting()
    lab.now += timedelta(minutes=9)
    lab.step()
    assert lab.snapshot.status is MappingStatus.RUNNING, "it may still come"
    lab.now += timedelta(minutes=2)
    lab.step()
    snapshot = lab.snapshot
    assert snapshot.status is MappingStatus.INCOMPLETE
    assert all(stage.status is TaskStatus.FAILED for stage in snapshot.stages)
    assert "no tool runner took a job" in (snapshot.stages[0].limitation or "")
    run = snapshot.stages[0].runs[0].run
    assert run is not None
    assert run.status is ToolRunStatus.FAILED
    assert lab.take() is None, "the job must not start after the stage was closed"
    assert lab.step() == "EXECUTION"


def test_a_runner_that_disappears_does_not_stop_the_mapping(lab: _Lab) -> None:
    lab.begin()
    lab.until_waiting()
    claimed = lab.take()
    assert claimed is not None
    lab.now += timedelta(seconds=claimed.job.timeout_seconds + 200)
    # No other runner asks for work, so the orchestrator has to notice.
    lab.step()
    stage = lab.snapshot.stages[0]
    assert stage.status is TaskStatus.FAILED
    assert "without reporting" in (stage.limitation or "")


def test_a_pause_delays_mapping_but_loses_nothing(lab: _Lab) -> None:
    lab.begin()
    lab.until_waiting()
    lab.api.pause(lab.id, LifecycleRequest())
    assert lab.take() is None
    assert lab.step() == "PAUSED"
    lab.api.resume(lab.id, LifecycleRequest())
    claimed = lab.take()
    assert claimed is not None, "a job must survive the pause"

    # Paused while the tool runs: the gateway refuses its traffic.
    lab.api.pause(lab.id, LifecycleRequest())
    lab.report(claimed, complete=False)
    lab.api.resume(lab.id, LifecycleRequest())
    # Ahead of the database code's own clock, as after a clock correction.
    lab.now += timedelta(minutes=5)
    lab.step()
    stage = lab.snapshot.stages[0]
    assert [run.run.status if run.run else None for run in stage.runs] == [
        ToolRunStatus.CANCELLED,
        None,
    ]
    again = lab.take()
    assert again is not None
    assert again.job.inputs == claimed.job.inputs
    lab.report(again)
    lab.run_tool()
    for _ in range(3):  # httpx and two crawls
        lab.run_tool()
    lab.until_waiting()
    assert lab.snapshot.status is MappingStatus.COMPLETE


def test_cancelling_leaves_nothing_open(lab: _Lab) -> None:
    lab.begin()
    lab.until_waiting()
    lab.api.cancel(lab.id, CancelAssessmentRequest())
    stage = lab.snapshot.stages[0]
    assert lab.snapshot.status is MappingStatus.INCOMPLETE
    assert stage.status is TaskStatus.CANCELLED
    run = stage.runs[0].run
    assert run is not None
    assert run.status is ToolRunStatus.CANCELLED
    assert lab.take() is None


def test_mapping_leaves_half_of_the_budget_to_the_scan(lab: _Lab) -> None:
    lab.names = [f"h{index}.example.test" for index in range(100)]
    lab.begin(max_total_requests=100)
    lab.run_tool()
    lab.until_waiting()
    stage = lab.snapshot.stages[1]
    claimed = lab.take()
    assert claimed is not None
    # 50 requests: the root with its unprobed parent, then 3 for each name.
    assert 10 <= len(claimed.job.inputs) <= 16
    assert claimed.job.inputs[0] == "example.test"
    assert "were not checked" in (stage.limitation or "")
    lab.report(claimed)
    lab.step()
    assert lab.snapshot.stages[1].status is TaskStatus.FAILED


def test_many_names_become_several_runs(lab: _Lab) -> None:
    lab.names = [f"h{index}.example.test" for index in range(1500)]
    lab.begin(max_total_requests=100_000)
    lab.run_tool()
    lab.until_waiting()
    runs = lab.snapshot.stages[1].runs
    assert sum(run.input_count for run in runs) == 1502
    assert len(runs) == 2
    first = lab.take()
    assert first is not None
    lab.report(first)
    lab.step()
    assert lab.snapshot.stages[1].status is TaskStatus.RUNNING


def test_a_probe_cannot_hide_a_real_name(lab: _Lab) -> None:
    lab.begin()
    lab.run_tool()
    lab.until_waiting()
    claimed = lab.take()
    assert claimed is not None
    fake = claimed.job.model_copy(update={"wildcard_zones": ["other.example.test"]})
    with pytest.raises((ValueError, StopIteration)):
        lab.report(ClaimedJob(fake, claimed.token))


def test_the_api_takes_domains_and_shows_the_mapping(
    api_client: tuple[TestClient, object, object], auth: dict[str, str]
) -> None:
    client = api_client[0]
    body = {
        "name": "mapping",
        "target_origins": ["https://app.example.test:443"],
        "approved_by": "owner",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        "discovery": {"root_domains": ["example.test"], "excluded_hosts": ["hr.example.test"]},
    }
    created = client.post("/assessments", json=body, headers=auth)
    assert created.status_code == 201, created.text
    assessment_id = created.json()["assessment"]["assessment_id"]
    path = f"/assessments/{assessment_id}"
    answer = client.get(f"{path}/mapping", headers=auth).json()
    assert (answer["status"], len(answer["stages"])) == ("WAITING", 4)
    assert client.get(f"{path}/assets", headers=auth).json()["total"] == 0
    assert client.get(f"{path}/assets?limit=0", headers=auth).status_code == 422
    assert client.get(f"{path}/endpoints", headers=auth).json()["total"] == 0
    assert client.get(f"{path}/possible-cves", headers=auth).json()["items"] == []
    assert client.get(f"{path}/possible-cves").status_code == 401
    assert client.get(f"{path}/endpoints?limit=0", headers=auth).status_code == 422
    assert client.get("/assessments/asmt_none/endpoints", headers=auth).status_code == 404
    assert client.get(f"{path}/endpoints").status_code == 401
    assert client.get(f"{path}/mapping").status_code == 401

    # A client that knows nothing of domains must not drop the exclusion.
    target = EngagementTarget(origins=["https://app.example.test:443"], allowed_paths=["/shop"])
    update = ScopeUpdateRequest(target=target).model_dump(mode="json", exclude_unset=True)
    kept = client.put(f"{path}/scope", json=update, headers=auth).json()
    assert kept["rules"]["discovery"]["excluded_hosts"] == ["hr.example.test"]
    gone = client.put(f"{path}/scope", json=update | {"discovery": None}, headers=auth).json()
    assert gone["rules"]["discovery"] is None

    body["target_origins"] = ["https://pay.hr.example.test:443"]
    refused = client.post("/assessments", json=body, headers=auth)
    assert refused.status_code == 422
    assert "excluded host" in refused.text
