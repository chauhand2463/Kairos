"""Crawled pages become endpoints, and a crawl that was cut short says so (ADR 020)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from api.services.endpoint_mapping import plan_endpoints, refused_off_scope
from api.services.tool_run_service import judge
from policy_engine.gateway import TOOL_BUILDS

from aihacker_database import GatewayPage
from contracts.asm import WebEndpoint
from contracts.assessment import (
    AuthorizationGrant,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import EndpointSource, RunnerOutcome, ScopeStatus, ToolRunStatus
from contracts.runner import (
    CrawlLimits,
    GatewayReport,
    PageAnswer,
    PageForm,
    ToolJob,
    ToolJobResult,
    ToolRecord,
)

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
SITE = "http://site.test:8000"
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tools" / "katana.records.json"
RULES = EngagementRules(
    engagement_id="eng_1",
    target=EngagementTarget(origins=[SITE], allowed_paths=["/"], excluded_paths=["/admin"]),
    authorization=AuthorizationGrant(
        approved=True, approved_by="owner", expires_at=NOW + timedelta(hours=1)
    ),
    constraints=EngagementConstraints(allowed_categories=["recon"]),
)


def _page(path: str = "/", status: int | None = 200, **more: object) -> PageAnswer:
    values = {"origin": SITE, "path": path, "method": "GET", "status_code": status} | more
    return PageAnswer.model_validate(values)


def _asked(path: str, status: int | None, *, allowed: bool = True, at: str = SITE) -> GatewayPage:
    return GatewayPage(origin=at, method="GET", path=path, allowed=allowed, status_code=status)


def _plan(pages: list[PageAnswer], asked: list[GatewayPage] | None = None) -> list[WebEndpoint]:
    return plan_endpoints(
        RULES,
        assessment_id="asmt_1",
        tool_run_id="trn_1",
        records=[ToolRecord(line=line, page=page) for line, page in enumerate(pages, 1)],
        requests=asked or [],
        observed_at=NOW,
    )


def test_real_output_becomes_endpoints() -> None:
    records = [ToolRecord.model_validate(item) for item in json.loads(FIXTURE.read_text("utf-8"))]
    found = {(e.method, e.path): e for e in _plan([r.page for r in records if r.page is not None])}
    assert found["GET", "/"].source is EndpointSource.START
    assert found["GET", "/users/1"].parameters == ["tab", "token"]
    login = found["POST", "/login"]
    assert (login.source, login.status_code) == (EndpointSource.FORM, None)
    assert login.parameters == ["password", "user"]
    assert found["GET", "/deep/5"].status_code is None
    assert "SECRET" not in "".join(e.model_dump_json() for e in found.values())


def test_a_redirect_keeps_its_own_answer_and_not_the_forms_of_the_next_page() -> None:
    form = PageForm(method="POST", origin=SITE, path="/wrong", fields=["a"])
    [endpoint] = _plan([_page("/old", 200, forms=[form])], [_asked("/old", 302)])
    assert (endpoint.path, endpoint.status_code) == ("/old", 302)


def test_one_address_is_one_endpoint() -> None:
    pages = [_page("/a", None, parameters=["y"]), _page("/a", 200, parameters=["x"])]
    [endpoint] = _plan(pages)
    assert (endpoint.parameters, endpoint.status_code, endpoint.line) == (["x", "y"], 200, 1)


def test_forms_elsewhere_are_left_out_and_excluded_ones_are_marked() -> None:
    forms = [
        PageForm(method="POST", origin="https://sso.test:443", path="/in", fields=[]),
        PageForm(method="POST", origin=SITE, path="/admin/save", fields=[]),
    ]
    found = {endpoint.path: endpoint.scope_status for endpoint in _plan([_page(forms=forms)])}
    assert found == {"/": ScopeStatus.IN_SCOPE, "/admin/save": ScopeStatus.OUT_OF_SCOPE}


def test_a_form_to_another_allowed_site_is_not_listed_under_this_one() -> None:
    other = "http://pay.test:8000"
    target = RULES.target.model_copy(update={"origins": [SITE, other]})
    page = _page(forms=[PageForm(method="POST", origin=other, path="/pay", fields=["card"])])
    found = plan_endpoints(
        RULES.model_copy(update={"target": target}),
        assessment_id="asmt_1",
        tool_run_id="trn_1",
        records=[ToolRecord(line=1, page=page)],
        requests=[],
        observed_at=NOW,
    )
    assert [endpoint.path for endpoint in found] == ["/"]


def test_only_refusals_that_scope_explains_are_excused() -> None:
    asked = [
        _asked("/out", None, allowed=False, at="https://sso.test:443"),
        _asked("/admin", None, allowed=False),
        _asked("/page", None, allowed=False),  # for example: the budget is used up
        _asked("/", 200),
    ]
    assert refused_off_scope(RULES, asked) == 2


@pytest.mark.parametrize(
    ("pages", "report", "off_scope", "limitation"),
    [
        ([_page()], {}, 0, None),
        ([_page()], {"denied": 2}, 2, None),
        ([_page()], {"denied": 3}, 2, "1 denied"),
        ([_page()], {"denied": 2, "failed": 1}, 2, "1 failed"),
        ([_page()], {"denied": 1}, 0, "1 denied"),
        ([_page()], {"truncated": 1}, 0, "1 cut off"),
        ([], {}, 0, "no page of the site could be read"),
        ([_page(status=None)], {}, 0, "no page of the site could be read"),
        ([_page(), _page("/a"), _page("/b")], {}, 0, "limit of 3 pages"),
        ([_page(), _page("/d", None, too_deep=True)], {}, 0, "1 links were not followed"),
    ],
)
def test_a_crawl_says_what_it_left_out(
    pages: list[PageAnswer], report: dict[str, int], off_scope: int, limitation: str | None
) -> None:
    job = ToolJob(
        tool_run_id="trn_1",
        tool_id="katana",
        inputs=[SITE],
        requests_per_second=5,
        concurrency=2,
        timeout_seconds=60,
        max_output_bytes=1000,
        crawl=CrawlLimits(allowed_paths=["/"], excluded_paths=[], max_depth=5, max_pages=3),
    )
    counts = dict.fromkeys(
        ("completed", "denied", "unresolved", "failed", "truncated", "unrecorded"), 0
    )
    result = ToolJobResult(
        tool_run_id="trn_1",
        tool_version=TOOL_BUILDS["katana"].version,
        image_digest=TOOL_BUILDS["katana"].image_digest,
        outcome=RunnerOutcome.EXITED,
        exit_code=0,
        started_at=NOW,
        finished_at=NOW,
        output_sha256=EMPTY_SHA256,
        records=[ToolRecord(line=line, page=page) for line, page in enumerate(pages, 1)],
        gateway_report=GatewayReport.model_validate(
            {"grant_id": "grt_1", "complete": not report} | counts | report
        ),
    )
    outcome = judge(job, result, grant_id="grt_1", active=True, off_scope=off_scope)
    if limitation is None:
        assert (outcome.status, outcome.limitation) == (ToolRunStatus.SUCCEEDED, None)
    else:
        assert outcome.status is ToolRunStatus.PARTIAL
        assert limitation in str(outcome.limitation)
