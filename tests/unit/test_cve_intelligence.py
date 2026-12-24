"""Reading NVD records and comparing versions with them (ADR 021)."""

from __future__ import annotations

import copy
import json
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
from cve_intelligence.collector import NVD_URL, NvdCollector
from cve_intelligence.nvd import DownloadFailed, UnreadableRecord, read_record
from cve_intelligence.products import PRODUCTS
from cve_intelligence.versions import is_affected, parse_version

from contracts.asm import canonical_asset_key
from contracts.cve import CveRecord, VersionRange
from contracts.enums import AssetKind, SeverityRating, VerificationLevel

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "nvd_nginx.json"
RECORDS = {
    item["cve"]["id"]: item for item in json.loads(FIXTURE.read_text("utf-8"))["vulnerabilities"]
}
NGINX = ("f5:nginx", "nginx:nginx")


def _read(item: dict[str, Any], cpes: tuple[str, ...] = NGINX) -> CveRecord:
    record = read_record(item, "nginx", cpes)
    assert record is not None
    return record


def _affects(record: CveRecord, text: str) -> bool:
    version = parse_version(text)
    assert version is not None
    return any(is_affected(version, found) for found in record.ranges)


@pytest.mark.parametrize(
    ("version", "start", "end", "affected"),
    [
        ("1.25.3", "1.25.3", "1.25.3", True),
        ("1.25.3", "1.9.0", "1.25.10", True),  # numbers, not text
        ("1.25.3", None, "1.25.2", False),
        ("1.25.3", "1.25.4", None, False),
        ("1.25.3", None, None, True),
        ("8.0.0", "8", "8.0", True),
        ("v2.4.49 (Ubuntu)", "2.4.49", "2.4.49", True),
        ("7.4.3-4ubuntu2.18", "7.4.3", "7.4.3", True),
        ("1.0.2k", "1.0.2", "1.0.2j", False),
        ("1.0.2k", "1.0.2", "1.0.2za", True),
        ("5.0.0-rc1", "5.0.0", None, False),
        ("5.0.0-beta2", "5.0.0-alpha9", "5.0.0-rc1", True),
        ("4.0.0-p2", "4.0.0", "4.0.0-p1", False),
        # Part of a number may be any version of that branch.
        ("2.4", "2.4.49", "2.4.50", True),
        ("2.4", "2.5.0", None, False),
        ("2.4", None, "2.3.9", False),
        ("8", "8.1.0", "8.1.4", True),
        # The numbering of another edition says nothing about this one.
        ("1.25.3", "r22", "r27", False),
    ],
)
def test_versions_are_compared_as_vendors_mean_them(
    version: str, start: str | None, end: str | None, affected: bool
) -> None:
    parsed = parse_version(version)
    assert parsed is not None
    assert is_affected(parsed, VersionRange(start=start, end=end)) is affected


def test_excluded_bounds_are_excluded() -> None:
    fixed = parse_version("1.26.3")
    assert fixed is not None
    assert not is_affected(fixed, VersionRange(end="1.26.3", end_included=False))
    assert not is_affected(fixed, VersionRange(start="1.26.3", start_included=False))


@pytest.mark.parametrize("text", ["", "r22", "latest", "x.1"])
def test_a_version_without_a_number_is_not_guessed(text: str) -> None:
    assert parse_version(text) is None


def test_real_records_keep_their_facts() -> None:
    record = _read(RECORDS["CVE-2025-23419"])
    assert (record.facts.severity, record.facts.cvss_score) == (SeverityRating.MEDIUM, 5.3)
    assert record.facts.verification_level is VerificationLevel.DOCUMENTATION_ONLY
    assert record.facts.published_at.tzinfo is not None
    answers = {text: _affects(record, text) for text in ("1.25.3", "1.26.3", "1.27.3", "1.11.3")}
    assert answers == {"1.25.3": True, "1.26.3": False, "1.27.3": True, "1.11.3": False}


def test_an_exploited_cve_says_so_and_other_products_are_left_out() -> None:
    record = _read(RECORDS["CVE-2023-44487"])
    assert record.facts.known_exploited_since == date(2023, 10, 10)
    assert _affects(record, "1.25.2")
    assert not _affects(record, "1.25.3")


def _changed(**changes: object) -> dict[str, Any]:
    item: dict[str, Any] = copy.deepcopy(RECORDS["CVE-2025-23419"])
    item["cve"] |= changes
    return item


def _match(criteria: str, *, vulnerable: bool = True) -> dict[str, object]:
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{criteria}:*:*:*:*:*:*:*"}


def _config(operator: str, *nodes: list[dict[str, object]]) -> list[dict[str, object]]:
    return [
        {
            "operator": operator,
            "nodes": [{"operator": "OR", "negate": False, "cpeMatch": node} for node in nodes],
        }
    ]


def test_a_product_that_must_be_present_too_is_named() -> None:
    windows = [_match("microsoft:windows:-", vulnerable=False)]
    both = _config("AND", [_match("f5:nginx:1.2.3")], windows)
    assert _read(_changed(configurations=both)).requires == ["microsoft:windows"]
    either = both + _config("OR", [_match("f5:nginx:1.2.4")])
    assert _read(_changed(configurations=either)).requires == [], "it is also affected alone"


def test_a_product_that_only_runs_beside_it_is_not_affected() -> None:
    beside = _config("AND", [_match("a:plugin:1.0")], [_match("f5:nginx:-", vulnerable=False)])
    assert read_record(_changed(configurations=beside), "nginx", NGINX) is None
    assert read_record(_changed(vulnStatus="Rejected"), "nginx", NGINX) is None


@pytest.mark.parametrize("version", ["-", "r30"])
def test_a_missing_version_is_kept_as_missing(version: str) -> None:
    vague = _config("OR", [_match(f"f5:nginx:{version}")])
    assert _read(_changed(configurations=vague)).ranges == []


def test_a_negated_range_is_not_turned_around() -> None:
    config = _config("OR", [_match("f5:nginx:1.2.3")])
    config[0]["negate"] = True
    assert _read(_changed(configurations=config)).ranges == []


def test_an_unknown_format_stops_the_product() -> None:
    for broken in ({}, {"cve": {"id": "CVE-2025-1"}}, _changed(published="yesterday"), "text"):
        with pytest.raises(UnreadableRecord):
            read_record(broken, "nginx", NGINX)  # type: ignore[arg-type]


def test_products_use_the_names_that_assets_have() -> None:
    for name, cpes in PRODUCTS.items():
        assert canonical_asset_key(AssetKind.TECHNOLOGY, name) == name
        assert cpes
        assert all(cpe.count(":") == 1 for cpe in cpes)


class _Nvd:
    def __init__(self, *answers: httpx.Response) -> None:
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []
        self.waits: list[float] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.answers.pop(0)

    def fetch(self) -> list[dict[str, Any]]:
        transport = httpx.MockTransport(self)
        with NvdCollector(transport=transport, sleep=self.waits.append) as collector:
            return collector.fetch("f5:nginx")


def _page(total: int, *names: str) -> httpx.Response:
    return httpx.Response(200, json={"totalResults": total, "vulnerabilities": list(names)})


def test_every_page_is_read_and_only_the_product_is_sent() -> None:
    nvd = _Nvd(_page(3, "a", "b"), httpx.Response(429), _page(3, "c"))
    names: list[Any] = nvd.fetch()
    assert names == ["a", "b", "c"]
    assert [str(request.url).split("?")[0] for request in nvd.requests] == [NVD_URL] * 3
    assert dict(nvd.requests[-1].url.params) == {
        "virtualMatchString": "cpe:2.3:a:f5:nginx",
        "resultsPerPage": "2000",
        "startIndex": "2",
    }
    assert nvd.waits[0] > 6, "NVD allows five requests in thirty seconds"
    assert nvd.waits[1] >= 30


@pytest.mark.parametrize(
    "answers",
    [
        [_page(3, "a"), _page(3)],
        [httpx.Response(404)],
        [httpx.Response(503)] * 4,
        [httpx.Response(200, text="<html>")],
        [httpx.Response(200, json=[])],
        [httpx.Response(302, headers={"Location": "https://elsewhere.test/"})],
    ],
)
def test_an_incomplete_download_is_an_error(answers: list[httpx.Response]) -> None:
    nvd = _Nvd(*answers)
    with pytest.raises(DownloadFailed):
        nvd.fetch()
    assert not nvd.answers
