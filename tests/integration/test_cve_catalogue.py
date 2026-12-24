"""The local CVE list on PostgreSQL, and what an assessment sees of it (ADR 021)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cve_intelligence.catalogue import possible_cves, update_catalogue
from cve_intelligence.nvd import DownloadFailed
from sqlalchemy import Engine

from aihacker_database import UnitOfWorkFactory, make_session_factory
from contracts.cve import TechnologyCves
from contracts.enums import CveCheckStatus

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
ITEMS = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures" / "nvd_nginx.json").read_text("utf-8")
)["vulnerabilities"]
SITE = "https://app.example.test:443"


class _Source:
    def __init__(self, items: list[dict[str, Any]] | None) -> None:
        self.items = items
        self.asked: list[str] = []

    def fetch(self, cpe: str) -> list[dict[str, Any]]:
        self.asked.append(cpe)
        if self.items is None:
            raise DownloadFailed("offline")
        return self.items


@pytest.fixture
def factory(migrated_engine: Engine) -> UnitOfWorkFactory:
    return UnitOfWorkFactory(make_session_factory(migrated_engine))


def _update(factory: UnitOfWorkFactory, source: _Source, now: datetime = NOW) -> list[str]:
    return update_catalogue(factory, source, products=["nginx"], now=lambda: now)


def _check(
    factory: UnitOfWorkFactory, name: str, version: str | None, now: datetime = NOW
) -> TechnologyCves:
    with factory() as unit:
        [item] = possible_cves(unit, [(name, version, SITE)], now)
    return item


def test_an_announced_version_leads_to_possible_cves(factory: UnitOfWorkFactory) -> None:
    source = _Source(ITEMS)
    assert _update(factory, source) == []
    found = _check(factory, "nginx", "1.25.2")
    assert (found.status, found.total) == (CveCheckStatus.CHECKED, 2)
    # Exploited in the wild comes first, whatever the scores are.
    assert [cve.facts.cve_id for cve in found.cves] == ["CVE-2023-44487", "CVE-2025-23419"]
    assert found.list_updated_at == NOW
    assert not found.list_is_old
    assert _check(factory, "nginx", "1.25", NOW + timedelta(days=31)).list_is_old
    fixed = _check(factory, "nginx", "1.29.0")
    assert (fixed.status, fixed.total) == (CveCheckStatus.CHECKED, 0)


@pytest.mark.parametrize(
    ("name", "version", "status"),
    [
        ("nginx", None, CveCheckStatus.NO_VERSION),
        ("nginx", "latest", CveCheckStatus.UNREADABLE_VERSION),
        ("home made", "1.0", CveCheckStatus.UNKNOWN_PRODUCT),
        ("php", "8.1.2", CveCheckStatus.NO_DATA),
    ],
)
def test_what_was_not_compared_says_why(
    factory: UnitOfWorkFactory, name: str, version: str | None, status: CveCheckStatus
) -> None:
    _update(factory, _Source(ITEMS))
    item = _check(factory, name, version)
    assert (item.status, item.total, item.list_updated_at) == (status, 0, None)


@pytest.mark.parametrize("items", [None, [], [{"cve": {}}]])
def test_a_failed_update_keeps_the_old_list_and_its_date(
    factory: UnitOfWorkFactory, items: list[dict[str, Any]] | None
) -> None:
    _update(factory, _Source(ITEMS))
    later = NOW + timedelta(days=2)
    assert _update(factory, _Source(items), later) == ["nginx"]
    found = _check(factory, "nginx", "1.25.2", later)
    assert (found.total, found.list_updated_at) == (2, NOW)


def test_an_update_replaces_the_product_and_skips_what_is_fresh(
    factory: UnitOfWorkFactory,
) -> None:
    _update(factory, _Source(ITEMS))
    again = _Source(ITEMS[:1])
    assert _update(factory, again, NOW + timedelta(hours=1)) == []
    assert again.asked == []
    assert _update(factory, again, NOW + timedelta(days=2)) == []
    assert again.asked
    with factory() as unit:
        assert len(unit.cves.ranges("nginx")) == 1
