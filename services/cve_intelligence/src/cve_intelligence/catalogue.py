"""Keep the local CVE list, and compare technologies with it (ADR 021)."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from aihacker_database import UnitOfWork, UnitOfWorkFactory
from contracts.cve import (
    MAX_LISTED_CVES,
    CveFacts,
    CveRecord,
    PossibleCve,
    TechnologyCves,
    VersionRange,
)
from contracts.enums import CveCheckStatus
from cve_intelligence.nvd import DownloadFailed, UnreadableRecord, read_record
from cve_intelligence.products import PRODUCTS
from cve_intelligence.versions import Version, is_affected, parse_version

# An update that was interrupted goes on where it stopped.
FRESH_FOR = timedelta(hours=24)
OLD_AFTER = timedelta(days=30)


class Source(Protocol):
    def fetch(self, cpe: str) -> list[dict[str, Any]]: ...


def update_catalogue(
    factory: UnitOfWorkFactory,
    source: Source,
    *,
    products: Iterable[str] = PRODUCTS,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    report: Callable[[str], None] = lambda line: None,
) -> list[str]:
    """Download every product that is not fresh. Returns the names that failed.

    A product is replaced as a whole or not at all, so a failure keeps the old list
    with its old date.
    """

    names = list(products)
    with factory() as unit:
        known = unit.cves.updated_at(names)
    failed = []
    for index, name in enumerate(names, 1):
        prefix = f"[{index}/{len(names)}] {name}:"
        if name in known and now() - known[name] < FRESH_FOR:
            report(f"{prefix} already up to date")
            continue
        try:
            records = _download(source, name)
        except (DownloadFailed, UnreadableRecord) as error:
            failed.append(name)
            report(f"{prefix} FAILED, {error}")
            continue
        with factory() as unit:
            unit.cves.replace_product(name, records, now())
        report(f"{prefix} {len(records)} CVEs")
    return failed


def _download(source: Source, name: str) -> list[CveRecord]:
    cpes = PRODUCTS[name]
    records: dict[str, CveRecord] = {}
    for cpe in cpes:
        for item in source.fetch(cpe):
            record = read_record(item, name, cpes)
            if record is not None:
                records[record.facts.cve_id] = record
    if not records:
        # Every listed product had CVEs. None at all means that NVD renamed it, and
        # an empty list would look like a clean result.
        raise DownloadFailed("NVD knows no CVE under this name any more")
    return list(records.values())


def possible_cves(
    unit: UnitOfWork, seen: Iterable[tuple[str, str | None, str]], now: datetime
) -> list[TechnologyCves]:
    """Compare (technology, version, origin) with the local list."""

    origins: dict[tuple[str, str | None], list[str]] = {}
    for name, version, origin in seen:
        origins.setdefault((name, version), []).append(origin)
    # A version from one place makes "version unknown" elsewhere no less unknown.
    updated = unit.cves.updated_at({name for name, _ in origins})
    checked = [
        _check(unit, name, version, where, updated.get(name), now)
        for (name, version), where in origins.items()
    ]
    return sorted(checked, key=_importance)


def _check(
    unit: UnitOfWork,
    name: str,
    announced: str | None,
    origins: list[str],
    updated_at: datetime | None,
    now: datetime,
) -> TechnologyCves:
    version = parse_version(announced) if announced else None
    status = CveCheckStatus.CHECKED
    if name not in PRODUCTS:
        status = CveCheckStatus.UNKNOWN_PRODUCT
    elif not announced:
        status = CveCheckStatus.NO_VERSION
    elif version is None:
        status = CveCheckStatus.UNREADABLE_VERSION
    elif updated_at is None:
        status = CveCheckStatus.NO_DATA
    if status is not CveCheckStatus.CHECKED or version is None or updated_at is None:
        return TechnologyCves(technology=name, version=announced, origins=origins, status=status)

    matched: dict[str, list[str]] = {}
    without_versions = 0
    for cve_id, ranges, requires in unit.cves.ranges(name):
        without_versions += not ranges
        if any(_holds(version, stored) for stored in ranges):
            matched[cve_id] = requires
    facts = sorted(unit.cves.facts(matched).values(), key=_seriousness)
    return TechnologyCves(
        technology=name,
        version=announced,
        origins=origins,
        status=status,
        version_is_partial=version.is_partial,
        cves=[
            PossibleCve(facts=fact, requires=matched[fact.cve_id])
            for fact in facts[:MAX_LISTED_CVES]
        ],
        total=len(facts),
        without_versions=without_versions,
        list_updated_at=updated_at,
        list_is_old=now - updated_at > OLD_AFTER,
    )


def _holds(version: Version, stored: dict[str, Any]) -> bool:
    # Validated when it was stored; thousands of them are read for one page.
    return is_affected(version, VersionRange.model_construct(**stored))


def _seriousness(facts: CveFacts) -> tuple[bool, float, float]:
    return (
        facts.known_exploited_since is None,
        -(facts.cvss_score or 0.0),
        -facts.published_at.timestamp(),
    )


def _importance(item: TechnologyCves) -> tuple[bool, tuple[bool, float, float], str, str]:
    first = _seriousness(item.cves[0].facts) if item.cves else (True, 1.0, 0.0)
    return not item.cves, first, item.technology, item.version or ""
