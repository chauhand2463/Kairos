"""Knowledge ingestion: refresh the local knowledge base from public sources.

Today that is the CVE catalogue (ADR 021): products are downloaded from NVD
and stored locally. Nothing about an assessment target ever reaches this
service; only the fixed product vocabulary of ``cve_intelligence.products``.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from cve_intelligence.catalogue import update_catalogue
from cve_intelligence.collector import NvdCollector
from cve_intelligence.products import PRODUCTS

__all__ = ["IngestionReport", "main", "refresh_cve_catalogue"]


@dataclass(frozen=True, slots=True)
class IngestionReport:
    """Terminal record of one refresh run; failures are named, never silent."""

    refreshed: tuple[str, ...]
    failed: tuple[str, ...]
    skipped: int
    finished_at: datetime

    @property
    def ok(self) -> bool:
        return not self.failed


def refresh_cve_catalogue(
    database_url: str,
    *,
    products: Iterable[str] | None = None,
    source: Callable[[], NvdCollector] | None = None,
    now: Callable[[], datetime] | None = None,
    report: Callable[[str], None] = lambda _line: None,
) -> IngestionReport:
    """Bring every named product up to date. Returns which products failed."""

    from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory

    engine = make_engine(database_url)
    factory = UnitOfWorkFactory(make_session_factory(engine))
    names = list(products) if products is not None else list(PRODUCTS)
    clock = now or (lambda: datetime.now(UTC))
    skipped = 0

    def _report(line: str) -> None:
        nonlocal skipped
        if "already up to date" in line:
            skipped += 1
        report(line)

    def _open() -> NvdCollector:
        return source() if source is not None else NvdCollector()

    try:
        with _open() as collector:
            failed = update_catalogue(
                factory,
                collector,
                products=names,
                now=clock,
                report=_report,
            )
    finally:
        engine.dispose()
    refreshed = [name for name in names if name not in failed]
    return IngestionReport(
        refreshed=tuple(refreshed),
        failed=tuple(failed),
        skipped=skipped,
        finished_at=clock(),
    )


def main(argv: list[str] | None = None) -> int:
    """CLI: ``kairos-knowledge-refresh`` refreshes the CVE catalogue."""

    parser = argparse.ArgumentParser(prog="kairos-knowledge-refresh")
    parser.add_argument(
        "--database-url",
        default=None,
        help="defaults to AIHACKER_DATABASE_URL",
    )
    parser.add_argument(
        "--products",
        default="",
        help="comma-separated subset of the product vocabulary (default: all)",
    )
    args = parser.parse_args(argv)
    import os

    database_url = args.database_url or os.environ.get("AIHACKER_DATABASE_URL")
    if not database_url:
        print("AIHACKER_DATABASE_URL is required", file=sys.stderr)
        return 2
    names = [name.strip() for name in args.products.split(",") if name.strip()]
    report = refresh_cve_catalogue(database_url, products=names or None)
    print(
        f"refreshed={len(report.refreshed)} skipped={report.skipped} failed={len(report.failed)}"
    )
    if report.failed:
        for name in report.failed:
            print(f"FAILED: {name}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
