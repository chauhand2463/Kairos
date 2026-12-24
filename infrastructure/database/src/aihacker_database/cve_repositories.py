"""The local copy of public CVE lists (ADR 021)."""

from __future__ import annotations

import builtins
from collections.abc import Collection, Iterable
from datetime import datetime
from itertools import batched
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aihacker_database import models
from contracts.cve import CveFacts, CveRecord

_BATCH = 500


class CveRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def replace_product(self, product: str, records: Iterable[CveRecord], now: datetime) -> None:
        """Store a complete download of one product in place of the last one."""

        listed, versions = models.CveProduct, models.CveProductRange
        self._session.execute(
            insert(listed)
            .values(product=product, updated_at=now)
            .on_conflict_do_update(index_elements=[listed.product], set_={"updated_at": now})
        )
        self._session.execute(delete(versions).where(versions.product == product))
        table = models.CveRecord
        # Sorted, so that two updates at once cannot wait for each other's rows.
        for batch in batched(sorted(records, key=lambda item: item.facts.cve_id), _BATCH):
            facts = insert(table).values(
                [
                    {
                        "cve_id": item.facts.cve_id,
                        "description": item.facts.description,
                        "facts": item.facts.model_dump(mode="json"),
                        "affected_versions": [],
                        "fixed_versions": [],
                        "preconditions": {},
                        "references": [],
                        "verification": {},
                    }
                    for item in batch
                ]
            )
            self._session.execute(
                facts.on_conflict_do_update(
                    index_elements=[table.cve_id],
                    set_={
                        "description": facts.excluded.description,
                        "facts": facts.excluded.facts,
                        "updated_at": now,
                    },
                )
            )
            self._session.execute(
                insert(versions).values(
                    [
                        {
                            "product": product,
                            "cve_id": item.facts.cve_id,
                            "ranges": [found.model_dump(mode="json") for found in item.ranges],
                            "requires": item.requires,
                        }
                        for item in batch
                    ]
                )
            )

    def updated_at(self, products: Collection[str]) -> dict[str, datetime]:
        """When each product was downloaded. Missing means never."""

        table = models.CveProduct
        rows = self._session.execute(
            select(table.product, table.updated_at).where(table.product.in_(products))
        )
        return {product: at for product, at in rows}

    def ranges(self, product: str) -> builtins.list[tuple[str, builtins.list[Any], list[str]]]:
        """CVE id, affected versions and required products, as stored."""

        table = models.CveProductRange
        rows = self._session.execute(
            select(table.cve_id, table.ranges, table.requires)
            .where(table.product == product)
            .order_by(table.cve_id)
        )
        return [(cve_id, ranges, requires) for cve_id, ranges, requires in rows]

    def facts(self, cve_ids: Collection[str]) -> dict[str, CveFacts]:
        table = models.CveRecord
        rows = self._session.execute(
            select(table.cve_id, table.facts).where(table.cve_id.in_(cve_ids))
        )
        return {cve_id: CveFacts.model_validate(facts) for cve_id, facts in rows}
