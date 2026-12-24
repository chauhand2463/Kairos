"""Download CVE records from NVD (ADR 021).

The only address is the constant below, and the only things ever sent are the
product names of ``products.py``. Nothing about a target can reach this module.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from types import TracebackType
from typing import Any, Self

import httpx

from cve_intelligence.nvd import DownloadFailed

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD allows five requests in thirty seconds without a key.
_SECONDS_BETWEEN = 6.5
_WAIT_AFTER_REFUSAL = 30.0
_ATTEMPTS = 4
_PAGE_SIZE = 2000
_MAX_PAGES = 20
_TRY_AGAIN = frozenset({403, 429, 500, 502, 503, 504})


class NvdCollector:
    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = httpx.Client(
            transport=transport,
            timeout=90,
            follow_redirects=False,
            headers={"User-Agent": "cve-catalogue-update"},
        )
        self._sleep = sleep
        self._first = True

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._client.close()

    def fetch(self, cpe: str) -> list[dict[str, Any]]:
        """Every record that names ``vendor:product``, or an exception."""

        found: list[dict[str, Any]] = []
        for _ in range(_MAX_PAGES):
            page = self._page(cpe, len(found))
            try:
                items, total = page["vulnerabilities"], int(page["totalResults"])
                found.extend(items)
            except (KeyError, TypeError, ValueError) as error:
                raise DownloadFailed(f"{cpe}: unexpected answer from NVD") from error
            if len(found) >= total:
                return found
            if not items:
                break
        raise DownloadFailed(f"{cpe}: NVD sent {len(found)} records and then stopped")

    def _page(self, cpe: str, start: int) -> dict[str, Any]:
        reason = ""
        for attempt in range(_ATTEMPTS):
            if not self._first:
                self._sleep(_WAIT_AFTER_REFUSAL * attempt or _SECONDS_BETWEEN)
            self._first = False
            try:
                response = self._client.get(
                    NVD_URL,
                    params={
                        "virtualMatchString": f"cpe:2.3:a:{cpe}",
                        "resultsPerPage": _PAGE_SIZE,
                        "startIndex": start,
                    },
                )
                if response.status_code == 200:
                    page = response.json()
                    if isinstance(page, dict):
                        return page
                    raise DownloadFailed(f"{cpe}: unexpected answer from NVD")
                reason = f"status {response.status_code}"
                if response.status_code not in _TRY_AGAIN:
                    break
            except httpx.HTTPError as error:
                reason = type(error).__name__
            except ValueError as error:
                raise DownloadFailed(f"{cpe}: NVD did not answer with JSON") from error
        raise DownloadFailed(f"{cpe}: {reason}")
