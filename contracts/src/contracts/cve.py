"""What a public vulnerability list says about a product (ADR 021).

A version that matches a CVE is a lead, never a finding: nobody has tested it.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Literal

from pydantic import Field, field_validator

from contracts.base import ContractModel
from contracts.enums import CveCheckStatus, SeverityRating, VerificationLevel
from contracts.validation import require_aware_datetime

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")
MAX_LISTED_CVES = 100


class VersionRange(ContractModel):
    """Affected versions from ``start`` to ``end``. No bounds means every version."""

    start: str | None = Field(default=None, min_length=1, max_length=100)
    start_included: bool = True
    end: str | None = Field(default=None, min_length=1, max_length=100)
    end_included: bool = True


class CveFacts(ContractModel):
    """One CVE as its source describes it."""

    cve_id: str
    description: str = Field(min_length=1, max_length=8000)
    source: Literal["NVD"] = "NVD"
    # Raised only by the platform's own lab work, never by reading a list.
    verification_level: VerificationLevel = VerificationLevel.DOCUMENTATION_ONLY
    severity: SeverityRating | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_version: str | None = Field(default=None, max_length=10)
    published_at: datetime
    modified_at: datetime
    # When CISA listed it as exploited in the wild.
    known_exploited_since: date | None = None
    disputed: bool = False

    @field_validator("cve_id")
    @classmethod
    def _validate_cve_id(cls, value: str) -> str:
        if not CVE_ID_PATTERN.fullmatch(value):
            raise ValueError("not a CVE id")
        return value

    @field_validator("published_at", "modified_at")
    @classmethod
    def _validate_times(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class CveRecord(ContractModel):
    """A CVE and the versions of one product that it affects."""

    facts: CveFacts
    product: str = Field(min_length=1, max_length=200)
    # Empty when the source names the product but no usable version.
    ranges: list[VersionRange] = Field(default_factory=list, max_length=5000)
    # Other products that must be present too, as ``vendor:product``.
    requires: list[str] = Field(default_factory=list, max_length=20)


class PossibleCve(ContractModel):
    """A CVE whose affected versions include the version a server announced."""

    facts: CveFacts
    requires: list[str] = Field(default_factory=list, max_length=20)


class TechnologyCves(ContractModel):
    """The result for one technology and version. Only ``CHECKED`` was compared."""

    technology: str = Field(min_length=1, max_length=200)
    version: str | None = Field(default=None, max_length=200)
    origins: list[str] = Field(min_length=1)
    status: CveCheckStatus
    # "2.4" may be any 2.4.x, so the list holds the CVEs of all of them.
    version_is_partial: bool = False
    # The most serious ones, at most ``MAX_LISTED_CVES``; ``total`` counts all.
    cves: list[PossibleCve] = Field(default_factory=list, max_length=MAX_LISTED_CVES)
    total: int = Field(default=0, ge=0)
    # CVEs of this product whose affected versions the source does not state.
    without_versions: int = Field(default=0, ge=0)
    list_updated_at: datetime | None = None
    list_is_old: bool = False
