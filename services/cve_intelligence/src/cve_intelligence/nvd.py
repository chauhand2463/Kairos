"""Read the records of the NVD CVE API 2.0. Pure code, no I/O (ADR 021)."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator
from datetime import UTC, date, datetime
from typing import Any

from contracts.cve import CveFacts, CveRecord, VersionRange
from contracts.enums import SeverityRating
from cve_intelligence.versions import readable

_CPE_PART = re.compile(r"(?<!\\):")
# The newest scale that a record has.
_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
_MAX_DESCRIPTION = 8000
_MAX_REQUIRES = 20


class DownloadFailed(RuntimeError):
    """The records of a product could not be read completely."""


class UnreadableRecord(ValueError):
    """A record that does not look like the API's documented format."""


def read_record(item: dict[str, Any], product: str, cpes: Collection[str]) -> CveRecord | None:
    """One entry of ``vulnerabilities`` for a product, known to NVD as ``cpes``.

    None when the CVE is rejected, or affects something else that merely runs
    together with the product.
    """

    try:
        cve = item["cve"]
        if cve["vulnStatus"] == "Rejected":
            return None
        found = _affected(cve.get("configurations", []), cpes)
        if found is None:
            return None
        ranges, requires = found
        return CveRecord(facts=_facts(cve), product=product, ranges=ranges, requires=requires)
    except (KeyError, TypeError, IndexError, AttributeError, ValueError) as error:
        name = item.get("cve", {}).get("id", "?") if isinstance(item, dict) else "?"
        raise UnreadableRecord(f"{str(name)[:40]}: {type(error).__name__}") from error


def _facts(cve: dict[str, Any]) -> CveFacts:
    text = next(entry["value"] for entry in cve["descriptions"] if entry["lang"] == "en")
    severity, score, version = _score(cve.get("metrics", {}))
    exploited = cve.get("cisaExploitAdd")
    tags = {tag for entry in cve.get("cveTags", []) for tag in entry.get("tags", [])}
    return CveFacts(
        cve_id=cve["id"],
        description=" ".join(text.split())[:_MAX_DESCRIPTION],
        severity=severity,
        cvss_score=score,
        cvss_version=version,
        published_at=_time(cve["published"]),
        modified_at=_time(cve["lastModified"]),
        known_exploited_since=date.fromisoformat(exploited) if exploited else None,
        disputed="disputed" in tags,
    )


def _time(text: str) -> datetime:
    """NVD writes UTC without saying so."""

    value = datetime.fromisoformat(text)
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _score(metrics: dict[str, Any]) -> tuple[SeverityRating | None, float | None, str | None]:
    for name in _METRICS:
        entries = metrics.get(name)
        if not entries:
            continue
        entry = next((item for item in entries if item.get("type") == "Primary"), entries[0])
        data = entry["cvssData"]
        # Version 2 keeps the word next to the data and has no "critical".
        word = data.get("baseSeverity") or entry.get("baseSeverity")
        severity = SeverityRating.INFO if word == "NONE" else SeverityRating(word) if word else None
        return severity, float(data["baseScore"]), str(data["version"])
    return None, None, None


def _affected(
    configurations: list[dict[str, Any]], cpes: Collection[str]
) -> tuple[list[VersionRange], list[str]] | None:
    ranges: dict[VersionRange, None] = {}
    alone = False
    requires: dict[str, None] = {}
    named = False
    for configuration in configurations:
        nodes = configuration["nodes"]
        mine = [
            match
            for node in nodes
            for match in node["cpeMatch"]
            if match["vulnerable"] and _product(match["criteria"]) in cpes
        ]
        if not mine:
            continue
        named = True
        if configuration.get("negate") or any(node.get("negate") for node in nodes):
            continue  # "every version but these" does not fit into a range
        ranges |= dict.fromkeys(found for match in mine for found in _range(match))
        others = dict.fromkeys(_required(configuration, cpes))
        alone = alone or not others
        requires |= others
    if not named:
        return None
    return list(ranges), [] if alone else list(requires)[:_MAX_REQUIRES]


def _required(configuration: dict[str, Any], cpes: Collection[str]) -> Iterator[str]:
    nodes = configuration["nodes"]
    for node in nodes:
        names = [_product(match["criteria"]) for match in node["cpeMatch"]]
        mine = any(name in cpes for name in names)
        together = node["operator"] == "AND" if mine else configuration.get("operator") == "AND"
        if together:
            yield from (name for name in names if name not in cpes)


def _fields(criteria: str) -> list[str]:
    fields = _CPE_PART.split(criteria)
    if len(fields) != 13:
        raise ValueError("not a CPE 2.3 name")
    return fields


def _product(criteria: str) -> str:
    fields = _fields(criteria)
    return f"{fields[3]}:{fields[4]}"


def _range(match: dict[str, Any]) -> Iterator[VersionRange]:
    """No range when the entry names no version, or one that cannot be compared."""

    _, _, _, _, _, version, update, *_ = _fields(match["criteria"])
    if version == "-":
        return
    if version != "*":
        exact = version.replace("\\", "")
        if update not in {"*", "-"}:
            exact = f"{exact}-{update}".replace("\\", "")
        if readable(exact):
            yield VersionRange(start=exact, end=exact)
        return
    start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
    end = match.get("versionEndIncluding") or match.get("versionEndExcluding")
    if all(bound is None or readable(bound) for bound in (start, end)):
        yield VersionRange(
            start=start,
            start_included="versionStartExcluding" not in match,
            end=end,
            end_included="versionEndExcluding" not in match,
        )
