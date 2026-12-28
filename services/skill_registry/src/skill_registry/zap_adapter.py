"""Offline parser for ZAP Automation Framework / traditional JSON reports.

Parsing is pure and deterministic: it reads a report the platform already
holds as evidence, never a socket or a live ZAP instance. Alerts without a
positive CWE are skipped rather than guessed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from contracts.tool import ToolIssue
from skill_registry.tools import severity_from_label

DEFAULT_LIMIT = 5000
_CONFIDENCE = {"high": "PROBABLE", "medium": "PROBABLE", "low": "SUSPECTED"}


@dataclass(frozen=True, slots=True)
class ZapParseResult:
    issues: tuple[ToolIssue, ...]
    skipped: int

    @property
    def issue_count(self) -> int:
        return len(self.issues)


def _iter_alerts(report: dict[str, Any]) -> Iterator[tuple[dict[str, Any], str | None]]:
    site = report.get("site")
    if isinstance(site, list):
        for entry in site:
            if not isinstance(entry, dict):
                continue
            fallback = entry.get("@name") if isinstance(entry.get("@name"), str) else None
            alerts = entry.get("alerts")
            if isinstance(alerts, list):
                for alert in alerts:
                    if isinstance(alert, dict):
                        yield alert, fallback
        return
    sites = report.get("sites")
    if isinstance(sites, list):
        for entry in sites:
            if not isinstance(entry, dict):
                continue
            fallback = entry.get("name") or entry.get("url")
            alerts = entry.get("alerts")
            if isinstance(alerts, list):
                for alert in alerts:
                    if isinstance(alert, dict):
                        yield alert, fallback if isinstance(fallback, str) else None
        return
    alerts = report.get("alerts")
    if isinstance(alerts, list):
        for alert in alerts:
            if isinstance(alert, dict):
                yield alert, None


def _text(value: Any, *, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    if not slug or not slug[0].isalpha():
        slug = f"zap_{slug}" if slug else "zap_alert"
    return slug[:80]


def _cwe(alert: dict[str, Any]) -> str | None:
    raw = alert.get("cweid")
    if not isinstance(raw, (int, str)):
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return f"CWE-{value}" if value > 0 else None


def _risk(alert: dict[str, Any]) -> str | None:
    raw = alert.get("risk") or alert.get("riskdesc")
    if not isinstance(raw, str) or not raw.strip():
        return None
    return raw.strip().split(" ", 1)[0]


def parse_zap_report(
    report: dict[str, Any], *, tool_id: str = "zap", limit: int = DEFAULT_LIMIT
) -> ZapParseResult:
    """Normalize ZAP alerts into ``ToolIssue`` values; never invent a finding."""

    if limit <= 0:
        raise ValueError("limit must be positive")
    issues: list[ToolIssue] = []
    skipped = 0
    for alert, fallback_url in _iter_alerts(report):
        if len(issues) >= limit:
            break
        url = alert.get("url") or alert.get("uri") or fallback_url
        title = _text(alert.get("alert") or alert.get("name"), limit=300)
        severity = severity_from_label(_risk(alert) or "")
        cwe = _cwe(alert)
        if (
            not isinstance(url, str)
            or not url.startswith(("http://", "https://"))
            or not title
            or severity is None
            or cwe is None
        ):
            skipped += 1
            continue
        plugin = alert.get("pluginid")
        check_id = (
            f"zap_plugin_{plugin}"
            if isinstance(plugin, (int, str)) and str(plugin).strip().isdigit()
            else _slug(title)
        )
        confidence = _CONFIDENCE.get(_text(alert.get("confidence"), limit=20).lower(), "PROBABLE")
        parameter = alert.get("param")
        raw_method = alert.get("method")
        method = (
            raw_method.strip().upper()
            if isinstance(raw_method, str) and raw_method.strip()
            else "GET"
        )
        try:
            issues.append(
                ToolIssue(
                    tool_id=tool_id,
                    check_id=check_id,
                    title=title,
                    severity=severity,
                    confidence=confidence,
                    url=url,
                    method=method,
                    parameter=parameter if isinstance(parameter, str) and parameter else None,
                    cwe=cwe,
                    description=_text(alert.get("description") or alert.get("desc"), limit=4000),
                    remediation=_text(alert.get("solution"), limit=4000),
                    evidence_excerpt=_text(
                        alert.get("evidence") or alert.get("attack"), limit=2000
                    ),
                )
            )
        except ValueError:
            skipped += 1
    return ZapParseResult(issues=tuple(issues), skipped=skipped)
