"""OWASP ZAP Automation Framework report parser and normalized alerts.

Parses ZAP Automation Framework JSON reports (and the traditional
``site``/``sites``/``alerts`` shapes) into normalized ``ZapAlert`` records that
can be persisted as evidence and converted into findings. Alerts without a
positive CWE are skipped rather than guessed.

This module does not start ZAP or expose a ZAP API. It parses report bytes the
platform has already received (e.g. from a worker-side ZAP runner through the
egress proxy).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ZapAlert:
    """One normalized ZAP alert."""

    alert_id: str
    plugin_id: str
    name: str
    risk: str
    confidence: str
    description: str
    cwe: str | None
    url: str
    method: str
    parameter: str | None
    evidence: str
    reference: str | None
    source: str  # automation-framework | traditional
    raw: dict[str, Any]


def _first_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return str(value)


def _parse_cwe(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"0", "none", "n/a", "null"}:
        return None
    return text


def _normalize_alert(raw: dict[str, Any], source: str) -> ZapAlert | None:
    plugin_id = _first_text(raw.get("pluginId") or raw.get("plugin_id") or "")
    name = _first_text(raw.get("name") or raw.get("alert") or "")
    risk = _first_text(raw.get("risk") or raw.get("riskid") or "").lower()
    confidence = _first_text(raw.get("confidence") or raw.get("confidenceid") or "")
    description = _first_text(raw.get("description") or "")
    cwe = _parse_cwe(raw.get("cweid") or raw.get("cwe_id") or raw.get("cwe"))
    url = _first_text(raw.get("uri") or raw.get("url") or raw.get("target") or "")
    method = _first_text(raw.get("method") or "GET").upper()
    parameter = raw.get("param") or raw.get("parameter") or None
    evidence = _first_text(raw.get("evidence") or raw.get("evidence") or "")
    reference = raw.get("reference") or raw.get("references") or None
    alert_id = _first_text(
        raw.get("id") or raw.get("alert_id") or raw.get("sourceMessageId") or f"{plugin_id}:{url}"
    )
    if not cwe:
        # The platform never guesses a classification. Skip unmapped alerts.
        return None
    return ZapAlert(
        alert_id=alert_id,
        plugin_id=plugin_id,
        name=name,
        risk=risk,
        confidence=confidence,
        description=description,
        cwe=cwe,
        url=url,
        method=method,
        parameter=parameter,
        evidence=evidence,
        reference=reference,
        source=source,
        raw=raw,
    )


def _extract_automation_alerts(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract alert objects from an Automation Framework report."""
    # Automation Framework reports carry results under ``results`` / ``alerts``
    # nested per job. Walk common shapes defensively.
    candidates: list[Any] = []
    if isinstance(report.get("results"), list):
        candidates.extend(report["results"])
    if isinstance(report.get("alerts"), list):
        candidates.extend(report["alerts"])
    for result in candidates:
        if isinstance(result, dict):
            result_alerts = result.get("alerts") or result.get("result")
            if isinstance(result_alerts, list):
                candidates.extend(result_alerts)
            elif isinstance(result_alerts, dict):
                candidates.append(result_alerts)
    unique: list[dict[str, Any]] = []
    seen: set[str] = set()
    for alert in candidates:
        if isinstance(alert, dict):
            key = alert.get("id") or alert.get("pluginId") or alert.get("name")
            if not isinstance(key, str) or key in seen:
                continue
            seen.add(key)
            unique.append(alert)
    return unique


def _extract_traditional_alerts(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract alerts from a traditional ZAP ``site``/``sites``/``alerts`` shape."""

    alerts: list[dict[str, Any]] = []
    sites = report.get("site") or report.get("sites") or []
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        if not isinstance(site, dict):
            continue
        site_alerts = site.get("alerts") or []
        if isinstance(site_alerts, dict):
            site_alerts = [site_alerts]
        if isinstance(site_alerts, list):
            alerts.extend(site_alerts)
    return alerts


def parse_zap_report(report_bytes: bytes) -> list[ZapAlert]:
    """Parse ZAP report bytes into normalized alerts.

    Supports Automation Framework JSON and traditional ZAP report shapes.
    Alerts without a CWE are skipped.
    """

    try:
        report = json.loads(report_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"ZAP report is not valid JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise ValueError("ZAP report root must be a JSON object")

    alerts: list[ZapAlert] = []
    # Detect Automation Framework by the presence of top-level job/plan keys.
    if any(key in report for key in ("results", "plan", "jobs", "automation")):
        source = "automation-framework"
        raw_alerts = _extract_automation_alerts(report)
    else:
        source = "traditional"
        raw_alerts = _extract_traditional_alerts(report)

    for raw in raw_alerts:
        alert = _normalize_alert(raw, source)
        if alert is not None:
            alerts.append(alert)
    return alerts


__all__ = ["ZapAlert", "parse_zap_report"]
