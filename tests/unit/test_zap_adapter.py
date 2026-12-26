"""Unit tests for the ZAP Automation Framework report parser (pure logic)."""

from __future__ import annotations

import json

import pytest

from workers.zap_adapter import ZapAlert, parse_zap_report


def _automation_report() -> bytes:
    return json.dumps(
        {
            "plan": {"version": "1.0"},
            "results": [
                {
                    "job": "passive-scan",
                    "alerts": [
                        {
                            "id": "1",
                            "pluginId": "40018",
                            "name": "X-Content-Type-Options Missing",
                            "risk": "low",
                            "confidence": "high",
                            "description": "The anti-MIME-sniffing header is missing.",
                            "cweid": "16",
                            "uri": "http://shop.example.test/search?q=shirt",
                            "method": "GET",
                            "param": "q",
                            "evidence": "header absent",
                            "reference": "https://cwe.mitre.org/data/definitions/16.html",
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")


def _traditional_report() -> bytes:
    return json.dumps(
        {
            "site": [
                {
                    "name": "http://shop.example.test",
                    "alerts": [
                        {
                            "pluginId": "10046",
                            "name": "Weak Content-Security-Policy",
                            "risk": "medium",
                            "confidence": "medium",
                            "description": "CSP is weak.",
                            "cwe_id": "693",
                            "uri": "http://shop.example.test/",
                            "method": "GET",
                            "evidence": "CSP header present but weak",
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")


def test_parse_zap_automation_framework_report() -> None:
    alerts = parse_zap_report(_automation_report())
    assert len(alerts) == 1
    alert = alerts[0]
    assert isinstance(alert, ZapAlert)
    assert alert.cwe == "16"
    assert alert.name == "X-Content-Type-Options Missing"
    assert alert.risk == "low"
    assert alert.source == "automation-framework"
    assert alert.url == "http://shop.example.test/search?q=shirt"
    assert alert.parameter == "q"


def test_parse_zap_traditional_report() -> None:
    alerts = parse_zap_report(_traditional_report())
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.cwe == "693"
    assert alert.source == "traditional"
    assert alert.url == "http://shop.example.test/"


def test_parse_zap_skips_alerts_without_cwe() -> None:
    report = json.dumps(
        {
            "results": [
                {
                    "alerts": [
                        {
                            "pluginId": "99999",
                            "name": "Informational issue",
                            "risk": "info",
                            "confidence": "low",
                            "description": "No CWE mapped.",
                            "uri": "http://shop.example.test/",
                            "method": "GET",
                            # no cweid -> skipped
                        }
                    ],
                }
            ]
        }
    ).encode("utf-8")
    alerts = parse_zap_report(report)
    assert alerts == []


def test_parse_zap_invalid_json_raises() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_zap_report(b"not json")


def test_parse_zap_non_object_root_raises() -> None:
    with pytest.raises(ValueError, match="root must be a JSON object"):
        parse_zap_report(b"[1,2,3]")
