"""Tool-registry contract tests: manifests, availability and ZAP normalization."""

from __future__ import annotations

import pytest
from pydantic import ValidationError
from skill_registry.tools import (
    DuplicateToolError,
    ToolRegistry,
    UnknownToolError,
    UnmappedToolIssueError,
    builtin_http_analyzer,
    tool_issues_to_findings,
    zap_manifest,
)
from skill_registry.zap_adapter import parse_zap_report

from contracts.enums import ConfidenceStatus, RiskLevel, SeverityRating
from contracts.tool import ToolInstallCheck, ToolIssue, ToolKind, ToolManifest


def _manifest(**overrides: object) -> ToolManifest:
    base = builtin_http_analyzer()
    data = base.model_dump(mode="json")
    data.update(overrides)
    return ToolManifest.model_validate(data)


def test_default_registry_contains_builtin_and_zap() -> None:
    registry = ToolRegistry.default()
    ids = [manifest.tool_id for manifest in registry.list()]
    assert ids == ["builtin_http_analyzer", "zap"]


def test_builtin_tool_is_always_available_without_a_process() -> None:
    registry = ToolRegistry.default()
    availability = registry.availability("builtin_http_analyzer")
    assert availability.installed is True
    assert availability.enabled is True
    assert availability.executable is None


def test_zap_availability_uses_which_and_reports_absence() -> None:
    registry = ToolRegistry.default()
    missing = registry.availability("zap", which=lambda _name: None)
    assert missing.installed is False
    assert missing.enabled is False

    found = registry.availability("zap", which=lambda name: f"/usr/bin/{name}")
    assert found.installed is True
    assert found.executable == "/usr/bin/zap.sh"
    # Discovery never silently enables a network scanner.
    assert found.enabled is False


def test_duplicate_and_unknown_tools_are_rejected() -> None:
    registry = ToolRegistry([builtin_http_analyzer()])
    with pytest.raises(DuplicateToolError):
        registry.register(builtin_http_analyzer())
    with pytest.raises(UnknownToolError):
        registry.get("does_not_exist")


def test_capability_lookup_is_deterministic() -> None:
    registry = ToolRegistry.default()
    assert [item.tool_id for item in registry.by_capability("web_active")] == ["zap"]
    assert [item.tool_id for item in registry.by_capability("passive_http")] == [
        "builtin_http_analyzer"
    ]


def test_manifest_rejects_destructive_default_and_path_qualified_executable() -> None:
    with pytest.raises(ValidationError, match="STATE_CHANGING"):
        _manifest(risk_level=RiskLevel.STATE_CHANGING.value)
    with pytest.raises(ValidationError, match="bare names"):
        _manifest(
            install_check=ToolInstallCheck(executables=["/usr/bin/zap"]).model_dump(mode="json")
        )


def test_manifest_version_must_be_semver() -> None:
    with pytest.raises(ValidationError, match="semver"):
        _manifest(version="2.15")


def _zap_report() -> dict[str, object]:
    return {
        "site": [
            {
                "@name": "https://shop.example.test",
                "alerts": [
                    {
                        "pluginid": "40012",
                        "alert": "Cross Site Scripting (Reflected)",
                        "risk": "High",
                        "confidence": "Medium",
                        "url": "https://shop.example.test/api/search?q=x",
                        "method": "GET",
                        "param": "q",
                        "cweid": "79",
                        "description": "Reflected input",
                        "solution": "Encode output",
                        "evidence": "<script>alert(1)</script>",
                    },
                    {
                        "pluginid": "10021",
                        "alert": "X-Content-Type-Options Header Missing",
                        "risk": "Low",
                        "confidence": "High",
                        "url": "https://shop.example.test/",
                        "cweid": "693",
                    },
                    {
                        "alert": "Unknown alert without a CWE",
                        "risk": "Medium",
                        "url": "https://shop.example.test/unknown",
                    },
                    {
                        "alert": "An address with a line break",
                        "risk": "Low",
                        "url": "https://shop.example.test/a\r\nX-Injected: 1",
                        "cweid": "693",
                    },
                ],
            }
        ]
    }


def test_zap_adapter_normalizes_alerts_and_skips_unmapped_ones() -> None:
    result = parse_zap_report(_zap_report())

    assert result.issue_count == 2
    assert result.skipped == 2
    xss = result.issues[0]
    assert xss.check_id == "zap_plugin_40012"
    assert xss.severity is SeverityRating.HIGH
    assert xss.confidence == "PROBABLE"
    assert xss.cwe == "CWE-79"
    assert xss.parameter == "q"
    assert xss.method == "GET"


def test_zap_adapter_accepts_a_flat_alert_list_and_an_issue_limit() -> None:
    flat = {"alerts": _zap_report()["site"][0]["alerts"]}  # type: ignore[index]
    result = parse_zap_report(flat, limit=1)
    assert result.issue_count == 1


def test_tool_issue_refuses_confirmed_confidence() -> None:
    with pytest.raises(ValidationError, match="CONFIRMED"):
        ToolIssue(
            tool_id="zap",
            check_id="zap_plugin_40012",
            title="XSS",
            severity=SeverityRating.HIGH,
            confidence="CONFIRMED",
            url="https://shop.example.test/",
            cwe="CWE-79",
        )


def test_zap_findings_require_evidence_and_are_never_confirmed() -> None:
    issues = parse_zap_report(_zap_report()).issues
    with pytest.raises(ValueError, match="evidence"):
        tool_issues_to_findings(issues, assessment_id="asmt_001", evidence_refs=[])

    findings = tool_issues_to_findings(issues, assessment_id="asmt_001", evidence_refs=["ev_001"])
    assert len(findings) == 2
    for finding in findings:
        assert finding.confidence.status is not ConfidenceStatus.CONFIRMED
        assert finding.proof.verified is False
        assert finding.proof.evidence_refs == ["ev_001"]
        assert finding.finding_id.startswith("finding_")
    assert findings[0].classification.cwe == "CWE-79"
    assert findings[0].classification.owasp_category.startswith("A03")


def test_finding_ids_are_deterministic_across_runs() -> None:
    issues = parse_zap_report(_zap_report()).issues
    first = tool_issues_to_findings(issues, assessment_id="asmt_001", evidence_refs=["ev_001"])
    second = tool_issues_to_findings(issues, assessment_id="asmt_001", evidence_refs=["ev_001"])
    assert [item.finding_id for item in first] == [item.finding_id for item in second]


def test_issue_without_cwe_cannot_be_silently_dropped_at_conversion() -> None:
    issue = ToolIssue(
        tool_id="zap",
        check_id="zap_plugin_1",
        title="Tool observation",
        severity=SeverityRating.LOW,
        url="https://shop.example.test/",
        cwe=None,
    )
    with pytest.raises(UnmappedToolIssueError):
        tool_issues_to_findings([issue], assessment_id="asmt_001", evidence_refs=["ev_001"])


def test_manifest_kind_is_typed() -> None:
    assert builtin_http_analyzer().kind is ToolKind.HTTP_ANALYZER
    assert zap_manifest().kind is ToolKind.WEB_SCANNER
