"""Declarative tool registry with process-free install checks.

The registry never executes a tool. It records what a tool is, what it can do,
whether its executable is present, and which adapter normalizes its output.
Execution still goes through the orchestrator, policy engine and egress proxy.
"""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Callable, Iterable, Sequence

from contracts.enums import ConfidenceStatus, RiskLevel, SeverityRating
from contracts.finding import (
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
)
from contracts.tool import (
    ToolAvailability,
    ToolInstallCheck,
    ToolIssue,
    ToolKind,
    ToolManifest,
)

WhichFn = Callable[[str], str | None]

_OWASP_BY_CWE: dict[str, str] = {
    "CWE-22": "A01:2021 Broken Access Control",
    "CWE-79": "A03:2021 Injection",
    "CWE-89": "A03:2021 Injection",
    "CWE-94": "A03:2021 Injection",
    "CWE-200": "A01:2021 Broken Access Control",
    "CWE-287": "A07:2021 Identification and Authentication Failures",
    "CWE-352": "A01:2021 Broken Access Control",
    "CWE-384": "A07:2021 Identification and Authentication Failures",
    "CWE-601": "A01:2021 Broken Access Control",
    "CWE-693": "A05:2021 Security Misconfiguration",
    "CWE-862": "A01:2021 Broken Access Control",
    "CWE-918": "A10:2021 Server-Side Request Forgery (SSRF)",
}

_CONFIDENCE = {
    "CONFIRMED": ConfidenceStatus.CONFIRMED,
    "PROBABLE": ConfidenceStatus.PROBABLE,
    "SUSPECTED": ConfidenceStatus.SUSPECTED,
    "INCONCLUSIVE": ConfidenceStatus.INCONCLUSIVE,
}


class DuplicateToolError(ValueError):
    """Two manifests declared the same tool identifier."""


class UnknownToolError(KeyError):
    """The requested tool id is not registered."""


class UnmappedToolIssueError(ValueError):
    """A tool issue cannot become a finding without a CWE classification."""


def builtin_http_analyzer() -> ToolManifest:
    return ToolManifest(
        tool_id="builtin_http_analyzer",
        name="Kairos deterministic HTTP analyzer",
        version="1.0.0",
        kind=ToolKind.HTTP_ANALYZER,
        capabilities=[
            "passive_http",
            "active_http",
            "header_analysis",
            "cookie_analysis",
            "response_analysis",
        ],
        risk_level=RiskLevel.CONTROLLED,
        adapter="builtin_analysis",
        output_format="kairos_json",
        install_check=ToolInstallCheck(),
        requires_network=False,
        max_concurrency=8,
        timeout_seconds=30,
        enabled_by_default=True,
        metadata={"in_process": True},
    )


def zap_manifest() -> ToolManifest:
    """Zed Attack Proxy via its Automation Framework JSON report.

    The executable is only probed with ``shutil.which``. Running ZAP, binding
    its API and routing it through the egress proxy is deliberately not wired
    in this module; see ADR 0009 for the evaluation and the remaining work.
    """

    return ToolManifest(
        tool_id="zap",
        name="OWASP Zed Attack Proxy (Automation Framework)",
        version="2.15.0",
        kind=ToolKind.WEB_SCANNER,
        capabilities=["web_passive", "web_active", "api_scan", "spider"],
        risk_level=RiskLevel.CONTROLLED,
        adapter="zap_json",
        output_format="zap_json",
        install_check=ToolInstallCheck(
            executables=["zap.sh", "zap.bat", "zap"],
            version_args=["-version"],
        ),
        requires_network=True,
        max_concurrency=1,
        timeout_seconds=3600,
        enabled_by_default=False,
        metadata={
            "framework": "automation_framework",
            "report_template": "json",
            "execution_wired": False,
        },
    )


class ToolRegistry:
    """Immutable-by-convention registry of validated tool manifests."""

    def __init__(self, manifests: Iterable[ToolManifest] = ()) -> None:
        self._tools: dict[str, ToolManifest] = {}
        for manifest in manifests:
            self.register(manifest)

    @classmethod
    def default(cls) -> ToolRegistry:
        return cls([builtin_http_analyzer(), zap_manifest()])

    def register(self, manifest: ToolManifest) -> None:
        if manifest.tool_id in self._tools:
            raise DuplicateToolError(f"tool {manifest.tool_id!r} is already registered")
        self._tools[manifest.tool_id] = manifest

    def get(self, tool_id: str) -> ToolManifest:
        try:
            return self._tools[tool_id]
        except KeyError as exc:
            raise UnknownToolError(tool_id) from exc

    def list(self) -> tuple[ToolManifest, ...]:
        return tuple(sorted(self._tools.values(), key=lambda item: item.tool_id))

    def by_capability(self, capability: str) -> tuple[ToolManifest, ...]:
        return tuple(manifest for manifest in self.list() if capability in manifest.capabilities)

    def availability(self, tool_id: str, *, which: WhichFn | None = None) -> ToolAvailability:
        manifest = self.get(tool_id)
        resolver = which or shutil.which
        if not manifest.install_check.executables:
            return ToolAvailability(
                tool_id=tool_id,
                installed=True,
                enabled=manifest.enabled_by_default,
                executable=None,
                reason="in-process tool requires no external executable",
            )
        for name in manifest.install_check.executables:
            found = resolver(name)
            if found:
                return ToolAvailability(
                    tool_id=tool_id,
                    installed=True,
                    enabled=manifest.enabled_by_default,
                    executable=found,
                    reason="executable found on PATH",
                )
        return ToolAvailability(
            tool_id=tool_id,
            installed=False,
            enabled=False,
            executable=None,
            reason="executable not found on PATH",
        )

    def available_tools(self, *, which: WhichFn | None = None) -> tuple[ToolAvailability, ...]:
        return tuple(self.availability(item.tool_id, which=which) for item in self.list())


def owasp_category_for(cwe: str) -> str:
    return _OWASP_BY_CWE.get(cwe, "OWASP Top 10 (unmapped)")


def _finding_id(assessment_id: str, issue: ToolIssue) -> str:
    digest = hashlib.sha256(
        "\x1f".join(
            [
                assessment_id,
                issue.tool_id,
                issue.check_id,
                issue.url,
                issue.method,
                issue.parameter or "",
            ]
        ).encode("utf-8")
    ).hexdigest()
    return f"finding_{digest[:20]}"


def tool_issues_to_findings(
    issues: Sequence[ToolIssue],
    *,
    assessment_id: str,
    evidence_refs: Sequence[str],
) -> list[Finding]:
    """Normalize tool observations into evidence-linked, never-confirmed findings."""

    if not evidence_refs:
        raise ValueError("tool findings require at least one evidence reference")
    findings: list[Finding] = []
    for issue in issues:
        if issue.cwe is None:
            raise UnmappedToolIssueError(
                f"{issue.tool_id}/{issue.check_id} has no CWE and cannot be classified"
            )
        confidence = _CONFIDENCE[issue.confidence]
        if confidence is ConfidenceStatus.CONFIRMED:
            raise ValueError("a tool report can never produce a CONFIRMED finding")
        findings.append(
            Finding(
                finding_id=_finding_id(assessment_id, issue),
                assessment_id=assessment_id,
                title=issue.title,
                classification=FindingClassification(
                    cwe=issue.cwe,
                    owasp_category=owasp_category_for(issue.cwe),
                ),
                severity=FindingSeverity(
                    rating=issue.severity,
                    rationale=f"Reported by {issue.tool_id} as {issue.severity.value}",
                ),
                confidence=FindingConfidence(status=confidence),
                affected=FindingAffected(
                    url=issue.url,
                    method=issue.method,
                    parameter=issue.parameter,
                ),
                proof=FindingProof(
                    evidence_refs=list(evidence_refs),
                    reproduction_steps=[
                        f"Re-run {issue.tool_id} check {issue.check_id} against the recorded request."
                    ],
                    verified=False,
                ),
                remediation=FindingRemediation(
                    summary=issue.remediation
                    or "Review the tool-reported issue and remediate at the identified component."
                ),
            )
        )
    return findings


def severity_from_label(label: str) -> SeverityRating | None:
    """Map a tool's risk label deterministically; unknown labels are not guessed."""

    normalized = label.strip().lower()
    return {
        "critical": SeverityRating.CRITICAL,
        "high": SeverityRating.HIGH,
        "medium": SeverityRating.MEDIUM,
        "low": SeverityRating.LOW,
        "informational": SeverityRating.INFO,
        "info": SeverityRating.INFO,
    }.get(normalized)
