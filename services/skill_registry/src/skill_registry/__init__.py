"""Tool registry and offline adapters for external scanner output."""

from __future__ import annotations

from skill_registry.tools import (
    DuplicateToolError,
    ToolRegistry,
    UnknownToolError,
    UnmappedToolIssueError,
    builtin_http_analyzer,
    owasp_category_for,
    severity_from_label,
    tool_issues_to_findings,
    zap_manifest,
)
from skill_registry.zap_adapter import ZapParseResult, parse_zap_report

__all__ = [
    "DuplicateToolError",
    "ToolRegistry",
    "UnknownToolError",
    "UnmappedToolIssueError",
    "ZapParseResult",
    "builtin_http_analyzer",
    "owasp_category_for",
    "parse_zap_report",
    "severity_from_label",
    "tool_issues_to_findings",
    "zap_manifest",
]
