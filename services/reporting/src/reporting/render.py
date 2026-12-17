"""Deterministic report renderers for JSON, SARIF, Markdown, HTML and PDF.

All renderers consume the already sanitized ``ReportBundle``. Markdown and HTML
templates escape untrusted record text; JSON and SARIF are canonical, sorted
output. PDF delegates to an injectable engine and never silently falls back.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from contracts.enums import ReportFormat, SeverityRating
from contracts.finding import ValidationResult
from contracts.reporting import ReportBundle
from reporting.errors import PdfRenderError, ReportError
from reporting.pdf import PdfEngine, WeasyPrintEngine
from reporting.sarif import build_sarif

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

CONTENT_TYPES: dict[ReportFormat, str] = {
    ReportFormat.JSON: "application/json",
    ReportFormat.SARIF: "application/sarif+json",
    ReportFormat.MARKDOWN: "text/markdown; charset=utf-8",
    ReportFormat.HTML: "text/html; charset=utf-8",
    ReportFormat.PDF: "application/pdf",
}

EXTENSIONS: dict[ReportFormat, str] = {
    ReportFormat.JSON: "json",
    ReportFormat.SARIF: "sarif",
    ReportFormat.MARKDOWN: "md",
    ReportFormat.HTML: "html",
    ReportFormat.PDF: "pdf",
}

_SEVERITY_RANK = {
    SeverityRating.CRITICAL: 0,
    SeverityRating.HIGH: 1,
    SeverityRating.MEDIUM: 2,
    SeverityRating.LOW: 3,
    SeverityRating.INFO: 4,
}


def markdown_escape(value: object) -> str:
    """Escape one value for safe inline use in the Markdown report.

    HTML-significant characters become entities and Markdown control characters
    are backslash-escaped, so target-controlled text cannot restructure the
    report or inject markup into a downstream Markdown renderer.
    """

    text = str(value)
    text = text.replace("\\", "\\\\")
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    for character in "`*[](){}#!|~":
        text = text.replace(character, f"\\{character}")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    return text


def _canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _markdown_environment() -> Environment:
    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        # Markdown is not HTML; every untrusted value passes through md_escape.
        autoescape=False,  # noqa: S701
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    environment.filters["md_escape"] = markdown_escape
    return environment


def _html_environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def _context(bundle: ReportBundle) -> dict[str, Any]:
    findings_sorted = sorted(
        bundle.findings,
        key=lambda item: (_SEVERITY_RANK[item.severity.rating], item.finding_id),
    )
    finding_counts: dict[str, int] = {}
    for finding in bundle.findings:
        status = finding.confidence.status.value
        finding_counts[status] = finding_counts.get(status, 0) + 1
    validations_by_finding: dict[str, list[ValidationResult]] = {}
    for validation in bundle.validations:
        validations_by_finding.setdefault(validation.candidate_id, []).append(validation)
    return {
        "bundle": bundle,
        "findings_sorted": findings_sorted,
        "finding_counts": finding_counts,
        "validations_by_finding": validations_by_finding,
    }


def render_markdown(bundle: ReportBundle) -> bytes:
    template = _markdown_environment().get_template("report.md.j2")
    return template.render(**_context(bundle)).encode("utf-8")


def render_html(bundle: ReportBundle) -> bytes:
    template = _html_environment().get_template("report.html.j2")
    return template.render(**_context(bundle)).encode("utf-8")


def render_json(bundle: ReportBundle) -> bytes:
    return _canonical_json(bundle.model_dump(mode="json"))


def render_pdf(bundle: ReportBundle, *, engine: PdfEngine | None = None) -> bytes:
    """Render the bundle's HTML through the selected engine."""

    active: PdfEngine = engine if engine is not None else WeasyPrintEngine()
    result = active.render_pdf(render_html(bundle).decode("utf-8"))
    if not isinstance(result, bytes) or not result.startswith(b"%PDF"):
        raise PdfRenderError("PDF renderer returned invalid bytes")
    return result


def render_sarif(bundle: ReportBundle) -> bytes:
    return _canonical_json(build_sarif(bundle))


@dataclass(frozen=True, slots=True)
class RenderedReport:
    """One immutable rendered report artifact and its transport metadata."""

    content: bytes
    content_type: str
    extension: str


def render_report(
    bundle: ReportBundle,
    report_format: ReportFormat,
    *,
    pdf_engine: PdfEngine | None = None,
) -> RenderedReport:
    """Render one bundle in the requested format."""

    if report_format is ReportFormat.JSON:
        content = render_json(bundle)
    elif report_format is ReportFormat.SARIF:
        content = render_sarif(bundle)
    elif report_format is ReportFormat.MARKDOWN:
        content = render_markdown(bundle)
    elif report_format is ReportFormat.HTML:
        content = render_html(bundle)
    elif report_format is ReportFormat.PDF:
        content = render_pdf(bundle, engine=pdf_engine)
    else:  # pragma: no cover - ReportFormat is closed
        raise ReportError(f"unsupported report format: {report_format!r}")
    return RenderedReport(
        content=content,
        content_type=CONTENT_TYPES[report_format],
        extension=EXTENSIONS[report_format],
    )
