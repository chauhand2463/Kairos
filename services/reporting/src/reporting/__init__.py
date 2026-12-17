"""AI Hacker deterministic reporting: bundles, replay, renderers and exports."""

from reporting.bundle import build_report_bundle
from reporting.completeness import assess_completeness, untested_areas
from reporting.errors import PdfRenderError, PdfRendererUnavailable, ReportError
from reporting.pdf import PdfEngine, WeasyPrintEngine
from reporting.redaction import (
    safe_bytes,
    safe_mapping,
    safe_optional_text,
    safe_preview,
    safe_text,
)
from reporting.render import (
    CONTENT_TYPES,
    EXTENSIONS,
    RenderedReport,
    render_html,
    render_json,
    render_markdown,
    render_pdf,
    render_report,
    render_sarif,
)
from reporting.replay import build_finding_replay
from reporting.reproduction import reproduction_steps
from reporting.sarif import build_sarif
from reporting.validations import reconstruct_confirmations

__all__ = [
    "CONTENT_TYPES",
    "EXTENSIONS",
    "PdfEngine",
    "PdfRenderError",
    "PdfRendererUnavailable",
    "RenderedReport",
    "ReportError",
    "WeasyPrintEngine",
    "assess_completeness",
    "build_finding_replay",
    "build_report_bundle",
    "build_sarif",
    "reconstruct_confirmations",
    "render_html",
    "render_json",
    "render_markdown",
    "render_pdf",
    "render_report",
    "render_sarif",
    "reproduction_steps",
    "safe_bytes",
    "safe_mapping",
    "safe_optional_text",
    "safe_preview",
    "safe_text",
    "untested_areas",
]
