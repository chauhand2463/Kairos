"""Optional PDF rendering through an injectable engine.

WeasyPrint is an optional extra so the core platform and CI do not depend on
native PDF libraries. When it is unavailable the caller receives an explicit
``PdfRendererUnavailable`` error; a report is never silently downgraded to
another format.
"""

from __future__ import annotations

import importlib
from typing import Protocol

from reporting.errors import PdfRenderError, PdfRendererUnavailable


class PdfEngine(Protocol):
    """One injectable HTML-to-PDF renderer."""

    def render_pdf(self, html: str) -> bytes: ...


class WeasyPrintEngine:
    """Default engine; imports WeasyPrint lazily and fails explicitly."""

    def render_pdf(self, html: str) -> bytes:
        try:
            module = importlib.import_module("weasyprint")
        except ImportError as exc:
            raise PdfRendererUnavailable(
                "PDF rendering requires the optional 'weasyprint' extra; install "
                "aihacker-reporting[pdf] or request another report format."
            ) from exc
        except OSError as exc:
            # weasyprint is installed but the native Pango/Cairo libraries are
            # missing on this host; that is still an explicit unavailability,
            # never a silent downgrade to another format.
            raise PdfRendererUnavailable(
                "PDF rendering requires the native Pango/Cairo libraries; install "
                "them on this host or request another report format."
            ) from exc
        html_class = getattr(module, "HTML", None)
        if html_class is None:  # pragma: no cover - defensive against broken installs
            raise PdfRendererUnavailable("the installed WeasyPrint package has no HTML class")
        try:
            document = html_class(string=html)
            result = document.write_pdf()
        except Exception as exc:
            raise PdfRenderError(
                f"PDF rendering failed ({type(exc).__name__}); no report content was stored."
            ) from exc
        if not isinstance(result, bytes) or not result.startswith(b"%PDF"):
            raise PdfRenderError("PDF renderer returned invalid bytes")
        return result
