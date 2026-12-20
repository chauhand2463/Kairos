"""Real WeasyPrint PDF rendering through the production engine.

Runs wherever the native Pango/Cairo libraries and the ``pdf`` extra are
installed (the platform image and CI). Anywhere else it skips explicitly —
a skip is never reported as a passing render, and the API still raises an
explicit unavailability error instead of downgrading the format.
"""

from __future__ import annotations

import pytest
from reporting.errors import PdfRendererUnavailable

from reporting import WeasyPrintEngine

HTML = (
    "<html><head><title>Kairos report</title></head><body>"
    "<h1>Kairos assessment report</h1>"
    "<p>Deterministic evidence-backed findings. Incomplete runs say so.</p>"
    "<table border='1'><tr><td>CWE-79</td><td>5.3</td></tr></table>"
    "</body></html>"
)


def test_real_weasyprint_engine_renders_a_pdf_document() -> None:
    engine = WeasyPrintEngine()
    try:
        result = engine.render_pdf(HTML)
    except PdfRendererUnavailable as exc:
        pytest.skip(f"native PDF libraries unavailable on this host: {exc}")
    assert result.startswith(b"%PDF")
    # A real document is far larger than the engine's validity minimum.
    assert len(result) > 1_000
    assert b"%%EOF" in result[-1_024:]
