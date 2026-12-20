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


# WeasyPrint raises import-time ``DeprecationWarning``s for optional native
# libraries it does not yet strictly require — currently HarfBuzz-Subset, used
# only for font subsetting. Those are forward-compatibility notices, not
# rendering failures: the PDF is still produced and asserted to be valid below.
# The repo-wide ``filterwarnings = ["error"]`` would otherwise turn such an
# environment notice into a failure on any host that lacks the optional
# library. Ignoring DeprecationWarnings for this one test keeps a valid render
# passing everywhere while genuine rendering problems still raise
# (``PdfRendererUnavailable`` -> skip, ``PdfRenderError``/bad bytes -> fail).
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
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
