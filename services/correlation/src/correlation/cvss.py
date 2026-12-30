"""CVSS 4.0 scoring through the maintained ``cvss`` library.

The schema forbids an LLM-invented score, so scores are only ever computed by
the library from a metric vector in the maintained table below. Each vector is
conservative on purpose: it encodes the impact the platform actually observed
for that deterministic check, never an exploitation claim the evidence does
not support. A check without a vector gets no score rather than a guess.
"""

from __future__ import annotations

from cvss import CVSS4

from contracts.enums import SeverityRating
from correlation.classification import (
    CHECK_ADMIN_ACCESS,
    CHECK_COOKIE_FLAGS,
    CHECK_CORS_CREDENTIALS,
    CHECK_DEBUG_DISCLOSURE,
    CHECK_DIRECTORY_LISTING,
    CHECK_OBJECT_ACCESS,
    CHECK_OPEN_REDIRECT,
    CHECK_REFLECTED_XSS,
    CHECK_SECURITY_HEADERS,
    CHECK_SESSION_FIXATION,
    CHECK_SQL_ERROR,
    CHECK_VERSION_DISCLOSURE,
)

CVSS_VERSION = "4.0"

# Maintained conservative baseline vectors (CVSS 4.0). Impact values stay at
# what the recorded evidence demonstrates; the platform never claims more.
CHECK_VECTORS: dict[str, str] = {
    CHECK_REFLECTED_XSS: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    CHECK_SQL_ERROR: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N",
    CHECK_OPEN_REDIRECT: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
    CHECK_SECURITY_HEADERS: "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_COOKIE_FLAGS: "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
    CHECK_VERSION_DISCLOSURE: "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_DEBUG_DISCLOSURE: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_DIRECTORY_LISTING: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_CORS_CREDENTIALS: "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_OBJECT_ACCESS: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_ADMIN_ACCESS: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    CHECK_SESSION_FIXATION: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
}


def compute_cvss(check_id: str) -> tuple[str, float, SeverityRating] | None:
    """Return ``(version, base_score, rating)`` for a check, or ``None`` when unmapped."""

    vector = CHECK_VECTORS.get(check_id)
    if vector is None:
        return None
    metrics = CVSS4(vector)
    scores = metrics.scores()
    if not scores:  # pragma: no cover - defensive; CVSS4 always scores a valid vector
        return None
    word = metrics.severities()[0].upper()
    # CVSS calls a score of 0.0 "None"; Kairos calls that INFO.
    rating = SeverityRating.INFO if word == "NONE" else SeverityRating(word)
    return CVSS_VERSION, float(scores[0]), rating
