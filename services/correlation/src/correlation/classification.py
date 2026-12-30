"""The maintained vulnerability-class classification table.

One entry per deterministic check the platform can produce. The table is the
single source of truth for CWE and OWASP mapping: check code proposes, the
table validates. A check without an entry here has no classification and is
never reported as classified (see ``tests/unit/test_correlation.py``, which
fails when a check drifts out of the table).
"""

from __future__ import annotations

from dataclasses import dataclass

# Check identifiers are stable strings shared with orchestrator.analysis; the
# drift test in the unit suite keeps the two in sync.
CHECK_SECURITY_HEADERS = "security_headers"
CHECK_COOKIE_FLAGS = "cookie_flags"
CHECK_VERSION_DISCLOSURE = "version_disclosure"
CHECK_DEBUG_DISCLOSURE = "debug_disclosure"
CHECK_DIRECTORY_LISTING = "directory_listing"
CHECK_CORS_CREDENTIALS = "cors_credentials"
CHECK_REFLECTED_XSS = "reflected_xss"
CHECK_SQL_ERROR = "sql_error"
CHECK_OPEN_REDIRECT = "open_redirect"
CHECK_OBJECT_ACCESS = "object_access"
CHECK_ADMIN_ACCESS = "admin_access"
CHECK_SESSION_FIXATION = "session_fixation"


@dataclass(frozen=True, slots=True)
class ClassificationEntry:
    cwe: str
    owasp_category: str


CLASSIFICATION_TABLE: dict[str, ClassificationEntry] = {
    CHECK_REFLECTED_XSS: ClassificationEntry("CWE-79", "A03:2021 - Injection"),
    CHECK_SQL_ERROR: ClassificationEntry("CWE-89", "A03:2021 - Injection"),
    CHECK_OPEN_REDIRECT: ClassificationEntry("CWE-601", "A01:2021 - Broken Access Control"),
    CHECK_SECURITY_HEADERS: ClassificationEntry("CWE-693", "A05:2021 - Security Misconfiguration"),
    CHECK_COOKIE_FLAGS: ClassificationEntry("CWE-614", "A05:2021 - Security Misconfiguration"),
    CHECK_VERSION_DISCLOSURE: ClassificationEntry(
        "CWE-200", "A05:2021 - Security Misconfiguration"
    ),
    CHECK_DEBUG_DISCLOSURE: ClassificationEntry("CWE-209", "A05:2021 - Security Misconfiguration"),
    CHECK_DIRECTORY_LISTING: ClassificationEntry("CWE-548", "A05:2021 - Security Misconfiguration"),
    CHECK_CORS_CREDENTIALS: ClassificationEntry("CWE-942", "A05:2021 - Security Misconfiguration"),
    CHECK_OBJECT_ACCESS: ClassificationEntry("CWE-639", "A01:2021 - Broken Access Control"),
    CHECK_ADMIN_ACCESS: ClassificationEntry("CWE-285", "A01:2021 - Broken Access Control"),
    CHECK_SESSION_FIXATION: ClassificationEntry(
        "CWE-384", "A07:2021 - Identification and Authentication Failures"
    ),
}


def classify(check_id: str) -> ClassificationEntry | None:
    """Return the maintained classification for a check, or ``None``."""

    return CLASSIFICATION_TABLE.get(check_id)
