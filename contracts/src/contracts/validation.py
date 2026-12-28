"""Pure validation helpers shared by contracts and the policy engine.

These functions do no I/O. They are deliberately small so the policy
engine can reuse them without importing service code.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import urlsplit

ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SECRET_REF_PATTERN = re.compile(r"^secret://[A-Za-z0-9][A-Za-z0-9._/-]*$")
EVIDENCE_REQUIREMENT_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
TOKEN_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
PARAMETER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:\-\[\]]{0,199}$")
HEADER_NAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,99}$")
JSON_PATH_PATTERN = re.compile(r"^\$[A-Za-z0-9_.\-\[\]]*$")
SKILL_REF_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9._-]*@(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$"
)
SEMVER_PATTERN = re.compile(
    r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$"
)

HOSTNAME_LABEL_PATTERN = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
NUMERIC_LABEL_PATTERN = re.compile(r"^(?:\d+|0x[0-9a-f]*)$")

ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
ALLOWED_SCHEMES = frozenset({"http", "https"})

# Name endings that nobody can register on the internet (RFC 2606, RFC 6762,
# RFC 8375 and ICANN's ``.internal``).
PRIVATE_NAME_SUFFIXES = ("test", "local", "internal", "home.arpa")


def validate_id(value: str) -> str:
    if not ID_PATTERN.fullmatch(value):
        raise ValueError("identifier must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
    return value


def validate_secret_ref(value: str) -> str:
    if not SECRET_REF_PATTERN.fullmatch(value):
        raise ValueError("credential values are forbidden; use a secret:// reference")
    return value


def validate_skill_ref(value: str) -> str:
    if not SKILL_REF_PATTERN.fullmatch(value):
        raise ValueError("skill reference must be skill_id@major.minor.patch")
    return value


def validate_semver(value: str) -> str:
    if not SEMVER_PATTERN.fullmatch(value):
        raise ValueError("version must be valid semantic versioning (major.minor.patch)")
    return value


def validate_evidence_requirement(value: str) -> str:
    if not EVIDENCE_REQUIREMENT_PATTERN.fullmatch(value):
        raise ValueError("evidence requirement must be a lowercase snake_case token")
    return value


def validate_token(value: str) -> str:
    if not TOKEN_PATTERN.fullmatch(value):
        raise ValueError("value must be a lowercase snake_case token")
    return value


def validate_parameter_name(value: str) -> str:
    if not PARAMETER_NAME_PATTERN.fullmatch(value):
        raise ValueError("parameter name contains unsupported characters")
    return value


def validate_header_name(value: str) -> str:
    if not HEADER_NAME_PATTERN.fullmatch(value):
        raise ValueError("header name contains unsupported characters")
    return value


def validate_json_path(value: str) -> str:
    if not JSON_PATH_PATTERN.fullmatch(value):
        raise ValueError("JSON path must start with '$' and contain simple keys or indexes")
    return value


def validate_absolute_http_url(value: str) -> str:
    if not value.startswith(("http://", "https://")):
        raise ValueError("URL must be an absolute HTTP URL")
    if any(char in value for char in ("\r", "\n", "\t", " ")):
        raise ValueError("URL must not contain raw whitespace")
    parts = urlsplit(value)
    if not parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError("URL must contain a host and must not contain credentials")
    return value


def require_aware_datetime(value: datetime) -> datetime:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _parse_origin(value: str, *, allow_wildcard: bool) -> str:
    if not value or value != value.strip():
        raise ValueError("origin must be a non-empty, trimmed scheme://host:port")
    try:
        parts = urlsplit(value)
    except ValueError as exc:  # pragma: no cover - urlsplit rarely raises directly
        raise ValueError("origin is not a valid URL") from exc
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError(
            "origin must start with http:// or https:// and include an explicit port, "
            "e.g. https://example.com:443"
        )
    if parts.username is not None or parts.password is not None:
        raise ValueError("origin must not contain credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("origin must not contain a path, query or fragment")
    host = parts.hostname
    if host is None or not host:
        raise ValueError("origin must contain a host")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("origin port is not a valid integer") from exc
    if port is None:
        raise ValueError("origin must include an explicit port, e.g. https://example.test:443")
    if not 1 <= port <= 65535:
        raise ValueError("origin port must be between 1 and 65535")
    if "*" in host:
        if not allow_wildcard:
            raise ValueError("wildcard origins require an explicit opt-in")
        if host != "*" and not host.startswith("*."):
            raise ValueError("wildcard is only allowed as '*' or '*.suffix'")
        if host.count("*") != 1:
            raise ValueError("origin may contain at most one wildcard")
    return value


def validate_explicit_origin(value: str) -> str:
    """Validate ``scheme://host:port`` with no wildcard and no path."""

    return _parse_origin(value, allow_wildcard=False)


def validate_origin_pattern(value: str) -> str:
    """Validate an engagement origin, permitting a wildcard host."""

    return _parse_origin(value, allow_wildcard=True)


def normalize_hostname(value: str) -> str:
    """Return the canonical lowercase hostname, or raise.

    Unicode is rejected instead of converted: IDNA variants map some characters
    to different domains, so a silent conversion could change the scope. Names
    ending in a numeric label are rejected because resolvers read forms such as
    ``127.1`` as IP addresses. Wildcards are not hostnames.
    """

    if not value.isascii():
        raise ValueError("hostname must be ASCII; supply the punycode (xn--) form")
    hostname = value.lower().removesuffix(".")
    if not 1 <= len(hostname) <= 253:
        raise ValueError("hostname must be between 1 and 253 characters")
    labels = hostname.split(".")
    if any(not HOSTNAME_LABEL_PATTERN.fullmatch(label) for label in labels):
        raise ValueError("hostname contains an invalid label")
    if NUMERIC_LABEL_PATTERN.fullmatch(labels[-1]):
        raise ValueError("hostname must not be an IP address or end in a numeric label")
    return hostname


def validate_root_domain(value: str) -> str:
    """Normalize a root domain; a single label such as ``com`` is too broad."""

    domain = normalize_hostname(value)
    if "." not in domain:
        raise ValueError("root domain must contain at least two labels")
    if "_" in domain:
        raise ValueError("root domain must not contain underscores")
    return domain


def host_in_domain(hostname: str, domain: str) -> bool:
    """Label-boundary match: ``notexample.com`` is not inside ``example.com``.

    Both arguments must already be normalized.
    """

    return hostname == domain or hostname.endswith(f".{domain}")


def is_private_hostname(host: str) -> bool:
    """True for a name that only a private network can answer.

    That is a single label such as a Docker service, or a reserved ending. A
    name proves nothing about its address: policy checks that separately.
    """

    name = host.lower().removesuffix(".")
    wildcard = name.startswith("*.")
    name = name.removeprefix("*.")
    if any(host_in_domain(name, suffix) for suffix in PRIVATE_NAME_SUFFIXES):
        return True
    # ``*.com`` is one label after the wildcard, but it covers public names.
    return bool(name) and "." not in name and "*" not in name and not wildcard


def validate_path(value: str) -> str:
    if not value.startswith("/"):
        raise ValueError("path must be absolute and start with '/'")
    if "://" in value or "#" in value:
        raise ValueError("path must not contain a scheme or fragment")
    if any(character in value for character in ("\r", "\n", "\t", " ")):
        raise ValueError("path must not contain raw whitespace")
    return value


def validate_url_path(value: str) -> str:
    """The path of a URL as sent in a request: encoded, without query or fragment."""

    if not value.startswith("/") or len(value) > 2000:
        raise ValueError("a URL path starts with '/' and has at most 2000 characters")
    if any(not 0x20 < ord(character) < 0x7F or character in "?#" for character in value):
        raise ValueError("a URL path is encoded ASCII without query or fragment")
    return value


def validate_http_method(value: str) -> str:
    method = value.upper()
    if method not in ALLOWED_HTTP_METHODS:
        raise ValueError(f"HTTP method must be one of {sorted(ALLOWED_HTTP_METHODS)}")
    return method


def validate_http_url(value: str) -> str:
    # urlsplit drops line breaks silently, so look at the raw text first.
    if any(ord(character) <= 0x20 or ord(character) == 0x7F for character in value):
        raise ValueError("URL must not contain raw whitespace or control characters")
    try:
        parts = urlsplit(value)
    except ValueError as exc:  # pragma: no cover - urlsplit rarely raises directly
        raise ValueError("URL is not valid") from exc
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("URL scheme must be http or https")
    if not parts.hostname:
        raise ValueError("URL must contain a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not contain credentials")
    return value


def origin_matches(candidate: str, pattern: str) -> bool:
    """Match a concrete origin against an exact or wildcard engagement origin.

    Wildcards match subdomains only: ``*.example.test`` matches
    ``a.example.test`` but not ``example.test``.
    """

    if candidate == pattern:
        return True
    candidate_parts = urlsplit(candidate)
    pattern_parts = urlsplit(pattern)
    if candidate_parts.scheme.lower() != pattern_parts.scheme.lower():
        return False
    if candidate_parts.port != pattern_parts.port:
        return False
    candidate_host = (candidate_parts.hostname or "").lower()
    pattern_host = (pattern_parts.hostname or "").lower()
    if pattern_host == "*":
        return bool(candidate_host)
    if pattern_host.startswith("*."):
        suffix = pattern_host[1:]
        return candidate_host.endswith(suffix) and candidate_host != suffix[1:]
    return False
