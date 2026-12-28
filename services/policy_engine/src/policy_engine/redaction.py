"""Shared secret redaction utilities for logs, evidence views, and reports."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable, Mapping
from urllib.parse import quote, quote_plus

from pydantic import JsonValue

REDACTED = "[REDACTED]"

_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-goog-api-key",
    }
)

_SENSITIVE_KEY_MARKERS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "session",
    "cookie",
    "authorization",
)

_HEADER_LINE_RE = re.compile(
    r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-goog-api-key)\s*:\s*.*$"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_JSON_SECRET_RE = re.compile(
    r'(?i)("[^"]*(?:password|passwd|secret|token|api[_-]?key|session|cookie|authorization|aegis_sid)'
    r'[^"]*"\s*:\s*)"(?:[^"\\]|\\.)*"'
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)((?:password|passwd|secret|token|api[_-]?key|session_?id|sid)=)[^&\s\r\n]+"
)
_URL_LOGIN_RE = re.compile(r"""(://)[^/\s:@"'<>]{1,200}:[^/\s@"'<>]{1,200}@""")


def redact_text(text: str) -> str:
    """Scrub headers, bearer credentials, and secret fields from text payloads."""

    masked = _HEADER_LINE_RE.sub(rf"\1: {REDACTED}", text)
    masked = _BEARER_RE.sub(rf"\1 {REDACTED}", masked)
    masked = _JSON_SECRET_RE.sub(rf'\1"{REDACTED}"', masked)
    masked = _URL_LOGIN_RE.sub(rf"\1{REDACTED}@", masked)
    return _QUERY_SECRET_RE.sub(rf"\1{REDACTED}", masked)


def redact_bytes(raw: bytes) -> bytes:
    """Decode UTF-8 safely and return redacted UTF-8 bytes."""

    text = raw.decode("utf-8", errors="replace")
    return redact_text(text).encode("utf-8")


def hide_values(raw: bytes, values: Iterable[str]) -> bytes:
    """Remove known secrets by value, also where they are URL-, JSON- or HTML-encoded.

    The name-based rules above only know usual names; a site may call its password
    field ``pwd`` or repeat a session id anywhere in a page.
    """

    forms = {
        form.encode("utf-8")
        for value in values
        if value
        for form in (
            value,
            quote(value, safe=""),
            quote_plus(value),
            json.dumps(value)[1:-1],
            html.escape(value),
        )
    }
    if not forms:
        return raw
    pattern = b"|".join(re.escape(form) for form in sorted(forms, key=len, reverse=True))
    return re.sub(pattern, REDACTED.encode("ascii"), raw)


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values replaced by [REDACTED]."""

    return {
        key: (REDACTED if key.lower() in _SENSITIVE_HEADER_NAMES else redact_text(value))
        for key, value in headers.items()
    }


def redact_mapping(payload: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """Recursively redact sensitive keys and string secrets in JSON-like mappings."""

    cleaned: dict[str, JsonValue] = {}
    for key, value in payload.items():
        lowered = key.lower()
        if any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS):
            cleaned[key] = REDACTED
        elif isinstance(value, dict):
            cleaned[key] = redact_mapping(value)
        elif isinstance(value, list):
            cleaned[key] = [
                redact_mapping(item)
                if isinstance(item, dict)
                else (redact_text(item) if isinstance(item, str) else item)
                for item in value
            ]
        elif isinstance(value, str):
            cleaned[key] = redact_text(value)
        else:
            cleaned[key] = value
    return cleaned
