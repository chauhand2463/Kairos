"""Shared redaction helpers used before records enter report output."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from policy_engine.redaction import redact_bytes, redact_mapping, redact_text
from pydantic import JsonValue


def safe_text(value: str) -> str:
    """Redact credentials embedded in one free-text or URL string."""

    return redact_text(value)


def safe_optional_text(value: str | None) -> str | None:
    return None if value is None else redact_text(value)


def safe_string_list(values: Sequence[str]) -> list[str]:
    return [redact_text(value) for value in values]


def safe_mapping(value: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """Recursively redact sensitive keys and string secrets in a JSON mapping."""

    return redact_mapping(value)


def safe_bytes(value: bytes) -> bytes:
    """Redact credentials embedded in stored artifact bytes."""

    return redact_bytes(value)


def safe_preview(value: bytes | None, *, limit: int = 4000) -> str | None:
    """Return a redacted UTF-8 preview, preserving an absent artifact as None."""

    if value is None:
        return None
    return safe_bytes(value).decode("utf-8", errors="replace")[:limit]
