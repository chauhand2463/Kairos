"""Unit tests for Langfuse data sanitization (pure logic, no SDK required)."""

from __future__ import annotations

from workers.langfuse import sanitize_metadata


def test_sanitize_metadata_redacts_secrets() -> None:
    metadata = {
        "password": "hunter2",
        "authorization": "Bearer secret-token",
        "session": "sess_abc123",
        "api_key": "key123",
        "safe_field": "visible value",
        "count": 42,
    }
    cleaned = sanitize_metadata(metadata)
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["authorization"] == "[REDACTED]"
    assert cleaned["session"] == "[REDACTED]"
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["safe_field"] == "visible value"
    assert cleaned["count"] == 42


def test_sanitize_metadata_bounds_long_strings() -> None:
    long = "x" * 1000
    cleaned = sanitize_metadata({"note": long})
    assert cleaned["note"] == long[:500]


def test_sanitize_metadata_nested() -> None:
    metadata = {
        "request": {
            "headers": {"authorization": "Bearer tok", "accept": "*/*"},
            "body": {"password": "pw"},
        },
        "list": ["a", "b", "c"],
    }
    cleaned = sanitize_metadata(metadata)
    assert cleaned["request"]["headers"]["authorization"] == "[REDACTED]"
    assert cleaned["request"]["headers"]["accept"] == "*/*"
    assert cleaned["request"]["body"]["password"] == "[REDACTED]"
    assert cleaned["list"] == ["a", "b", "c"]


def test_sanitize_metadata_handles_none_and_numbers() -> None:
    cleaned = sanitize_metadata({"null": None, "num": 5, "flag": True})
    assert cleaned["null"] is None
    assert cleaned["num"] == 5
    assert cleaned["flag"] is True
