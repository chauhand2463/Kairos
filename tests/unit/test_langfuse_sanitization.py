"""Unit tests for Langfuse data sanitization (pure logic, no SDK required)."""

from __future__ import annotations

from workers.langfuse import LangfuseConfig, LangfuseTracer, sanitize_metadata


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


def test_disabled_tracer_is_safe_noop() -> None:
    """Disabled telemetry yields no-op observations and never raises."""
    tracer = LangfuseTracer(
        LangfuseConfig(
            enabled=False,
            public_key=None,
            secret_key=None,
            base_url=None,
            environment="test",
            release=None,
            sample_rate=1.0,
        )
    )
    with tracer.engagement_trace("eng_1", "http://127.0.0.1:8000") as root:
        root.update(input={"a": 1}, output={"b": 2})
        with tracer.browser_worker_span("fake"), tracer.role_session_span("anonymous"):
            tracer.record_authentication("anonymous", success=False)
            tracer.record_navigation("http://127.0.0.1:8000/", status_code=200)
            tracer.record_route_discovery("/login", provenance="anchor_link", role="anonymous")
            tracer.record_form_discovery(
                "/login", method="POST", cross_origin=False, role="anonymous"
            )
            tracer.record_zap_passive_scan(alert_count=0)
            tracer.record_route_recall(
                "anonymous", recall=1.0, expected_count=1, discovered_count=1
            )
            tracer.score_recall("anonymous", recall=1.0)
            tracer.record_evidence_finalization(evidence_count=0, integrity_verified=False)
    tracer.flush()
    tracer.close()
    assert tracer.enabled is False
