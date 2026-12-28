"""Regression tests for trust-boundary fixes.

These lock in the behaviour of the fixes so a later refactor cannot silently
reintroduce plaintext credentials in proxy traffic, tampered report bytes, or a
zero CVSS score for a MEDIUM finding.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import cast

import pytest
from api.routers.proxy import _redact_body
from api.services.report_service import ReportService
from correlation.classification import CHECK_SECURITY_HEADERS
from correlation.cvss import compute_cvss
from evidence.hashing import sha256_hex
from tests.unit.phase1_fakes import (
    FakeUnitOfWorkFactory,
    InMemoryObjectStore,
    InMemoryWorkflowStore,
)

from aihacker_database import UnitOfWorkFactory
from contracts.enums import ReportFormat
from contracts.reporting import ReportArtifact


def test_redact_body_scrubs_secret_fields() -> None:
    """Stored proxy bodies must never carry plaintext passwords or keys."""

    body = b'{"password":"hunter2","api_key":"key123","note":"safe"}'
    encoded = base64.b64encode(body).decode("ascii")
    redacted = _redact_body(encoded)
    assert redacted is not None
    decoded = base64.b64decode(redacted).decode("utf-8", errors="replace")

    assert "hunter2" not in decoded
    assert "key123" not in decoded
    assert "safe" in decoded
    assert "[REDACTED]" in decoded


def test_redact_body_leaves_safe_body_intact() -> None:
    """Non-secret bodies round-trip unchanged through redaction."""

    body = b'{"status":"ok","count":3}'
    encoded = base64.b64encode(body).decode("ascii")
    assert _redact_body(encoded) == encoded


def test_redact_body_keeps_binary_files_and_still_hides_secrets() -> None:
    """An image is still the same image; a password between raw bytes is not kept."""

    image = b"\x89PNG\r\n\x1a\n\x00\xff\xfe\xed\xa0\x80"
    assert _redact_body(base64.b64encode(image).decode("ascii")) == base64.b64encode(image).decode()

    mixed = base64.b64encode(b'\xff\xfe{"password":"hunter2"}\xff').decode("ascii")
    assert base64.b64decode(_redact_body(mixed) or "") == b'\xff\xfe{"password":"[REDACTED]"}\xff'


def _artifact(report_id: str, data: bytes, matching: bool) -> ReportArtifact:
    return ReportArtifact(
        report_id=report_id,
        assessment_id="asmt_001",
        format=ReportFormat.JSON,
        object_ref=f"object://reports/{report_id}",
        sha256=sha256_hex(data) if matching else "0" * 64,
        version=1,
        created_at=datetime.now(UTC),
    )


def test_report_content_raises_when_integrity_fails() -> None:
    """A report whose object hash no longer matches must not be returned."""

    store = InMemoryWorkflowStore(assessment_id="asmt_001")
    factory = cast(UnitOfWorkFactory, FakeUnitOfWorkFactory(store))
    objects = InMemoryObjectStore()

    data = b"tampered report content"
    store.report_artifacts["rpt_001"] = _artifact("rpt_001", data, matching=False)
    objects.objects["reports/rpt_001"] = data

    service = ReportService(factory, objects)
    with pytest.raises(ValueError, match="failed integrity verification"):
        service.report_content("asmt_001", "rpt_001")


def test_report_content_returns_content_when_integrity_matches() -> None:
    """A verified report returns its content with integrity_verified true."""

    store = InMemoryWorkflowStore(assessment_id="asmt_001")
    factory = cast(UnitOfWorkFactory, FakeUnitOfWorkFactory(store))
    objects = InMemoryObjectStore()

    data = b'{"ok": true}'
    store.report_artifacts["rpt_002"] = _artifact("rpt_002", data, matching=True)
    objects.objects["reports/rpt_002"] = data

    service = ReportService(factory, objects)
    content = service.report_content("asmt_001", "rpt_002")

    assert content.integrity_verified is True
    assert content.content == data.decode("utf-8")


def test_security_headers_has_nonzero_cvss() -> None:
    """Missing-headers findings must not score CVSS 0.0."""

    result = compute_cvss(CHECK_SECURITY_HEADERS)
    assert result is not None
    _version, score, _rating = result
    assert score > 0
