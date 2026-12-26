"""Unit tests for deterministic report bundles, renderers and replay."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from evidence.hashing import build_integrity
from reporting.pdf import WeasyPrintEngine
from reporting.render import markdown_escape

from contracts.enums import (
    AssessmentState,
    ConfidenceStatus,
    ErrorCode,
    ReportFormat,
    TaskStatus,
)
from contracts.evidence import EvidenceArtifacts
from contracts.reporting import ReportBundle
from reporting import (
    PdfRenderError,
    PdfRendererUnavailable,
    build_finding_replay,
    build_report_bundle,
    render_report,
)
from tests.fixtures.samples import (
    NOW,
    sample_assessment,
    sample_audit_event,
    sample_engagement_rules,
    sample_evidence,
    sample_finding,
    sample_hypothesis,
    sample_inventory_snapshot,
    sample_report_bundle,
    sample_scope_entry,
    sample_task,
)

SARIF_SCHEMA = json.loads(
    (
        Path(__file__).resolve().parents[1] / "fixtures" / "schemas" / "sarif-schema-2.1.0.json"
    ).read_text(encoding="utf-8")
)


class _FakePdfEngine:
    def __init__(self, result: bytes = b"%PDF-1.4 fake") -> None:
        self.result = result
        self.calls: list[str] = []

    def render_pdf(self, html: str) -> bytes:
        self.calls.append(html)
        return self.result


def _bundle(**overrides: Any) -> ReportBundle:
    assessment = overrides.pop(
        "assessment",
        sample_assessment().model_copy(update={"state": AssessmentState.AUTHORIZED}),
    )
    task = overrides.pop("task", sample_task())
    evidence = overrides.pop("evidence", [sample_evidence()])
    findings = overrides.pop("findings", [sample_finding()])
    return build_report_bundle(
        report_id="rpt_test",
        generated_at=NOW,
        assessment=assessment,
        rules=overrides.pop("rules", sample_engagement_rules()),
        scope_entries=overrides.pop("scope_entries", [sample_scope_entry()]),
        inventory=overrides.pop("inventory", sample_inventory_snapshot()),
        tasks=overrides.pop("tasks", [task]),
        executions=overrides.pop("executions", []),
        evidence=evidence,
        hypotheses=overrides.pop("hypotheses", [sample_hypothesis()]),
        findings=findings,
        validations=overrides.pop("validations", []),
        audit_events=overrides.pop("audit_events", []),
        audit_chain_valid=overrides.pop("audit_chain_valid", True),
        extra_limitations=overrides.pop("extra_limitations", []),
    )


def test_incomplete_assessment_cannot_render_as_clean() -> None:
    bundle = _bundle()
    assert bundle.complete is False
    assert bundle.limitations
    codes = {item.code for item in bundle.limitations}
    assert "ASSESSMENT_NOT_COMPLETED" in codes
    assert "TASK_UNFINISHED" in codes


def test_blocked_and_cancelled_tasks_are_listed() -> None:
    blocked = sample_task().model_copy(
        update={
            "status": TaskStatus.BLOCKED,
            "error_code": ErrorCode.SCOPE_VIOLATION,
        }
    )
    bundle = _bundle(
        assessment=sample_assessment().model_copy(
            update={
                "state": AssessmentState.CANCELLED,
                "terminal_reason": "operator stopped",
            }
        ),
        task=blocked,
    )
    codes = {item.code for item in bundle.limitations}
    assert "ASSESSMENT_NOT_COMPLETED" in codes
    assert "TASK_BLOCKED" in codes
    assert any("operator stopped" in item.message for item in bundle.limitations)


def test_invalid_audit_chain_blocks_completeness() -> None:
    bundle = _bundle(audit_chain_valid=False)
    assert bundle.complete is False
    assert "AUDIT_CHAIN_INVALID" in {item.code for item in bundle.limitations}


def test_complete_record_set_produces_complete_report() -> None:
    completed = sample_assessment().model_copy(update={"state": AssessmentState.COMPLETED})
    succeeded = sample_task().model_copy(update={"status": TaskStatus.SUCCEEDED})
    finding = sample_finding().model_copy(
        update={"proof": sample_finding().proof.model_copy(update={"evidence_refs": ["ev_001"]})}
    )
    bundle = _bundle(assessment=completed, task=succeeded, findings=[finding])
    assert bundle.complete is True
    assert bundle.limitations == []
    assert bundle.untested_areas


def test_untrusted_text_is_redacted_and_escaped() -> None:
    rules = sample_engagement_rules().model_copy(update={"notes": "token=super-secret-value"})
    finding = sample_finding().model_copy(update={"title": "<script>alert(1)</script>"})
    bundle = _bundle(rules=rules, findings=[finding])
    rendered = render_report(bundle, ReportFormat.JSON).content.decode("utf-8")
    assert "super-secret-value" not in rendered
    assert "token=[REDACTED]" in rendered

    html = render_report(bundle, ReportFormat.HTML).content.decode("utf-8")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html

    markdown = render_report(bundle, ReportFormat.MARKDOWN).content.decode("utf-8")
    assert "<script>" not in markdown
    assert "&lt;script&gt;" in markdown


def test_markdown_escape_is_idempotent_for_plain_ids() -> None:
    assert markdown_escape("rpt_001") == "rpt_001"
    assert markdown_escape("a|b") == "a\\|b"


def test_json_report_round_trips_and_is_canonical() -> None:
    bundle = _bundle()
    first = render_report(bundle, ReportFormat.JSON).content
    second = render_report(bundle, ReportFormat.JSON).content
    assert first == second
    assert ReportBundle.model_validate_json(first) == bundle


def test_sarif_report_validates_against_vendored_schema() -> None:
    bundle = _bundle()
    sarif = json.loads(render_report(bundle, ReportFormat.SARIF).content)
    jsonschema.validate(sarif, SARIF_SCHEMA)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["properties"]["kairosReport"]["complete"] is False
    assert run["properties"]["kairosReport"]["limitations"]
    assert run["results"][0]["partialFingerprints"]["kairosFindingId/v1"] == "finding_001"


def test_pdf_uses_injected_engine() -> None:
    engine = _FakePdfEngine()
    bundle = _bundle()
    rendered = render_report(bundle, ReportFormat.PDF, pdf_engine=engine)
    assert rendered.content == b"%PDF-1.4 fake"
    assert rendered.content_type == "application/pdf"
    assert len(engine.calls) == 1
    assert "<html" in engine.calls[0]


def test_pdf_unavailable_is_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(_name: str) -> None:
        raise ImportError("no weasyprint")

    monkeypatch.setattr("reporting.pdf.importlib.import_module", _fail)
    with pytest.raises(PdfRendererUnavailable):
        WeasyPrintEngine().render_pdf("<html></html>")


def test_pdf_engine_invalid_bytes_is_rejected() -> None:
    class _Bad:
        def render_pdf(self, _html: str) -> bytes:
            return b"not a pdf"

    bundle = _bundle()
    with pytest.raises(PdfRenderError):
        render_report(bundle, ReportFormat.PDF, pdf_engine=_Bad())


def test_finding_replay_records_missing_provenance_without_inventing_it() -> None:
    evidence = sample_evidence()
    request = b"GET /api/orders/ord_001 HTTP/1.1\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\n\r\n{}"
    evidence = evidence.model_copy(update={"integrity": build_integrity(request, response)})
    confirmation = sample_audit_event().model_copy(
        update={
            "event_type": "FINDING_CONFIRMED",
            "payload": {
                "finding_id": "finding_001",
                "validator": "differential-control@0.1.0",
                "checks": {"marker_in_test": True, "marker_absent_from_control": True},
                "evidence_refs": ["ev_001"],
            },
        }
    )
    replay = build_finding_replay(
        finding=sample_finding(),
        assessment=sample_assessment(),
        generated_at=NOW,
        tasks=[sample_task()],
        hypotheses=[sample_hypothesis()],
        evidence=[evidence],
        audit_events=[confirmation],
        objects={
            evidence.artifacts.request_ref: request,
            evidence.artifacts.response_ref: response,
        },
    )
    assert replay.finding.finding_id == "finding_001"
    assert replay.task is not None
    assert replay.hypothesis is not None
    assert replay.skill_ref == "web.authz.object-access@1.0.0"
    assert replay.exchanges[0].integrity_verified is True
    assert replay.exchanges[0].deciding_response is True
    assert "GET /api/orders" in (replay.exchanges[0].request_preview or "")
    assert replay.validations[0].verdict is ConfidenceStatus.CONFIRMED
    codes = {item.code for item in replay.limitations}
    assert "EVIDENCE_NOT_RECORDED" in codes
    assert "VALIDATION_RECORD_RECONSTRUCTED" in codes
    assert "AGENT_PROVENANCE_NOT_RECORDED" in codes
    assert "MODEL_PROVENANCE_NOT_RECORDED" in codes
    assert "FINDING_NOT_CONFIRMED" in codes


def test_finding_replay_marks_the_first_proof_reference_as_deciding() -> None:
    path = "/api/orders/ord_001"
    profiles = {
        "ev_owner": "user_a",
        "ev_anonymous": "anonymous",
        "ev_viewer_first": "user_b",
        "ev_viewer_repeat": "user_b",
    }
    evidence = []
    objects: dict[str, bytes] = {}
    for ref, profile in profiles.items():
        request = f"GET {path} as {profile}".encode()
        status = 403 if profile == "anonymous" else 200
        response = f"HTTP/1.1 {status} OK\r\n\r\n{{}}".encode()
        base = sample_evidence()
        record = base.model_copy(
            update={
                "evidence_id": ref,
                "context": base.context.model_copy(update={"auth_profile": profile}),
                "artifacts": EvidenceArtifacts(
                    request_ref=f"object://replay/{ref}/request",
                    response_ref=f"object://replay/{ref}/response",
                ),
                "integrity": build_integrity(request, response),
            }
        )
        evidence.append(record)
        objects[record.artifacts.request_ref] = request
        objects[record.artifacts.response_ref] = response

    finding = sample_finding().model_copy(
        update={
            "proof": sample_finding().proof.model_copy(
                update={
                    "evidence_refs": [
                        "ev_viewer_repeat",
                        "ev_owner",
                        "ev_anonymous",
                        "ev_viewer_first",
                    ]
                }
            )
        }
    )
    replay = build_finding_replay(
        finding=finding,
        assessment=sample_assessment(),
        generated_at=NOW,
        tasks=[sample_task()],
        hypotheses=[sample_hypothesis()],
        evidence=evidence,
        audit_events=[],
        objects=objects,
    )

    assert replay.exchanges[0].evidence.evidence_id == "ev_viewer_repeat"
    assert replay.exchanges[0].deciding_response is True
    assert not any(item.deciding_response for item in replay.exchanges[1:])


def test_replay_prefers_persisted_validations_and_provenance() -> None:
    from contracts.enums import AgentRole
    from contracts.finding import ValidationResult

    evidence = sample_evidence()
    request = b"GET /api/orders/ord_001 HTTP/1.1\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\n\r\n{}"
    evidence = evidence.model_copy(update={"integrity": build_integrity(request, response)})
    persisted = ValidationResult(
        candidate_id="finding_001",
        validator="differential-control@0.1.0",
        checks={"marker_in_test": True, "marker_absent_from_control": True},
        markers_matched=["marker:<kx0123456789abcdef>"],
        evidence_refs=[evidence.evidence_id],
        verdict=ConfidenceStatus.CONFIRMED,
        reasons=["the signal appears only in the test exchange"],
    )
    replay = build_finding_replay(
        finding=sample_finding(),
        assessment=sample_assessment(),
        generated_at=NOW,
        tasks=[sample_task()],
        hypotheses=[sample_hypothesis()],
        evidence=[evidence],
        audit_events=[],
        objects={
            evidence.artifacts.request_ref: request,
            evidence.artifacts.response_ref: response,
        },
        validations=[persisted],
        agent_role=AgentRole.PLANNER,
        model_profile="glm",
        model_id="glm-4-plus",
        agent_provenance_recorded=True,
        model_provenance_recorded=True,
    )
    codes = {item.code for item in replay.limitations}
    assert "VALIDATION_RECORD_RECONSTRUCTED" not in codes
    assert "AGENT_PROVENANCE_NOT_RECORDED" not in codes
    assert "MODEL_PROVENANCE_NOT_RECORDED" not in codes
    assert replay.validations[0].markers_matched == ["marker:<kx0123456789abcdef>"]
    assert replay.validations[0].reasons == ["the signal appears only in the test exchange"]
    assert replay.agent_role is AgentRole.PLANNER
    assert replay.model_profile == "glm"
    assert replay.model_id == "glm-4-plus"


def test_replay_flags_missing_supporting_files() -> None:
    replay = build_finding_replay(
        finding=sample_finding(),
        assessment=sample_assessment(),
        generated_at=NOW,
        tasks=[],
        hypotheses=[],
        evidence=[sample_evidence()],
        audit_events=[],
        objects={},
    )
    codes = {item.code for item in replay.limitations}
    assert "TASK_NOT_RECORDED" in codes
    assert "HYPOTHESIS_NOT_RECORDED" in codes
    assert "SUPPORTING_FILE_MISSING" in codes
    assert "EVIDENCE_INTEGRITY_FAILED" in codes
    assert all(item.sha256 is None for item in replay.supporting_files)


def test_golden_sample_bundle_still_renders() -> None:
    bundle = sample_report_bundle()
    for report_format in ReportFormat:
        if report_format is ReportFormat.PDF:
            continue
        assert render_report(bundle, report_format).content
