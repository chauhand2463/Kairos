"""Phase 6 correlation tests: confidence, CVSS, classification, dedup.

Deterministic only; no sockets, no target I/O, no model calls.
"""

from __future__ import annotations

from cvss import CVSS4

from contracts.enums import ConfidenceStatus, SeverityRating
from contracts.finding import (
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
)
from correlation import (
    CLASSIFICATION_TABLE,
    ConfidenceInputs,
    CorrelationGroup,
    assess_confidence,
    classify,
    compute_cvss,
    correlate_findings,
    root_cause_signature,
    scope_certainty,
)
from tests.fixtures.samples import ORIGIN, sample_engagement_rules


def _finding(
    finding_id: str, url: str, parameter: str | None = None, evidence: str = "ev_001"
) -> Finding:
    return Finding(
        finding_id=finding_id,
        assessment_id="asmt_001",
        title=f"Reflection at {url}",
        classification=FindingClassification(cwe="CWE-79", owasp_category="A03:2021 - Injection"),
        severity=FindingSeverity(
            rating=SeverityRating.MEDIUM,
            rationale="A controlled value was reflected verbatim.",
        ),
        confidence=FindingConfidence(status=ConfidenceStatus.PROBABLE),
        affected=FindingAffected(url=url, method="GET", parameter=parameter),
        proof=FindingProof(
            evidence_refs=[evidence],
            reproduction_steps=["Replay the stored request."],
            verified=False,
        ),
        remediation=FindingRemediation(summary="Encode reflected values."),
    )


# ---------------------------------------------------------------- confidence


def test_passive_inputs_score_below_the_confirmation_gate() -> None:
    assessment = assess_confidence(
        ConfidenceInputs(
            evidence_refs=1,
            evidence_verified=True,
            reproducible=False,
            differential_proven=False,
            scope_certainty=1.0,
        )
    )
    assert assessment.status is ConfidenceStatus.PROBABLE
    # 100 x (0.35*1 + 0.30*0.5 + 0.20*0 + 0.15*1) = 65.0
    assert assessment.score == 65.0
    names = {check.name: check.passed for check in assessment.checks}
    assert names["mandatory_evidence"] is True
    assert names["negative_control"] is False


def test_confirmed_inputs_reach_the_full_score() -> None:
    assessment = assess_confidence(
        ConfidenceInputs(
            evidence_refs=2,
            evidence_verified=True,
            reproducible=True,
            differential_proven=True,
            scope_certainty=1.0,
        )
    )
    assert assessment.status is ConfidenceStatus.CONFIRMED
    assert assessment.score == 100.0
    assert all(check.passed for check in assessment.checks)


def test_unreproduced_control_caps_the_status_at_probable() -> None:
    assessment = assess_confidence(
        ConfidenceInputs(
            evidence_refs=2,
            evidence_verified=True,
            reproducible=False,
            differential_proven=True,
            scope_certainty=1.0,
        )
    )
    assert assessment.status is ConfidenceStatus.PROBABLE


def test_missing_evidence_caps_the_status_at_suspected() -> None:
    assessment = assess_confidence(
        ConfidenceInputs(
            evidence_refs=0,
            evidence_verified=False,
            reproducible=False,
            differential_proven=False,
            scope_certainty=1.0,
        )
    )
    assert assessment.status is ConfidenceStatus.SUSPECTED
    # Only scope certainty survives the hard gate: 100 x 0.15 = 15.0.
    assert assessment.score == 15.0


def test_unverified_evidence_caps_the_status_at_suspected() -> None:
    assessment = assess_confidence(
        ConfidenceInputs(
            evidence_refs=1,
            evidence_verified=False,
            reproducible=False,
            differential_proven=False,
            scope_certainty=1.0,
        )
    )
    assert assessment.status is ConfidenceStatus.SUSPECTED


def test_missing_control_caps_the_status_at_probable() -> None:
    assessment = assess_confidence(
        ConfidenceInputs(
            evidence_refs=2,
            evidence_verified=True,
            reproducible=True,
            differential_proven=False,
            scope_certainty=1.0,
        )
    )
    assert assessment.status is ConfidenceStatus.PROBABLE
    assert assessment.score == 80.0


def test_scope_certainty_reflects_explicit_and_wildcard_origins() -> None:
    rules = sample_engagement_rules()
    assert scope_certainty(rules, f"{ORIGIN}/api/search") == 1.0
    assert scope_certainty(rules, "https://other.example.test:443/api") == 0.0
    wildcard = rules.model_copy(
        update={
            "allow_wildcard_origins": True,
            "target": rules.target.model_copy(update={"origins": ["https://*.example.test:443"]}),
        }
    )
    assert scope_certainty(wildcard, f"{ORIGIN}/api/search") == 0.5


# ---------------------------------------------------------------------- CVSS


def test_every_classification_check_has_a_cvss_vector() -> None:
    for check_id in CLASSIFICATION_TABLE:
        scored = compute_cvss(check_id)
        assert scored is not None, f"{check_id} has no maintained CVSS vector"
        version, score, rating = scored
        assert version == "4.0"
        assert 0.0 <= score <= 10.0
        bands = ((0.0, "INFO"), (3.9, "LOW"), (6.9, "MEDIUM"), (8.9, "HIGH"), (10.0, "CRITICAL"))
        assert rating.value == next(name for top, name in bands if score <= top)


def test_cvss_score_comes_from_the_library_not_a_hardcoded_number() -> None:
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
    scored = compute_cvss("reflected_xss")
    assert scored is not None
    assert scored[1] == float(CVSS4(vector).scores()[0])


def test_unknown_check_gets_no_score() -> None:
    assert compute_cvss("not_a_check") is None


# ------------------------------------------------------------- classification


def test_classification_table_covers_every_platform_check() -> None:
    # The orchestrator's stable check ids must all be classified; this guard
    # fails when a check drifts out of the maintained table.
    from orchestrator.analysis import ACTIVE_CHECKS, PASSIVE_CHECKS

    for check_id in (*PASSIVE_CHECKS, *ACTIVE_CHECKS):
        entry = classify(check_id)
        assert entry is not None, f"{check_id} is missing from the classification table"
        assert entry.cwe.startswith("CWE-")
        assert entry.owasp_category


def test_analysis_issues_agree_with_the_classification_table() -> None:
    from orchestrator.analysis import (
        ACTIVE_CHECKS,
        SecurityIssue,
        issues_to_findings,
    )

    issues = tuple(
        SecurityIssue(
            check_id=check_id,
            title=f"issue {check_id}",
            cwe=classify(check_id).cwe if classify(check_id) else "CWE-0",
            owasp_category=(classify(check_id).owasp_category if classify(check_id) else "unknown"),
            confidence=ConfidenceStatus.PROBABLE,
            rationale="rationale",
            remediation="remediation",
            affected_url=f"{ORIGIN}/api/x",
            affected_method="GET",
            evidence_ref="ev_001",
            parameter="q",
            category="injection",
        )
        for check_id in ACTIVE_CHECKS
    )
    findings = issues_to_findings(issues, assessment_id="asmt_001")
    by_title = {finding.title: finding for finding in findings}
    assert len(by_title) == len(ACTIVE_CHECKS)
    for check_id in ACTIVE_CHECKS:
        finding = by_title[f"issue {check_id}"]
        entry = classify(check_id)
        assert entry is not None
        assert finding.classification.cwe == entry.cwe
        assert finding.classification.owasp_category == entry.owasp_category
        # Every classified check also carries a library-computed CVSS score.
        assert finding.severity.score is not None
        assert finding.severity.cvss_version == "4.0"
        # Deterministic analysis never mints CONFIRMED and scores the
        # no-control state, not a full one.
        assert finding.confidence.status is ConfidenceStatus.PROBABLE
        assert finding.confidence.score == 65.0


# ---------------------------------------------------------------- correlation


def test_root_cause_signature_merges_only_on_full_tuple_match() -> None:
    first = _finding("fnd_001", f"{ORIGIN}/api/search", "q")
    duplicate = _finding("fnd_002", f"{ORIGIN}/api/search", "q", "ev_002")
    different_parameter = _finding("fnd_003", f"{ORIGIN}/api/search", "page")
    different_endpoint = _finding("fnd_004", f"{ORIGIN}/api/orders", "q")

    def signature(finding: Finding) -> str:
        return root_cause_signature(
            finding,
            vulnerability_class=finding.classification.cwe,
            root_cause_hypothesis=finding.title,
        )

    assert signature(first) == signature(duplicate)
    assert signature(first) != signature(different_parameter)
    assert signature(first) != signature(different_endpoint)


def test_correlate_findings_groups_by_signature_and_keeps_singletons() -> None:
    first = _finding("fnd_001", f"{ORIGIN}/api/search", "q")
    duplicate = _finding("fnd_002", f"{ORIGIN}/api/search", "q", "ev_002")
    other = _finding("fnd_003", f"{ORIGIN}/api/orders", "id")

    groups = correlate_findings(
        [first, duplicate, other], vulnerability_class_for=lambda f: f.classification.cwe
    )
    assert all(isinstance(group, CorrelationGroup) for group in groups)
    clustered = [group for group in groups if group.is_duplicate_cluster]
    assert len(clustered) == 1
    assert {item.finding_id for item in clustered[0].findings} == {"fnd_001", "fnd_002"}
    assert sum(len(group.findings) for group in groups) == 3
