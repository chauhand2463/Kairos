"""A REAL_WORLD engagement needs usable proof of permission, not a filled-in box."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from contracts.api_models import CreateAssessmentRequest
from contracts.authorization_proof import proof_problems
from tests.fixtures.samples import REAL_WORLD_PROOF


def _request(**changes: Any) -> CreateAssessmentRequest:
    values: dict[str, Any] = {
        "name": "Northwind",
        "target_origins": ["https://www.northwind.com:443"],
        "approved_by": "security-owner",
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
        **REAL_WORLD_PROOF,
    }
    return CreateAssessmentRequest.model_validate(values | changes)


def _problems(evidence: str, policy: str | None = None) -> list[str]:
    return proof_problems(
        program_name="Northwind",
        authorization_source="HackerOne",
        evidence_of_authorization=evidence,
        program_policy_reference=policy,
    )


@pytest.mark.parametrize(
    "evidence",
    [
        "https://hackerone.com/northwind",
        "https://wiki.corp.internal/scope/12",
        "SEC-1042",
        "signed-scope.pdf",
        "Email from the owner, 2026-12-01",
        "契約書 2026-12",
    ],
)
def test_a_link_or_a_document_reference_is_proof(evidence: str) -> None:
    assert _problems(evidence) == []
    assert _problems(evidence, policy=evidence) == []


@pytest.mark.parametrize(
    "evidence",
    [
        "",
        "   ",
        "x",
        "xxxxxx1",
        "test 123",
        "TBD-2026",
        "n/a",
        "approved by the owner",
        "https://x",
        "https://example.com/program",
        "https://user:secret@hackerone.com/northwind",
        "http://",
    ],
)
def test_a_placeholder_is_not_proof(evidence: str) -> None:
    (problem,) = _problems(evidence)
    assert problem.startswith("evidence_of_authorization")
    # The text of a link with a password must not come back in an error.
    assert "secret" not in problem
    with pytest.raises(ValidationError, match="need proof of permission"):
        _request(evidence_of_authorization=evidence)


@pytest.mark.parametrize("field", ["program_name", "authorization_source"])
@pytest.mark.parametrize("value", ["", "x", "ab", "test", "N/A", "---", "1234"])
def test_the_program_and_its_source_need_real_names(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match=field):
        _request(**{field: value})


def test_the_optional_policy_link_may_be_empty_but_not_a_placeholder() -> None:
    assert _request(program_policy_reference=None).program_policy_reference is None
    assert _request(program_policy_reference="").program_policy_reference == ""
    with pytest.raises(ValidationError, match="program_policy_reference"):
        _request(program_policy_reference="x")


def test_lab_mode_asks_for_no_proof() -> None:
    request = _request(
        engagement_type="LAB",
        target_origins=["http://aegis-shop:8000"],
        program_name="",
        authorization_source="",
        evidence_of_authorization=None,
    )
    assert request.engagement_type.value == "LAB"
