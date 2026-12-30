from __future__ import annotations

from typing import Any

import pytest
from scripts.lab_score import finds, report

from contracts.enums import AssessmentState
from contracts.finding import Finding, FindingAffected, FindingClassification
from tests.fixtures.samples import sample_finding

ISSUE: dict[str, Any] = {
    "id": "shop-001",
    "title": "Any user can read any order",
    "endpoint": {"method": "GET", "path": "/api/orders/{order_id}?view={view}"},
    "cwe": "CWE-639",
}


def _finding(path: str = "/api/orders/2001", cwe: str = "CWE-639", method: str = "GET") -> Finding:
    finding = sample_finding()
    return finding.model_copy(
        update={
            "classification": FindingClassification(
                cwe=cwe, owasp_category=finding.classification.owasp_category
            ),
            "affected": FindingAffected(url=f"http://shop.example.test:8000{path}", method=method),
        }
    )


@pytest.mark.parametrize(
    ("finding", "same"),
    [
        (_finding(), True),
        (_finding("/api/orders/2001?view=1"), True),
        (_finding("/api/orders/2001/items"), False),
        (_finding("/api/orders/"), False),
        (_finding(cwe="CWE-79"), False),
        (_finding(method="PUT"), False),
    ],
)
def test_a_finding_counts_only_for_the_same_bug_on_the_same_page(
    finding: Finding, same: bool
) -> None:
    assert finds(finding, ISSUE) is same


def test_score_counts_found_bugs_and_false_alarms() -> None:
    done = AssessmentState.COMPLETED
    lines, matches, checked = report([ISSUE], done, [_finding(), _finding("/")], fixed=False)
    assert (matches, checked) == (1, 1)
    assert "found" in lines[0]
    assert lines[-1].endswith("not judged: 1")

    assert "missed" in report([ISSUE], done, [], fixed=False)[0][0]
    assert "FALSE ALARM" in report([ISSUE], done, [_finding()], fixed=True)[0][0]
    assert "clean" in report([ISSUE], done, [], fixed=True)[0][0]


def test_a_broken_scan_is_not_a_result() -> None:
    for state in (AssessmentState.FAILED, AssessmentState.EXECUTION):
        lines, matches, checked = report([ISSUE], state, [], fixed=True)
        assert (matches, checked) == (0, 0)
        assert "not measured" in lines[0]
