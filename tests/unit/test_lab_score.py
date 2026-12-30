from __future__ import annotations

from typing import Any

import pytest
from scripts import lab_score
from scripts.lab_score import finds, report
from tui.client import FakeKairosClient, KairosClientError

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


def _report(
    state: AssessmentState, *findings: Finding, fixed: bool = False, logged_in: bool = True
) -> tuple[list[str], int, int]:
    return report([ISSUE], state, list(findings), fixed=fixed, logged_in=logged_in)


def test_score_counts_found_bugs_and_false_alarms() -> None:
    done = AssessmentState.COMPLETED
    lines, matches, checked = _report(done, _finding(), _finding("/"))
    assert (matches, checked) == (1, 1)
    assert "found" in lines[0]
    assert lines[-1].endswith("not judged: 1")

    assert "missed" in _report(done)[0][0]
    assert "FALSE ALARM" in _report(done, _finding(), fixed=True)[0][0]
    assert "clean" in _report(done, fixed=True)[0][0]


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize(
    ("state", "logged_in"),
    [
        (AssessmentState.FAILED, True),
        (AssessmentState.CANCELLED, True),
        (AssessmentState.COMPLETED_WITH_LIMITATIONS, True),  # for example a failed login
        (AssessmentState.COMPLETED, False),
    ],
)
def test_an_incomplete_scan_is_not_a_result_but_keeps_what_it_found(
    state: AssessmentState, logged_in: bool, fixed: bool
) -> None:
    lines, matches, checked = _report(state, fixed=fixed, logged_in=logged_in)
    assert (matches, checked) == (0, 0)
    assert "not measured" in lines[0]
    lines, matches, checked = _report(state, _finding(), fixed=fixed, logged_in=logged_in)
    assert (matches, checked) == (1, 1)
    assert "not measured" not in lines[0]


@pytest.mark.parametrize("broken", ["create_assessment", "get_assessment"])
def test_one_broken_site_does_not_hide_the_others_and_slow_scans_are_stopped(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], broken: str
) -> None:
    client = FakeKairosClient()
    call, calls = getattr(client, broken), []

    def fail_once(argument: Any) -> Any:
        calls.append(argument)
        if len(calls) == 1:
            raise KairosClientError("the API did not answer")
        return call(argument)

    monkeypatch.setattr(client, broken, fail_once)
    monkeypatch.setattr(lab_score.HttpKairosClient, "from_env", lambda: client)
    monkeypatch.setattr(lab_score, "SCAN_MINUTES", -1)

    assert lab_score.main(["aegis-shop"]) == 1

    printed = capsys.readouterr().out
    assert "the API did not answer" in printed
    assert "aegis-shop-fixed (asmt_" in printed
    assert "0 of 0 measured bugs found (4 known in total)" in printed
    states = {detail.assessment.state for detail in client._details.values()}
    assert states == {AssessmentState.CANCELLED}
