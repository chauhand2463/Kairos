"""When traces are sent to Langfuse, and that a scan never depends on it."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import httpx
import pytest
from orchestrator.runner import Phase1Runner
from orchestrator.tracing import LangfuseTracer

from contracts.enums import AssessmentState
from tests.fixtures.samples import sample_engagement_rules
from tests.unit.phase1_fakes import UNIT_TEST_NOW, FakeUnitOfWorkFactory, InMemoryWorkflowStore
from tests.unit.test_orchestrator_runner import ASSESSMENT_ID, FakeWorkerClient, _report

ON = {
    "LANGFUSE_ENABLED": "true",
    "LANGFUSE_BASE_URL": "https://langfuse.example.test/",
    "LANGFUSE_PUBLIC_KEY": "pk-test",
    "LANGFUSE_SECRET_KEY": "sk-test",
}


def test_tracing_is_off_unless_it_is_turned_on() -> None:
    assert LangfuseTracer.from_env({}) is None
    assert LangfuseTracer.from_env({**ON, "LANGFUSE_ENABLED": "false"}) is None
    assert isinstance(LangfuseTracer.from_env(ON), LangfuseTracer)


@pytest.mark.parametrize("name", [name for name in ON if name != "LANGFUSE_ENABLED"])
def test_a_missing_setting_is_reported(name: str, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert LangfuseTracer.from_env({**ON, name: ""}) is None
    assert "no traces are sent" in caplog.text


def test_the_secret_key_can_come_from_a_file(tmp_path: Path) -> None:
    file = tmp_path / "key"
    env = {**ON, "LANGFUSE_SECRET_KEY": "", "LANGFUSE_SECRET_KEY_FILE": str(file)}
    file.write_text("sk-test\n", encoding="utf-8")
    assert isinstance(LangfuseTracer.from_env(env), LangfuseTracer)
    file.write_text("", encoding="utf-8")
    assert LangfuseTracer.from_env(env) is None


def _blocked_scan(answer: int) -> tuple[InMemoryWorkflowStore, list[httpx.Request]]:
    sent: list[httpx.Request] = []

    def langfuse(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(answer, json={})

    store = InMemoryWorkflowStore(state=AssessmentState.PREFLIGHT, rules=sample_engagement_rules())
    runner = Phase1Runner(
        FakeUnitOfWorkFactory(store),
        FakeWorkerClient(report=_report(passed=False)),  # type: ignore[arg-type]
        clock=lambda: UNIT_TEST_NOW,
        tracer=LangfuseTracer(
            "https://langfuse.example.test/",
            "pk-test",
            "sk-test",
            transport=httpx.MockTransport(langfuse),
        ),
    )
    assert runner.process_assessment(ASSESSMENT_ID) == "BLOCKED"
    # Ended: nothing is left to do, so nothing is sent again.
    assert runner.process_assessment(ASSESSMENT_ID) == "BLOCKED"
    return store, sent


def test_a_blocked_scan_is_sent_once_and_as_an_error() -> None:
    _, sent = _blocked_scan(200)

    (request,) = sent
    assert str(request.url) == "https://langfuse.example.test/api/public/otel/v1/traces"
    assert request.headers["x-langfuse-ingestion-version"] == "4"
    (scan,) = json.loads(request.content)["resourceSpans"][0]["scopeSpans"][0]["spans"]
    values = {item["key"]: item["value"]["stringValue"] for item in scan["attributes"]}
    assert values["langfuse.observation.level"] == "ERROR"
    assert values["langfuse.observation.metadata.state"] == "BLOCKED"


def test_a_refusal_by_langfuse_changes_nothing_and_shows_no_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store, sent = _blocked_scan(401)

    assert len(sent) == 1
    assert store.assessment.state is AssessmentState.BLOCKED
    assert "no Langfuse trace" in caplog.text
    assert "sk-test" not in caplog.text
