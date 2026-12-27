"""Agent proposal-loop tests. No network, no worker, no mutation of findings."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

from agents import (
    HypothesisLoop,
    PageObservation,
    ParameterObservation,
    SurfaceContext,
    SurfaceHypothesisAgent,
)
from contracts.enums import ConfidenceStatus, ModelOutcome
from contracts.fakes import FakeModelProvider
from contracts.model import ModelResponse
from tests.fixtures.samples import sample_finding

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
ASSESSMENT_ID = "asmt_001"
SEARCH_URL = "https://shop.example.test:443/api/search?q=test"
SEARCH_PAGE = "GET /api/search"
PARAMETER_REF = "ev_001"


def _context() -> SurfaceContext:
    return SurfaceContext(
        assessment_id=ASSESSMENT_ID,
        task_id="task_001",
        observed_at=NOW,
        pages=(
            PageObservation(SEARCH_PAGE, ("q",), ("anonymous",), (), ("ev_001",)),
            PageObservation("GET /api/orders/{id}", (), ("user 1",), (), ("ev_002",)),
        ),
        parameters=(ParameterObservation(url=SEARCH_URL, name="q", evidence_ref=PARAMETER_REF),),
        findings=(sample_finding(),),
        context_ref="object://model-context/summary.json",
    )


def _success(payload: object) -> ModelResponse:
    return ModelResponse(
        response_id="res_001",
        request_id="req_001",
        model_profile="fake",
        model_id="fake-1",
        content=json.dumps(payload),
        structured_output=payload if isinstance(payload, dict) else None,
        latency_ms=5,
        finish_reason="stop",
        outcome=ModelOutcome.SUCCESS,
    )


async def test_deterministic_loop_proposes_suspected_hypotheses_only() -> None:
    result = await HypothesisLoop().run(_context())

    assert result.model_used is False
    assert len(result.hypotheses) == 2
    assert {hypothesis.status for hypothesis in result.hypotheses} == {ConfidenceStatus.SUSPECTED}
    assert all(hypothesis.evidence_refs for hypothesis in result.hypotheses)


async def test_model_proposals_must_cite_observed_surface_and_evidence() -> None:
    payload = {
        "hypotheses": [
            {
                "statement": "The q parameter may reflect unsanitized input.",
                "endpoint": SEARCH_PAGE,
                "parameter": "q",
                "evidence_refs": ["ev_001"],
            },
            {
                "statement": "An invented endpoint should be discarded.",
                "endpoint": "GET /admin",
                "parameter": "q",
                "evidence_refs": ["ev_001"],
            },
            {
                "statement": "An invented evidence reference should be discarded.",
                "endpoint": SEARCH_PAGE,
                "parameter": "q",
                "evidence_refs": ["ev_not_observed"],
            },
            {
                "statement": "Evidence of another page should be discarded.",
                "endpoint": SEARCH_PAGE,
                "evidence_refs": ["ev_002"],
            },
            {
                "statement": "A field of no page should be discarded.",
                "endpoint": SEARCH_PAGE,
                "parameter": "is_admin",
                "evidence_refs": ["ev_001"],
            },
        ]
    }
    provider = FakeModelProvider([_success(payload)])

    result = await HypothesisLoop().run(_context(), provider)

    assert result.model_used is True
    assert result.rejected == 4
    assert len(result.hypotheses) == 1
    assert result.hypotheses[0].status is ConfidenceStatus.SUSPECTED
    assert result.hypotheses[0].evidence_refs == ["ev_001"]
    assert result.hypotheses[0].statement.startswith(f"{SEARCH_PAGE}: The q parameter")
    assert len(provider.requests) == 1
    request = provider.requests[0]
    assert request.prompt_id == "kairos.surface_review"
    assert request.response_schema_name == "hypotheses_v1"
    assert request.metadata["observed_parameters"] == 1
    assert request.untrusted_context_refs == ["object://model-context/summary.json"]


async def test_model_failure_falls_back_to_deterministic_proposals() -> None:
    provider = FakeModelProvider(
        [
            ModelResponse(
                response_id="res_002",
                request_id="req_002",
                model_profile="fake",
                model_id="fake-1",
                content="upstream timeout",
                latency_ms=5,
                finish_reason="error",
                outcome=ModelOutcome.PROVIDER_FAILURE,
            )
        ]
    )

    result = await HypothesisLoop().run(_context(), provider)

    assert result.model_used is False
    assert len(result.hypotheses) == 2
    assert any("deterministic fallback" in note for note in result.notes)


async def test_invalid_json_falls_back_to_deterministic_proposals() -> None:
    provider = FakeModelProvider(
        [
            ModelResponse(
                response_id="res_003",
                request_id="req_003",
                model_profile="fake",
                model_id="fake-1",
                content="not json",
                latency_ms=5,
                finish_reason="stop",
                outcome=ModelOutcome.SUCCESS,
            )
        ]
    )

    result = await HypothesisLoop().run(_context(), provider)

    assert result.model_used is False
    assert result.rejected == 1
    assert len(result.hypotheses) == 2


def test_agent_proposals_are_deterministic_and_bounded() -> None:
    agent = SurfaceHypothesisAgent()
    context = replace(_context(), max_proposals=1)

    first = agent.deterministic(context)
    second = agent.deterministic(context)

    assert first == second
    assert len(first) == 1
