"""Evidence-bound hypothesis proposals.

An agent may read only observations the platform already captured: pages,
observed parameters, findings and their evidence references. It cannot
open a socket, call a worker, invent an endpoint or change a finding's
confidence. Model output is parsed as data and every endpoint, parameter and
evidence reference is checked against the supplied surface before a proposal
becomes a ``Hypothesis`` contract.

When no model provider is configured the same loop falls back to deterministic
proposals derived from observed parameters and findings. Both paths produce
``SUSPECTED`` hypotheses only; confirmation stays with the differential
validator in ``verification``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from contracts.enums import AgentRole, ConfidenceStatus, ModelOutcome
from contracts.finding import Finding, Hypothesis
from contracts.interfaces import ModelProvider
from contracts.model import ModelRequest, ModelResponse

PROMPT_ID = "kairos.surface_review"
PROMPT_VERSION = "1.1.0"
RESPONSE_SCHEMA = "hypotheses_v1"
MAX_PROPOSALS = 3


def _digest(*parts: object) -> str:
    encoded = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:20]


@dataclass(frozen=True, slots=True)
class ParameterObservation:
    url: str
    name: str
    evidence_ref: str


@dataclass(frozen=True, slots=True)
class PageObservation:
    """One observed page as the AI sees it; ``page`` is like ``GET /orders/{id}``."""

    page: str
    fields: tuple[str, ...]
    requested_by: tuple[str, ...]
    weaknesses: tuple[str, ...]
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SurfaceContext:
    """The only surface an agent is allowed to reason about."""

    assessment_id: str
    task_id: str
    observed_at: datetime
    pages: tuple[PageObservation, ...]
    parameters: tuple[ParameterObservation, ...] = ()
    findings: tuple[Finding, ...] = ()
    # Where the pages are stored as text for a model.
    context_ref: str | None = None
    max_proposals: int = MAX_PROPOSALS


@dataclass(frozen=True, slots=True)
class HypothesisProposal:
    statement: str
    evidence_refs: tuple[str, ...]
    endpoint: str | None = None
    parameter: str | None = None
    source: Literal["deterministic", "model"] = "deterministic"


@dataclass(frozen=True, slots=True)
class LoopResult:
    hypotheses: tuple[Hypothesis, ...]
    model_used: bool
    rejected: int = 0
    notes: tuple[str, ...] = field(default_factory=tuple)
    # Provenance for persistence: the exact request sent and response received
    # when a provider was contacted. Both are None on the deterministic path.
    model_request: ModelRequest | None = None
    model_response: ModelResponse | None = None


class SurfaceHypothesisAgent:
    """Propose hypotheses from verified surface observations only."""

    def deterministic(self, context: SurfaceContext) -> tuple[HypothesisProposal, ...]:
        proposals: list[HypothesisProposal] = []
        seen: set[str] = set()
        for finding in context.findings:
            statement = (
                f"Observed {finding.title} at {finding.affected.url}; replay the stored "
                "exchange and verify the signal with a paired control before treating it "
                "as confirmed."
            )
            self._append(
                proposals,
                seen,
                HypothesisProposal(
                    statement=statement,
                    evidence_refs=tuple(finding.proof.evidence_refs),
                    endpoint=finding.affected.url,
                    parameter=finding.affected.parameter,
                ),
                context.max_proposals,
            )
        for parameter in context.parameters:
            statement = (
                f"Parameter {parameter.name!r} on {parameter.url} accepts client input; "
                "exercise it with a controlled probe and compare against a benign control."
            )
            self._append(
                proposals,
                seen,
                HypothesisProposal(
                    statement=statement,
                    evidence_refs=(parameter.evidence_ref,),
                    endpoint=parameter.url,
                    parameter=parameter.name,
                ),
                context.max_proposals,
            )
        return tuple(proposals)

    def build_request(self, context: SurfaceContext) -> ModelRequest:
        return ModelRequest(
            request_id="req_" + _digest(context.assessment_id, context.task_id, "surface_review"),
            assessment_id=context.assessment_id,
            task_id=context.task_id,
            agent_role=AgentRole.PLANNER,
            prompt_id=PROMPT_ID,
            prompt_version=PROMPT_VERSION,
            capability_requirements=["json"],
            untrusted_context_refs=[context.context_ref] if context.context_ref else [],
            response_schema_name=RESPONSE_SCHEMA,
            metadata={
                "observed_pages": len(context.pages),
                "observed_parameters": len(context.parameters),
                "findings": len(context.findings),
            },
        )

    async def propose(
        self,
        context: SurfaceContext,
        provider: ModelProvider | None = None,
    ) -> LoopResult:
        """Run the proposal loop; a model failure falls back deterministically."""

        deterministic = self.deterministic(context)
        if provider is None:
            return LoopResult(
                hypotheses=self._to_contracts(context, deterministic),
                model_used=False,
            )
        request = self.build_request(context)
        response = await provider.complete(request)
        if response.outcome is not ModelOutcome.SUCCESS:
            return LoopResult(
                hypotheses=self._to_contracts(context, deterministic),
                model_used=False,
                notes=(f"model outcome {response.outcome.value}; deterministic fallback used",),
                model_request=request,
                model_response=response,
            )
        proposals, rejected = self._parse_model_output(response, context)
        if not proposals:
            return LoopResult(
                hypotheses=self._to_contracts(context, deterministic),
                model_used=False,
                rejected=rejected,
                notes=("model returned no admissible proposal; deterministic fallback used",),
                model_request=request,
                model_response=response,
            )
        return LoopResult(
            hypotheses=self._to_contracts(context, proposals),
            model_used=True,
            rejected=rejected,
            model_request=request,
            model_response=response,
        )

    def propose_sync(
        self,
        context: SurfaceContext,
        provider: ModelProvider | None = None,
    ) -> LoopResult:
        """Synchronous adapter for the durable runner.

        The runner calls this after the assessment transaction commits, so no
        database lock is held while a provider is contacted.
        """

        if provider is None:
            return LoopResult(
                hypotheses=self._to_contracts(context, self.deterministic(context)),
                model_used=False,
            )
        import asyncio

        return asyncio.run(self.propose(context, provider))

    def _parse_model_output(
        self,
        response: ModelResponse,
        context: SurfaceContext,
    ) -> tuple[tuple[HypothesisProposal, ...], int]:
        payload: Any
        if response.structured_output is not None:
            payload = response.structured_output
        else:
            try:
                payload = json.loads(response.content)
            except json.JSONDecodeError:
                return (), 1
        raw_items = payload.get("hypotheses") if isinstance(payload, dict) else payload
        if not isinstance(raw_items, list):
            return (), 1

        observed = {item.page: item for item in context.pages}
        proposals: list[HypothesisProposal] = []
        rejected = 0
        for raw in raw_items:
            if len(proposals) >= context.max_proposals:
                break
            if not isinstance(raw, dict):
                rejected += 1
                continue
            statement = raw.get("statement")
            endpoint = raw.get("endpoint")
            parameter = raw.get("parameter")
            refs = raw.get("evidence_refs")
            if not isinstance(statement, str) or not statement.strip():
                rejected += 1
                continue
            page = observed.get(endpoint) if isinstance(endpoint, str) else None
            if page is None:
                rejected += 1
                continue
            if parameter is not None and parameter not in page.fields:
                rejected += 1
                continue
            if not isinstance(refs, list) or not refs:
                rejected += 1
                continue
            ref_values = [ref for ref in refs if isinstance(ref, str)]
            if len(ref_values) != len(refs) or any(
                ref not in page.evidence_refs for ref in ref_values
            ):
                rejected += 1
                continue
            proposals.append(
                HypothesisProposal(
                    # The checked page comes first: the model's own words may name another.
                    statement=f"{page.page}: {statement.strip()}"[:2000],
                    evidence_refs=tuple(dict.fromkeys(ref_values)),
                    endpoint=page.page,
                    parameter=parameter,
                    source="model",
                )
            )
        return tuple(proposals), rejected

    @staticmethod
    def _append(
        proposals: list[HypothesisProposal],
        seen: set[str],
        proposal: HypothesisProposal,
        limit: int,
    ) -> None:
        key = proposal.statement.casefold()
        if key in seen or len(proposals) >= limit:
            return
        seen.add(key)
        proposals.append(proposal)

    @staticmethod
    def _to_contracts(
        context: SurfaceContext,
        proposals: tuple[HypothesisProposal, ...],
    ) -> tuple[Hypothesis, ...]:
        hypotheses: list[Hypothesis] = []
        for proposal in proposals:
            digest = _digest(
                context.assessment_id,
                proposal.statement,
                list(proposal.evidence_refs),
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id=f"hyp_{digest}",
                    assessment_id=context.assessment_id,
                    task_id=context.task_id,
                    statement=proposal.statement,
                    status=ConfidenceStatus.SUSPECTED,
                    evidence_refs=list(proposal.evidence_refs),
                    created_at=context.observed_at,
                )
            )
        return tuple(hypotheses)
