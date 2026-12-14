"""A bounded observe -> propose -> stop loop for hypothesis generation.

The loop has no execution step by design. It reads a supplied surface snapshot,
asks the agent for at most a fixed number of proposals, and returns contracts
with ``SUSPECTED`` status. Persisting them and later validating them are
separate, deterministic steps in the orchestrator and verification services.
"""

from __future__ import annotations

from agents.hypothesis import (
    HypothesisProposal,
    LoopResult,
    SurfaceContext,
    SurfaceHypothesisAgent,
)
from contracts.interfaces import ModelProvider


class HypothesisLoop:
    def __init__(self, agent: SurfaceHypothesisAgent | None = None) -> None:
        self._agent = agent or SurfaceHypothesisAgent()

    @property
    def agent(self) -> SurfaceHypothesisAgent:
        return self._agent

    async def run(
        self,
        context: SurfaceContext,
        provider: ModelProvider | None = None,
    ) -> LoopResult:
        return await self._agent.propose(context, provider)

    def run_sync(
        self,
        context: SurfaceContext,
        provider: ModelProvider | None = None,
    ) -> LoopResult:
        return self._agent.propose_sync(context, provider)


__all__ = [
    "HypothesisLoop",
    "HypothesisProposal",
    "LoopResult",
    "SurfaceContext",
    "SurfaceHypothesisAgent",
]
