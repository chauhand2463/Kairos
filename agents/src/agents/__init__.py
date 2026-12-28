"""AI Hacker agents package: proposals only, never execution."""

from agents.hypothesis import (
    MAX_PROPOSALS,
    PROMPT_ID,
    PROMPT_VERSION,
    HypothesisProposal,
    LoopResult,
    PageObservation,
    ParameterObservation,
    SurfaceContext,
    SurfaceHypothesisAgent,
)
from agents.loop import HypothesisLoop

__all__ = [
    "MAX_PROPOSALS",
    "PROMPT_ID",
    "PROMPT_VERSION",
    "HypothesisLoop",
    "HypothesisProposal",
    "LoopResult",
    "PageObservation",
    "ParameterObservation",
    "SurfaceContext",
    "SurfaceHypothesisAgent",
]
