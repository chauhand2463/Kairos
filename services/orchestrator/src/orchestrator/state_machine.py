"""Pure Phase 1 assessment state machine. No I/O, clock or randomness."""

from __future__ import annotations

from collections.abc import Iterable

from contracts.enums import TERMINAL_ASSESSMENT_STATES, AssessmentState

PHASE1_FORWARD: dict[AssessmentState, frozenset[AssessmentState]] = {
    AssessmentState.CREATED: frozenset({AssessmentState.PREFLIGHT}),
    AssessmentState.PREFLIGHT: frozenset({AssessmentState.AUTHORIZED}),
    AssessmentState.AUTHORIZED: frozenset({AssessmentState.AUTHENTICATION}),
    AssessmentState.AUTHENTICATION: frozenset({AssessmentState.CONTEXT_BUILD}),
    AssessmentState.CONTEXT_BUILD: frozenset({AssessmentState.PLANNING}),
    AssessmentState.PLANNING: frozenset({AssessmentState.EXECUTION}),
    AssessmentState.EXECUTION: frozenset({AssessmentState.VALIDATION}),
    AssessmentState.VALIDATION: frozenset({AssessmentState.CORRELATION}),
    AssessmentState.CORRELATION: frozenset({AssessmentState.REPORTING}),
    AssessmentState.REPORTING: frozenset({AssessmentState.COMPLETED}),
}
# Asset mapping is optional, and a gap in it must show in the final state (ADR 019).
# Mapping rejoins the lifecycle at AUTHENTICATION, not EXECUTION directly: session
# establishment, context build and planning still have to happen. The mapping-gap
# terminal is also reachable from REPORTING, where completeness is finally judged.
_MAPPING: dict[AssessmentState, frozenset[AssessmentState]] = {
    AssessmentState.AUTHORIZED: frozenset({AssessmentState.DISCOVERY}),
    AssessmentState.DISCOVERY: frozenset({AssessmentState.AUTHENTICATION}),
    AssessmentState.EXECUTION: frozenset({AssessmentState.COMPLETED_WITH_LIMITATIONS}),
    AssessmentState.REPORTING: frozenset({AssessmentState.COMPLETED_WITH_LIMITATIONS}),
}

_FAILURE_STATES = frozenset({AssessmentState.BLOCKED, AssessmentState.FAILED})

ALLOWED_TRANSITIONS: dict[AssessmentState, frozenset[AssessmentState]] = {
    state: frozenset(
        set(PHASE1_FORWARD.get(state, ()))
        | set(_MAPPING.get(state, ()))
        | ({AssessmentState.CANCELLED} if state not in TERMINAL_ASSESSMENT_STATES else set())
        | (_FAILURE_STATES if state in PHASE1_FORWARD or state in _MAPPING else set())
    )
    for state in AssessmentState
}


class InvalidAssessmentTransition(ValueError):
    """Raised when a transition is not permitted by the Phase 1 machine."""


def is_terminal(state: AssessmentState) -> bool:
    return state in TERMINAL_ASSESSMENT_STATES


def allowed_transitions(state: AssessmentState) -> frozenset[AssessmentState]:
    return ALLOWED_TRANSITIONS[state]


def can_transition(current: AssessmentState, new: AssessmentState) -> bool:
    return new in allowed_transitions(current)


def require_transition(current: AssessmentState, new: AssessmentState) -> None:
    if not can_transition(current, new):
        raise InvalidAssessmentTransition(f"{current.value} -> {new.value} is not allowed")


def next_phase1_state(state: AssessmentState) -> AssessmentState | None:
    """Return the single forward Phase 1 state, or None at a terminal/gap."""

    candidates = PHASE1_FORWARD.get(state, frozenset())
    return next(iter(candidates)) if candidates else None


def missing_phase1_states(states: Iterable[AssessmentState]) -> list[AssessmentState]:
    """Report forward states skipped in a supplied sequence."""

    supplied = list(states)
    expected: list[AssessmentState] = [AssessmentState.CREATED]
    while True:
        following = next_phase1_state(expected[-1])
        if following is None:
            break
        expected.append(following)
    return [state for state in expected if state not in supplied]
