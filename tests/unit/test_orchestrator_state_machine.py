"""Deterministic Phase 1 assessment state-machine tests."""

from __future__ import annotations

from itertools import pairwise

import pytest
from orchestrator.state_machine import (
    ALLOWED_TRANSITIONS,
    PHASE1_FORWARD,
    InvalidAssessmentTransition,
    allowed_transitions,
    can_transition,
    is_terminal,
    missing_phase1_states,
    next_phase1_state,
    require_transition,
)

from contracts.enums import TERMINAL_ASSESSMENT_STATES, AssessmentState

FORWARD_CHAIN = [
    AssessmentState.CREATED,
    AssessmentState.PREFLIGHT,
    AssessmentState.AUTHORIZED,
    AssessmentState.AUTHENTICATION,
    AssessmentState.CONTEXT_BUILD,
    AssessmentState.PLANNING,
    AssessmentState.EXECUTION,
    AssessmentState.VALIDATION,
    AssessmentState.CORRELATION,
    AssessmentState.REPORTING,
    AssessmentState.COMPLETED,
]


def test_forward_chain_is_single_deterministic_path() -> None:
    chain = [AssessmentState.CREATED]
    while (following := next_phase1_state(chain[-1])) is not None:
        chain.append(following)
    assert chain == FORWARD_CHAIN
    for current, following in pairwise(FORWARD_CHAIN):
        assert frozenset({following}) <= PHASE1_FORWARD[current]
    # The mapping-gap terminal is an allowed extra exit from REPORTING.
    assert (
        AssessmentState.COMPLETED_WITH_LIMITATIONS in allowed_transitions(AssessmentState.REPORTING)
    )
    assert missing_phase1_states(chain) == []


def test_missing_states_reports_skipped_forward_states_in_order() -> None:
    assert missing_phase1_states(
        [AssessmentState.CREATED, AssessmentState.EXECUTION, AssessmentState.COMPLETED]
    ) == [
        AssessmentState.PREFLIGHT,
        AssessmentState.AUTHORIZED,
        AssessmentState.AUTHENTICATION,
        AssessmentState.CONTEXT_BUILD,
        AssessmentState.PLANNING,
        AssessmentState.VALIDATION,
        AssessmentState.CORRELATION,
        AssessmentState.REPORTING,
    ]
    assert missing_phase1_states([]) == FORWARD_CHAIN


@pytest.mark.parametrize(
    ("current", "new", "expected"),
    [
        (AssessmentState.CREATED, AssessmentState.PREFLIGHT, True),
        (AssessmentState.CREATED, AssessmentState.AUTHORIZED, False),
        (AssessmentState.PREFLIGHT, AssessmentState.AUTHORIZED, True),
        (AssessmentState.AUTHORIZED, AssessmentState.EXECUTION, False),
        (AssessmentState.AUTHORIZED, AssessmentState.AUTHENTICATION, True),
        (AssessmentState.AUTHENTICATION, AssessmentState.CONTEXT_BUILD, True),
        (AssessmentState.CONTEXT_BUILD, AssessmentState.PLANNING, True),
        (AssessmentState.PLANNING, AssessmentState.EXECUTION, True),
        (AssessmentState.EXECUTION, AssessmentState.VALIDATION, True),
        (AssessmentState.VALIDATION, AssessmentState.CORRELATION, True),
        (AssessmentState.CORRELATION, AssessmentState.REPORTING, True),
        (AssessmentState.REPORTING, AssessmentState.COMPLETED, True),
        (AssessmentState.EXECUTION, AssessmentState.COMPLETED, False),
        (AssessmentState.EXECUTION, AssessmentState.AUTHORIZED, False),
        (AssessmentState.DISCOVERY, AssessmentState.AUTHENTICATION, True),
        (AssessmentState.DISCOVERY, AssessmentState.PLANNING, False),
        (AssessmentState.PREFLIGHT, AssessmentState.BLOCKED, True),
        (AssessmentState.EXECUTION, AssessmentState.FAILED, True),
        (AssessmentState.CREATED, AssessmentState.CANCELLED, True),
        (AssessmentState.DISCOVERY, AssessmentState.CANCELLED, True),
        (AssessmentState.COMPLETED, AssessmentState.CANCELLED, False),
        (AssessmentState.BLOCKED, AssessmentState.CREATED, False),
    ],
)
def test_explicit_transition_matrix(
    current: AssessmentState, new: AssessmentState, expected: bool
) -> None:
    assert can_transition(current, new) is expected
    if expected:
        require_transition(current, new)
    else:
        with pytest.raises(InvalidAssessmentTransition) as exc_info:
            require_transition(current, new)
        assert current.value in str(exc_info.value)
        assert new.value in str(exc_info.value)
        assert "not allowed" in str(exc_info.value)


def test_no_terminal_state_has_an_outgoing_transition() -> None:
    for state in TERMINAL_ASSESSMENT_STATES:
        assert is_terminal(state)
        assert allowed_transitions(state) == frozenset()
        assert next_phase1_state(state) is None


def test_all_transitions_are_consistent_and_never_self_loops() -> None:
    for state in AssessmentState:
        assert state not in allowed_transitions(state)
        for candidate in AssessmentState:
            expected = candidate in ALLOWED_TRANSITIONS[state]
            assert can_transition(state, candidate) is expected
            assert (candidate in allowed_transitions(state)) is expected
