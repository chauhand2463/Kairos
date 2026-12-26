"""Scan-profile planning tests: bounded, observed-only, non-destructive probes."""

from __future__ import annotations

import pytest
from orchestrator.analysis import CHECK_OPEN_REDIRECT, CHECK_REFLECTED_XSS, CHECK_SQL_ERROR
from orchestrator.scan_profiles import (
    PROFILE_MAX_PROBES,
    ProbeCandidate,
    plan_active_probes,
    plan_control_probes,
    probe_signal,
)
from policy_engine.validators import intent_violations
from pydantic import ValidationError

from contracts.assessment import EngagementConstraints, EngagementRules
from contracts.enums import (
    ActionType,
    ErrorCode,
    ParameterLocation,
    ParameterType,
    RiskLevel,
    ScanProfile,
)
from tests.fixtures.samples import NOW, ORIGIN, sample_engagement_rules


def _rules(
    profile: ScanProfile,
    *,
    allow_weaponized: bool = False,
    allowed_paths: list[str] | None = None,
    excluded_paths: list[str] | None = None,
    categories: list[str] | None = None,
    state_modification: bool = False,
) -> EngagementRules:
    base = sample_engagement_rules()
    constraints = EngagementConstraints(
        max_requests_per_second=3,
        max_concurrent_requests=5,
        max_total_requests=10_000,
        destructive_testing=False,
        state_modification=state_modification,
        allowed_categories=categories
        or ["reconnaissance", "authorization", "injection", "access_control"],
        prohibited_categories=[],
    )
    target = base.target.model_copy(
        update={
            "allowed_paths": allowed_paths or ["/api/search"],
            "excluded_paths": excluded_paths or [],
        }
    )
    return base.model_copy(
        update={
            "scan_profile": profile,
            "allow_weaponized": allow_weaponized,
            "constraints": constraints,
            "target": target,
        }
    )


def _candidate(
    *,
    name: str = "q",
    location: ParameterLocation = ParameterLocation.QUERY,
    observed_type: ParameterType = ParameterType.STRING,
    owning_profile: str = "anonymous",
    observed_url: str | None = None,
    method: str = "GET",
) -> ProbeCandidate:
    return ProbeCandidate(
        origin=ORIGIN,
        method=method,
        observed_url=observed_url or f"{ORIGIN}/api/search?{name}=hello",
        name=name,
        location=location,
        observed_type=observed_type,
        owning_profile=owning_profile,
    )


def test_passive_profile_plans_no_active_probes() -> None:
    assert (
        plan_active_probes("asmt_001", _rules(ScanProfile.PASSIVE), [_candidate()], now=NOW) == []
    )


def _form_candidate() -> ProbeCandidate:
    return _candidate(
        name="display_name",
        location=ParameterLocation.FORM,
        method="POST",
        observed_url=f"{ORIGIN}/api/search",
    )


def test_form_probes_need_a_state_modifying_weaponized_engagement() -> None:
    assert (
        plan_active_probes("asmt_001", _rules(ScanProfile.ACTIVE), [_form_candidate()], now=NOW)
        == []
    )
    no_state = _rules(ScanProfile.WEAPONIZED, allow_weaponized=True)
    assert plan_active_probes("asmt_001", no_state, [_form_candidate()], now=NOW) == []


def test_post_form_candidates_plan_body_probes_with_controls() -> None:
    rules = _rules(ScanProfile.WEAPONIZED, allow_weaponized=True, state_modification=True)
    probes = plan_active_probes("asmt_001", rules, [_form_candidate()], now=NOW)
    assert probes
    for intent in probes:
        assert intent.target.method == "POST"
        assert intent.target.path == "/api/search"
        assert intent.risk_level is RiskLevel.STATE_CHANGING
        assert intent.body_content_type == "application/x-www-form-urlencoded"
        assert set(intent.body_values) == {"display_name"}
    controls = plan_control_probes("asmt_001", rules, probes, now=NOW)
    assert len(controls) == len(probes)
    for probe, control in zip(probes, controls, strict=True):
        signal = probe_signal(probe)
        assert signal is not None
        _check, canary, parameter = signal
        assert control.target.method == "POST"
        assert control.body_values[parameter] != canary
        assert control.body_values[parameter].startswith("<ctl") or control.body_values[
            parameter
        ].startswith("kxctl")
        # The control's own values must never look like a probe.
        assert probe_signal(control) is None


def test_same_route_form_fields_each_receive_body_probes() -> None:
    rules = _rules(ScanProfile.WEAPONIZED, allow_weaponized=True, state_modification=True)
    candidates = [
        _form_candidate(),
        _candidate(
            name="email",
            location=ParameterLocation.FORM,
            method="POST",
            observed_url=f"{ORIGIN}/api/search",
        ),
    ]

    intents = plan_active_probes("asmt_001", rules, candidates, now=NOW)

    assert len(intents) == 4
    assert {next(iter(intent.body_values)) for intent in intents} == {"display_name", "email"}
    assert len({intent.action_id for intent in intents}) == len(intents)


def test_query_candidates_stay_get_and_non_get_query_routes_are_not_probed() -> None:
    intents = plan_active_probes(
        "asmt_001",
        _rules(ScanProfile.ACTIVE),
        [_candidate(method="POST")],
        now=NOW,
    )
    assert intents == []


def test_active_profile_plans_only_bounded_controlled_observed_probes() -> None:
    intents = plan_active_probes("asmt_001", _rules(ScanProfile.ACTIVE), [_candidate()], now=NOW)

    assert intents
    assert len(intents) <= PROFILE_MAX_PROBES[ScanProfile.ACTIVE]
    assert {intent.risk_level for intent in intents} == {RiskLevel.CONTROLLED}
    assert {intent.action_type for intent in intents} == {ActionType.HTTP_REQUEST}
    assert all(intent.auth_profile == "anonymous" for intent in intents)
    assert all(intent.target.origin == ORIGIN for intent in intents)
    assert len({intent.action_id for intent in intents}) == len(intents)
    assert all("q=" in intent.target.path for intent in intents)
    # A string parameter gets the reflection and quote probes only.
    assert len(intents) == 2
    purposes = " ".join(intent.purpose for intent in intents)
    assert CHECK_REFLECTED_XSS in purposes
    assert CHECK_SQL_ERROR in purposes


def test_probe_planning_is_deterministic() -> None:
    rules = _rules(ScanProfile.ACTIVE)
    first = plan_active_probes("asmt_001", rules, [_candidate()], now=NOW)
    second = plan_active_probes("asmt_001", rules, [_candidate()], now=NOW)
    assert first == second
    # Canaries are URL-encoded, so the raw '<' never appears in the request path.
    assert all("%27" in intent.target.path or "%3C" in intent.target.path for intent in first)


def test_explicit_limit_is_respected() -> None:
    intents = plan_active_probes(
        "asmt_001", _rules(ScanProfile.ACTIVE), [_candidate()], now=NOW, limit=1
    )
    assert len(intents) == 1


def test_authenticated_observations_are_not_replayed_anonymously() -> None:
    intents = plan_active_probes(
        "asmt_001", _rules(ScanProfile.ACTIVE), [_candidate(owning_profile="user_a")], now=NOW
    )
    assert intents == []


def test_excluded_paths_are_never_probed() -> None:
    rules = _rules(
        ScanProfile.ACTIVE,
        allowed_paths=["/api"],
        excluded_paths=["/api/search"],
    )
    assert plan_active_probes("asmt_001", rules, [_candidate()], now=NOW) == []


def test_non_query_parameters_are_not_probed() -> None:
    intents = plan_active_probes(
        "asmt_001",
        _rules(ScanProfile.ACTIVE),
        [_candidate(location=ParameterLocation.BODY)],
        now=NOW,
    )
    assert intents == []


def test_templated_routes_are_not_probed() -> None:
    intents = plan_active_probes(
        "asmt_001",
        _rules(ScanProfile.ACTIVE),
        [_candidate(observed_url=f"{ORIGIN}/api/search/{{id}}?q=hello")],
        now=NOW,
    )
    assert intents == []


def test_body_candidates_with_non_post_method_are_not_probed() -> None:
    intents = plan_active_probes(
        "asmt_001",
        _rules(ScanProfile.ACTIVE),
        [_candidate(name="f", location=ParameterLocation.FORM, method="PUT")],
        now=NOW,
    )
    assert intents == []


def test_redirect_parameter_adds_the_open_redirect_probe() -> None:
    intents = plan_active_probes(
        "asmt_001",
        _rules(ScanProfile.ACTIVE),
        [_candidate(name="next")],
        now=NOW,
    )
    assert any(CHECK_OPEN_REDIRECT in intent.purpose for intent in intents)
    assert any("kairos.invalid" in intent.target.path for intent in intents)


def test_prohibited_category_removes_its_checks() -> None:
    rules = _rules(ScanProfile.ACTIVE, categories=["reconnaissance", "authorization"])
    assert plan_active_probes("asmt_001", rules, [_candidate()], now=NOW) == []


def test_weaponized_profile_requires_explicit_opt_in() -> None:
    assert (
        plan_active_probes(
            "asmt_001",
            _rules(ScanProfile.WEAPONIZED, allow_weaponized=False),
            [_candidate()],
            now=NOW,
        )
        == []
    )
    assert (
        len(
            plan_active_probes(
                "asmt_001",
                _rules(ScanProfile.WEAPONIZED, allow_weaponized=True),
                [_candidate()],
                now=NOW,
            )
        )
        > 0
    )


def test_deep_profile_has_a_larger_budget_than_active() -> None:
    assert PROFILE_MAX_PROBES[ScanProfile.DEEP] > PROFILE_MAX_PROBES[ScanProfile.ACTIVE]
    assert PROFILE_MAX_PROBES[ScanProfile.WEAPONIZED] > PROFILE_MAX_PROBES[ScanProfile.DEEP]


def test_active_intent_is_rejected_by_a_passive_policy() -> None:
    active_rules = _rules(ScanProfile.ACTIVE)
    intent = plan_active_probes("asmt_001", active_rules, [_candidate()], now=NOW)[0]

    violations = intent_violations(_rules(ScanProfile.PASSIVE), intent, now=NOW)

    assert ErrorCode.UNAUTHORIZED_ACTION in {violation.code for violation in violations}
    assert intent_violations(active_rules, intent, now=NOW) == ()


def test_exact_allowed_path_matches_a_probe_with_a_query_string() -> None:
    active_rules = _rules(ScanProfile.ACTIVE, allowed_paths=["/api/search"])
    intent = plan_active_probes("asmt_001", active_rules, [_candidate()], now=NOW)[0]
    assert intent_violations(active_rules, intent, now=NOW) == ()


def test_weaponized_engagement_rules_require_the_opt_in_flag_at_construction() -> None:
    base = sample_engagement_rules()
    with pytest.raises(ValidationError, match="allow_weaponized"):
        EngagementRules.model_validate(
            {
                **base.model_dump(mode="json"),
                "scan_profile": "WEAPONIZED",
                "allow_weaponized": False,
            }
        )


def test_control_probes_pair_each_test_with_one_benign_exchange() -> None:
    rules = _rules(ScanProfile.ACTIVE)
    probes = plan_active_probes("asmt_001", rules, [_candidate()], now=NOW)
    controls = plan_control_probes("asmt_001", rules, probes, now=NOW)

    assert len(controls) == len(probes)
    assert len({control.action_id for control in controls}) == len(controls)
    assert len({control.task_id for control in controls}) == len(controls)
    assert all(probe_signal(control) is None for control in controls)
    for probe, control in zip(probes, controls, strict=True):
        assert control.target.origin == probe.target.origin
        assert control.target.method == probe.target.method
        assert control.target.path.split("?")[0] == probe.target.path.split("?")[0]
        assert control.risk_level is probe.risk_level
        assert control.auth_profile == "anonymous"
        assert intent_violations(rules, control, now=NOW) == ()


def test_control_planning_is_deterministic() -> None:
    rules = _rules(ScanProfile.ACTIVE)
    probes = plan_active_probes("asmt_001", rules, [_candidate()], now=NOW)

    first = plan_control_probes("asmt_001", rules, probes, now=NOW)
    second = plan_control_probes("asmt_001", rules, probes, now=NOW)

    assert first == second


def test_control_probes_are_not_planned_outside_allowed_paths() -> None:
    rules = _rules(ScanProfile.ACTIVE, allowed_paths=["/api/other"])
    probes = plan_active_probes("asmt_001", rules, [_candidate()], now=NOW)

    assert probes == []
    assert plan_control_probes("asmt_001", rules, probes, now=NOW) == []


def test_path_parameters_are_probed_on_the_concrete_segment() -> None:
    rules = _rules(ScanProfile.ACTIVE, allowed_paths=["/api"])
    candidate = _candidate(
        name="id",
        location=ParameterLocation.PATH,
        observed_url=f"{ORIGIN}/api/product/123",
    )
    intents = plan_active_probes("asmt_001", rules, [candidate], now=NOW)

    assert intents
    assert all("%27" in intent.target.path or "%3C" in intent.target.path for intent in intents)
    assert all("/api/product/" in intent.target.path for intent in intents)
    # The concrete identifier segment is replaced, never appended to.
    assert all("123" not in intent.target.path for intent in intents)
    assert all(signal is not None for signal in map(probe_signal, intents))


def test_path_probes_never_target_templated_or_missing_segments() -> None:
    rules = _rules(ScanProfile.ACTIVE, allowed_paths=["/api"])
    templated = _candidate(
        name="id",
        location=ParameterLocation.PATH,
        observed_url=f"{ORIGIN}/api/product/{{id}}",
    )
    assert plan_active_probes("asmt_001", rules, [templated], now=NOW) == []
    missing = _candidate(
        name="uuid",
        location=ParameterLocation.PATH,
        observed_url=f"{ORIGIN}/api/product/123",
    )
    assert plan_active_probes("asmt_001", rules, [missing], now=NOW) == []


def test_path_probe_control_replaces_only_the_probed_segment() -> None:
    rules = _rules(ScanProfile.ACTIVE, allowed_paths=["/api"])
    candidate = _candidate(
        name="id",
        location=ParameterLocation.PATH,
        observed_url=f"{ORIGIN}/api/product/123",
    )
    probes = plan_active_probes("asmt_001", rules, [candidate], now=NOW)
    controls = plan_control_probes("asmt_001", rules, probes, now=NOW)

    assert len(controls) == len(probes)
    for probe, control in zip(probes, controls, strict=True):
        assert probe_signal(control) is None
        assert control.target.path.count("/") == probe.target.path.count("/")
        assert control.auth_profile == probe.auth_profile


def test_established_session_replays_its_own_observations_with_secret_refs() -> None:
    rules = _rules(ScanProfile.ACTIVE)
    sessions = {
        "user_a": (
            {"Authorization": "secret://assessments/asmt_001/user_a/session"},
            {"Authorization": "Bearer {value}"},
        )
    }
    intents = plan_active_probes(
        "asmt_001",
        rules,
        [_candidate(owning_profile="user_a")],
        now=NOW,
        sessions=sessions,
    )

    assert intents
    assert all(intent.auth_profile == "user_a" for intent in intents)
    assert all(
        intent.header_secret_refs
        == {"Authorization": "secret://assessments/asmt_001/user_a/session"}
        for intent in intents
    )
    assert all(intent.risk_level is RiskLevel.CONTROLLED for intent in intents)
    controls = plan_control_probes("asmt_001", rules, intents, now=NOW)
    assert all(control.auth_profile == "user_a" for control in controls)
    assert all(control.header_secret_refs for control in controls)


def test_authenticated_observation_without_a_session_is_never_planned() -> None:
    rules = _rules(ScanProfile.ACTIVE)
    assert (
        plan_active_probes(
            "asmt_001",
            rules,
            [_candidate(owning_profile="user_a")],
            now=NOW,
            sessions={"user_b": ({}, {})},
        )
        == []
    )
