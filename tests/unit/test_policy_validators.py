"""Rules-of-engagement validator tests, including property tests."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.validators import (
    Violation,
    address_allowed,
    engagement_violations,
    intent_violations,
    lab_network_violations,
    path_allowed,
    unsafe_to_open,
)

from contracts.assessment import (
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import (
    ActionType,
    Decision,
    EngagementType,
    ErrorCode,
    RiskLevel,
    ScanProfile,
)
from contracts.validation import (
    origin_matches,
    validate_explicit_origin,
    validate_origin_pattern,
)
from tests.fixtures.samples import (
    NOW,
    REAL_WORLD_PROOF,
    sample_action_intent,
    sample_engagement_rules,
)

EXPIRES = datetime(2026, 12, 31, 23, 59, tzinfo=UTC)


def rules_with(**overrides: Any) -> EngagementRules:
    return sample_engagement_rules().model_copy(update=overrides)


def codes(violations: tuple[Violation, ...]) -> set[ErrorCode]:
    return {violation.code for violation in violations}


def messages(violations: tuple[Violation, ...]) -> str:
    return " | ".join(violation.message for violation in violations)


def test_valid_engagement_has_no_violations() -> None:
    assert engagement_violations(sample_engagement_rules(), now=NOW) == ()


def test_unapproved_engagement_is_denied() -> None:
    rules = sample_engagement_rules()
    rules = rules.model_copy(
        update={
            "authorization": rules.authorization.model_copy(update={"approved": False}),
        }
    )
    violations = engagement_violations(rules, now=NOW)
    assert ErrorCode.UNAUTHORIZED_ACTION in codes(violations)
    assert "not approved" in messages(violations)


@given(delta_seconds=st.integers(min_value=-10_000_000, max_value=10_000_000))
@settings(max_examples=50, deadline=None)
def test_expiry_boundary(delta_seconds: int) -> None:
    now = EXPIRES + timedelta(seconds=delta_seconds)
    violations = engagement_violations(sample_engagement_rules(), now=now)
    expired = "expired" in messages(violations)
    assert expired is (delta_seconds >= 0)


def test_wildcard_origin_requires_explicit_opt_in() -> None:
    target = EngagementTarget(
        origins=["https://*.example.test:443"],
        allowed_paths=["/"],
        excluded_paths=[],
    )
    without_flag = rules_with(target=target)
    assert "wildcard" in messages(engagement_violations(without_flag, now=NOW))

    with_flag = rules_with(target=target, allow_wildcard_origins=True)
    assert engagement_violations(with_flag, now=NOW) == ()


@given(
    label=st.from_regex(r"[a-z][a-z0-9-]{0,20}", fullmatch=True),
    scheme=st.sampled_from(["http", "https"]),
)
@settings(max_examples=50, deadline=None)
def test_wildcard_matches_subdomains_only(label: str, scheme: str) -> None:
    pattern = f"{scheme}://*.example.test:443"
    assert origin_matches(f"{scheme}://{label}.example.test:443", pattern)
    assert not origin_matches(f"{scheme}://example.test:443", pattern)
    other_scheme = "http" if scheme == "https" else "https"
    assert not origin_matches(f"{other_scheme}://{label}.example.test:443", pattern)


def test_origin_matching_is_scheme_and_port_strict() -> None:
    pattern = "https://shop.example.test:443"
    assert origin_matches(pattern, pattern)
    assert not origin_matches("http://shop.example.test:443", pattern)
    assert not origin_matches("https://shop.example.test:8443", pattern)
    assert not origin_matches("https://other.example.test:443", pattern)


@given(
    suffix=st.lists(st.from_regex(r"[a-z][a-z0-9]{0,7}", fullmatch=True), min_size=0, max_size=3)
)
@settings(max_examples=50, deadline=None)
def test_excluded_paths_win_over_allowed_paths(suffix: list[str]) -> None:
    rules = sample_engagement_rules()
    path = "/api/billing/live" + ("/" + "/".join(suffix) if suffix else "")
    assert not path_allowed(rules, path)
    allowed = "/api/orders" + ("/" + "/".join(suffix) if suffix else "")
    assert path_allowed(rules, allowed)


def test_excluded_path_beats_root_allow() -> None:
    rules = sample_engagement_rules()
    assert path_allowed(rules, "/")
    assert not path_allowed(rules, "/admin")
    assert not path_allowed(rules, "/admin/settings")


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "172.16.4.4",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "::1",
        "fd00::1",
    ],
)
def test_private_addresses_denied_by_default(address: str) -> None:
    assert not address_allowed(sample_engagement_rules(), address)


def test_private_addresses_require_cidr_allow_list() -> None:
    rules = rules_with(
        allow_private_ranges=True,
        allowed_private_cidrs=["10.0.0.0/8", "fd00::/8"],
    )
    assert address_allowed(rules, "10.1.2.3")
    assert address_allowed(rules, "fd00::1")
    assert not address_allowed(rules, "192.168.1.1")


def test_only_a_real_world_engagement_reaches_a_public_address() -> None:
    lab = rules_with(allow_private_ranges=True, allowed_private_cidrs=["0.0.0.0/0", "::/0"])
    real = rules_with(engagement_type=EngagementType.REAL_WORLD)
    for address in ("93.184.216.34", "2606:2800:220:1::1", "::ffff:93.184.216.34"):
        assert not address_allowed(lab.model_copy(update={"allowed_private_cidrs": []}), address)
        assert address_allowed(real, address)
    assert not address_allowed(lab, "93.184.216.34")


@pytest.mark.parametrize(
    ("origin", "is_lab"),
    [
        ("http://aegis-shop:8000", True),
        ("http://172.23.0.9:80", True),
        ("https://shop.example.test:443", True),
        ("https://*.shop.internal:443", True),
        ("https://example.com:443", False),
        ("https://shop.test.example.com:443", False),
        ("https://93.184.216.34:443", False),
        ("https://*.com:443", False),
        ("https://*:443", False),
    ],
)
def test_lab_mode_only_names_lab_targets(origin: str, is_lab: bool) -> None:
    rules = rules_with(
        target=EngagementTarget(origins=[origin], allowed_paths=["/"]),
        allow_wildcard_origins=True,
        allow_private_ranges=True,
        allowed_private_cidrs=["172.23.0.0/16"],
    )
    found = messages(engagement_violations(rules, now=NOW))
    assert ("LAB mode only accepts lab targets" not in found) is is_lab
    # The same scope is fine once the owner's permission is recorded.
    real = rules.model_copy(
        update=REAL_WORLD_PROOF | {"engagement_type": EngagementType.REAL_WORLD}
    )
    assert engagement_violations(real, now=NOW) == ()


def test_lab_mode_does_not_map_a_public_domain() -> None:
    rules = rules_with(discovery=DiscoveryScope(root_domains=["shop.test", "example.com"]))
    found = messages(engagement_violations(rules, now=NOW))
    assert "public domain 'example.com'" in found
    assert "shop.test" not in found


def test_a_real_world_engagement_without_proof_may_do_nothing() -> None:
    rules = rules_with(
        engagement_type=EngagementType.REAL_WORLD,
        program_name="x",
        authorization_source="x",
        evidence_of_authorization="x",
    )
    decision = evaluate(sample_action_intent(), rules, UsageState(), NetFacts(), NOW)
    assert decision.decision is Decision.DENY
    assert any("evidence_of_authorization" in reason for reason in decision.reasons)


@pytest.mark.parametrize(
    ("cidrs", "networks", "problem"),
    [
        (["172.23.0.0/16"], ("172.23.0.0/16",), None),
        (["172.23.4.0/24"], ("10.9.0.0/16", "172.23.0.0/16"), None),
        ([], ("172.23.0.0/16",), None),
        (["172.16.0.0/12"], ("172.23.0.0/16",), "use 172.23.0.0/16"),
        (["192.168.1.0/24"], ("172.23.0.0/16",), "outside the lab network"),
        (["fd00::/8"], ("172.23.0.0/16",), "outside the lab network"),
        (["172.23.0.0/16"], (), "no lab network"),
    ],
)
def test_a_lab_engagement_stays_in_the_lab_network(
    cidrs: list[str], networks: tuple[str, ...], problem: str | None
) -> None:
    rules = rules_with(allow_private_ranges=bool(cidrs), allowed_private_cidrs=cidrs)
    found = messages(lab_network_violations(rules, networks))
    assert (found == "") if problem is None else (problem in found)
    real = rules.model_copy(update={"engagement_type": EngagementType.REAL_WORLD})
    assert lab_network_violations(real, networks) == ()


def test_allow_private_ranges_requires_non_empty_cidrs() -> None:
    with pytest.raises(ValueError, match="non-empty allowed_private_cidrs"):
        EngagementRules.model_validate(
            sample_engagement_rules().model_dump()
            | {"allow_private_ranges": True, "allowed_private_cidrs": []}
        )


@pytest.mark.filterwarnings("ignore:Possible binding to all interfaces")
@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.0.0.2",
        "::1",
        "169.254.1.1",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "0." + "0.0.0",
        "::",
        "240.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.1.1",
    ],
)
def test_always_blocked_addresses_denied_even_with_private_allowlist(address: str) -> None:
    rules = rules_with(
        allow_private_ranges=True,
        allowed_private_cidrs=["0.0.0.0/0", "::/0"],
    )
    assert not address_allowed(rules, address)


def test_ipv4_mapped_private_requires_matching_ipv4_cidr() -> None:
    rules = rules_with(allow_private_ranges=True, allowed_private_cidrs=["10.0.0.0/8"])
    assert address_allowed(rules, "::ffff:10.1.2.3")
    assert not address_allowed(rules, "::ffff:192.168.1.1")
    assert not address_allowed(rules, "::ffff:127.0.0.1")


@given(address=st.ip_addresses(v=4))
@settings(max_examples=100, deadline=None)
def test_non_public_address_property(address: ipaddress.IPv4Address) -> None:
    assume(not address.is_global)
    assert not address_allowed(sample_engagement_rules(), str(address))
    always_blocked = (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    )
    permissive = rules_with(allow_private_ranges=True, allowed_private_cidrs=["0.0.0.0/0"])
    assert address_allowed(permissive, str(address)) is (not always_blocked)


def test_state_changing_method_requires_state_changing_risk() -> None:
    intent = sample_action_intent()
    post = intent.model_copy(update={"target": intent.target.model_copy(update={"method": "POST"})})
    assert "can change state" in messages(
        intent_violations(sample_engagement_rules(), post, now=NOW)
    )
    assert "can change state" not in messages(
        intent_violations(sample_engagement_rules(), intent, now=NOW)
    )


def test_recorded_rules_are_the_approval_for_a_state_changing_action() -> None:
    constraints = sample_engagement_rules().constraints.model_copy(
        update={"state_modification": True}
    )
    rules = rules_with(scan_profile=ScanProfile.WEAPONIZED, constraints=constraints)
    intent = sample_action_intent().model_copy(
        update={
            "risk_level": RiskLevel.STATE_CHANGING,
            "target": sample_action_intent().target.model_copy(update={"method": "POST"}),
        }
    )
    decision = evaluate(
        intent,
        rules,
        UsageState(),
        NetFacts(),
        NOW,
    )
    assert decision.decision is Decision.ALLOW


def test_intent_rejects_resolved_private_address() -> None:
    intent = sample_action_intent()
    violations = intent_violations(
        sample_engagement_rules(), intent, now=NOW, resolved_address="10.0.0.5"
    )
    assert ErrorCode.SCOPE_VIOLATION in codes(violations)
    assert "resolved address" in messages(violations)


def test_intent_rejects_excluded_path() -> None:
    intent = sample_action_intent().model_copy(
        update={"target": sample_action_intent().target.model_copy(update={"path": "/admin"})}
    )
    violations = intent_violations(sample_engagement_rules(), intent, now=NOW)
    assert ErrorCode.SCOPE_VIOLATION in codes(violations)


def test_state_changing_action_requires_engagement_opt_in() -> None:
    intent = sample_action_intent().model_copy(update={"risk_level": RiskLevel.STATE_CHANGING})
    violations = intent_violations(sample_engagement_rules(), intent, now=NOW)
    assert ErrorCode.UNAUTHORIZED_ACTION in codes(violations)

    constraints = EngagementConstraints(
        allowed_categories=["authorization"],
        state_modification=True,
    )
    # A state-changing action needs a state-capable profile *and* the constraint.
    permitted = rules_with(
        constraints=constraints,
        scan_profile=ScanProfile.WEAPONIZED,
        allow_weaponized=True,
    )
    assert intent_violations(permitted, intent, now=NOW) == ()

    active_only = rules_with(constraints=constraints, scan_profile=ScanProfile.ACTIVE)
    assert ErrorCode.UNAUTHORIZED_ACTION in codes(intent_violations(active_only, intent, now=NOW))


def test_intent_rejects_unpermitted_profile_and_action_type() -> None:
    rules = rules_with(allowed_action_types=[ActionType.BROWSER_NAVIGATE])
    intent = sample_action_intent().model_copy(update={"auth_profile": "user_c"})
    violations = intent_violations(rules, intent, now=NOW)
    assert ErrorCode.SCOPE_VIOLATION in codes(violations)
    assert ErrorCode.UNAUTHORIZED_ACTION in codes(violations)


def test_intent_request_budget() -> None:
    violations = intent_violations(
        sample_engagement_rules(),
        sample_action_intent(),
        now=NOW,
        requests_used=10_000,
    )
    assert ErrorCode.RESOURCE_LIMIT_EXCEEDED in codes(violations)


@pytest.mark.parametrize(
    "origin",
    [
        "https://example.test",
        "https://*.example.test:443",
        "https://example.test:443/path",
        "https://example.test:443?q=1",
        "ftp://example.test:21",
        "https://user:pass@example.test:443",
        "https://example.test:99999",
    ],
)
def test_explicit_origin_rejects_bad_shapes(origin: str) -> None:
    with pytest.raises(ValueError, match="origin"):
        validate_explicit_origin(origin)


def test_origin_pattern_permits_opt_in_wildcards() -> None:
    assert validate_origin_pattern("https://*.example.test:443") == "https://*.example.test:443"
    with pytest.raises(ValueError, match="wildcard origins"):
        validate_explicit_origin("https://*.example.test:443")


@pytest.mark.parametrize(
    ("path", "unsafe"),
    [
        ("/logout", True),
        ("/users/sign_out", True),
        ("/api/Logoff/", True),
        ("/blog", False),
        ("/admin/users/7/delete", True),
        ("/admin/deleteUser?id=7", True),
        ("/admin?action=remove&id=7", True),
        ("/orders/deleted", False),
        ("/admin/users", False),
    ],
)
def test_links_that_log_out_or_delete_are_known(path: str, unsafe: bool) -> None:
    assert unsafe_to_open(path) is unsafe


def test_an_allowed_path_may_be_written_encoded() -> None:
    target = sample_engagement_rules().target.model_copy(update={"allowed_paths": ["/caf%C3%A9"]})
    rules = rules_with(target=target)
    assert path_allowed(rules, "/caf%C3%A9/menu?day=1")
    assert not path_allowed(rules, "/caf%C3%A9/../other")
