"""Pure passive-discovery tests; no DNS, socket, target body or lab source is read."""

from __future__ import annotations

from orchestrator.discovery import MAX_DISCOVERY_TARGETS, discover_passive_targets

from contracts.assessment import EngagementRules
from tests.fixtures.samples import ORIGIN, sample_engagement_rules


def _with_paths(
    rules: EngagementRules, *, allowed: list[str], excluded: list[str]
) -> EngagementRules:
    target = rules.target.model_copy(update={"allowed_paths": allowed, "excluded_paths": excluded})
    return rules.model_copy(update={"target": target})


def test_discovery_is_deterministic_and_passive() -> None:
    rules = sample_engagement_rules()
    first = discover_passive_targets(rules)
    second = discover_passive_targets(rules)

    assert first == second
    assert [(target.origin, target.path, target.method) for target in first] == [
        (ORIGIN, "/", "GET"),
        (ORIGIN, "/api/", "GET"),
    ]


def test_excluded_paths_win_over_allowed_paths() -> None:
    rules = _with_paths(
        sample_engagement_rules(),
        allowed=["/admin", "/api/", "/api/billing/live"],
        excluded=["/admin", "/api/billing/live"],
    )

    assert [target.path for target in discover_passive_targets(rules)] == ["/api/"]


def test_discovery_is_capped_and_sorted() -> None:
    rules = _with_paths(
        sample_engagement_rules(),
        allowed=[f"/p{index}" for index in range(MAX_DISCOVERY_TARGETS + 3)],
        excluded=[],
    )

    targets = discover_passive_targets(rules)

    assert [target.path for target in targets] == sorted(
        f"/p{index}" for index in range(MAX_DISCOVERY_TARGETS + 3)
    )[:MAX_DISCOVERY_TARGETS]


def test_wildcard_origin_is_not_probed() -> None:
    rules = sample_engagement_rules()
    target = rules.target.model_copy(update={"origins": ["https://*:443"]})
    wildcard_only = rules.model_copy(update={"target": target})

    assert discover_passive_targets(wildcard_only) == []


def test_zero_limit_returns_no_targets() -> None:
    assert discover_passive_targets(sample_engagement_rules(), limit=0) == []
