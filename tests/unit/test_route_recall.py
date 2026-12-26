"""Unit tests for the two-role route-recall framework (pure logic)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from workers.route_recall import (
    RouteObservation,
    RouteOracleEntry,
    canonicalize_route,
    combined_recall_ok,
    evaluate_recall,
)

NOW = datetime.now(UTC)


def test_canonicalize_route_normalizes_trailing_slash_and_query_order() -> None:
    assert (
        canonicalize_route(
            "GET", "https://shop.example.test:443/products/?utm_source=x&q=b&utm_medium=y"
        )
        == "GET shop.example.test:443/products?q=b"
    )


def test_canonicalize_route_strips_tracking_parameters() -> None:
    assert (
        canonicalize_route("GET", "https://shop.example.test/search?q=shirt&fbclid=abc123")
        == "GET shop.example.test:443/search?q=shirt"
    )


def test_canonicalize_route_preserves_meaningful_query_params() -> None:
    assert (
        canonicalize_route("GET", "https://shop.example.test:8000/api/orders?order_id=2001&page=2")
        == "GET shop.example.test:8000/api/orders?order_id=2001&page=2"
    )


def test_canonicalize_route_upcases_method_and_default_port() -> None:
    assert canonicalize_route("get", "https://shop.example.test/api/health") == (
        "GET shop.example.test:443/api/health"
    )


def _oracle() -> dict[str, RouteOracleEntry]:
    return {
        "role1-home": RouteOracleEntry(
            route_key=canonicalize_route("GET", "https://shop.example.test:443/"),
            role="role1",
            description="homepage",
            source="curated",
        ),
        "role1-search": RouteOracleEntry(
            route_key=canonicalize_route("GET", "https://shop.example.test:443/search?q=shirt"),
            role="role1",
            description="search",
            source="curated",
        ),
        "role1-order": RouteOracleEntry(
            route_key=canonicalize_route("GET", "https://shop.example.test:443/api/orders/2001"),
            role="role1",
            description="bob's order",
            source="curated",
        ),
        "role2-admin": RouteOracleEntry(
            route_key=canonicalize_route("GET", "https://shop.example.test:443/api/admin/users"),
            role="role2",
            description="admin user list",
            source="curated",
        ),
    }


def _observations(keys: list[str], role: str) -> list[RouteObservation]:
    return [
        RouteObservation(
            route_key=key,
            provenance="anchor_link",
            evidence_ref=f"evd_{key[:8]}",
            observed_at=NOW,
            role=role,
            status_code=200,
        )
        for key in keys
    ]


def test_evaluate_recall_role1_meets_threshold() -> None:
    oracle = _oracle()
    discovered = [
        canonicalize_route("GET", "https://shop.example.test:443/"),
        canonicalize_route("GET", "https://shop.example.test:443/search?q=shirt"),
        canonicalize_route("GET", "https://shop.example.test:443/api/orders/2001"),
    ]
    result = evaluate_recall(
        role="role1",
        oracle=oracle,
        observations=_observations(discovered, "role1"),
    )
    assert result.expected_routes == {
        canonicalize_route("GET", "https://shop.example.test:443/"),
        canonicalize_route("GET", "https://shop.example.test:443/search?q=shirt"),
        canonicalize_route("GET", "https://shop.example.test:443/api/orders/2001"),
    }
    assert result.recall == 1.0
    assert result.precision == 1.0
    assert result.unique_route_count == 3


def test_evaluate_recall_below_threshold() -> None:
    oracle = _oracle()
    # Only discover 1 of 3 role1 routes.
    result = evaluate_recall(
        role="role1",
        oracle=oracle,
        observations=_observations(
            [canonicalize_route("GET", "https://shop.example.test:443/")], "role1"
        ),
    )
    assert result.recall == pytest.approx(1 / 3)
    assert len(result.unreachable_routes) == 2


def test_evaluate_recall_ignores_other_role() -> None:
    oracle = _oracle()
    # Role2 observations should not count toward role1 recall.
    result = evaluate_recall(
        role="role1",
        oracle=oracle,
        observations=_observations(
            [canonicalize_route("GET", "https://shop.example.test:443/api/admin/users")], "role2"
        ),
    )
    assert result.recall == 0.0
    assert result.unique_route_count == 0


def test_combined_recall_ok_requires_all_roles() -> None:
    r1 = evaluate_recall(
        role="role1",
        oracle=_oracle(),
        observations=_observations(
            [
                canonicalize_route("GET", "https://shop.example.test:443/"),
                canonicalize_route("GET", "https://shop.example.test:443/search?q=shirt"),
                canonicalize_route("GET", "https://shop.example.test:443/api/orders/2001"),
            ],
            "role1",
        ),
    )
    r2 = evaluate_recall(
        role="role2",
        oracle=_oracle(),
        observations=_observations([], "role2"),
    )
    assert not combined_recall_ok({"role1": r1, "role2": r2}, threshold=0.90)
    # Role2 has no expected routes (all oracle entries are role1 or "*"), so
    # with zero expected routes recall is 0.0 and combined fails.


def test_combined_recall_ok_empty() -> None:
    assert not combined_recall_ok({}, threshold=0.90)


def test_evaluate_recall_dedupes_duplicates() -> None:
    oracle = _oracle()
    key = canonicalize_route("GET", "https://shop.example.test:443/")
    result = evaluate_recall(
        role="role1",
        oracle=oracle,
        observations=_observations([key, key, key], "role1"),
    )
    assert result.unique_route_count == 1
    assert result.duplicate_observations == 2
    assert result.recall == pytest.approx(1 / 3)
