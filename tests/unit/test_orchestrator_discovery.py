"""Pure passive-discovery tests; no DNS, socket, target body or lab source is read."""

from __future__ import annotations

import base64

from evidence.hashing import canonical_json_bytes
from evidence.http_artifact import browser_requests
from orchestrator.discovery import (
    MAX_DISCOVERY_TARGETS,
    MAX_OBSERVED_TARGETS,
    build_inventory,
    discover_passive_targets,
    extract_candidate_urls,
    normalize_path,
    observed_targets,
)

from contracts.assessment import EngagementRules
from contracts.enums import ParameterLocation, ParameterType
from tests.fixtures.samples import LATER, NOW, ORIGIN, sample_engagement_rules, sample_evidence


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


def _response_artifact(
    body: bytes, *, content_type: str = "text/html; charset=utf-8", **extra: object
) -> bytes:
    """Build the exact nested envelope the egress proxy stores as evidence."""

    inner = canonical_json_bytes(
        {
            "status": 200,
            "headers": {"content-type": content_type},
            "body_b64": base64.b64encode(body).decode("ascii"),
            **extra,
        }
    )
    return canonical_json_bytes({"bytes": inner.decode("utf-8")})


def test_normalize_path_templates_identifier_like_segments() -> None:
    assert normalize_path("/api/orders/123") == "/api/orders/{id}"
    assert (
        normalize_path("/api/orders/550e8400-e29b-41d4-a716-446655440000") == "/api/orders/{uuid}"
    )
    assert normalize_path("/api/orders/01ARZ3NDEKTSV4RRFFQ69G5FAV") == "/api/orders/{ulid}"
    assert normalize_path("/api/objects/abcdef0123456789abcdef01") == "/api/objects/{hash}"
    assert normalize_path("/api/static/logo.svg") == "/api/static/logo.svg"


def test_extract_candidate_urls_reads_only_captured_body() -> None:
    body = b'<html><a href="/api/users/7">user</a><form action="/api/search"></form></html>'
    artifact = _response_artifact(body)

    assert extract_candidate_urls(artifact) == ("/api/search", "/api/users/7")


def test_extract_candidate_urls_accepts_plain_json_artifact() -> None:
    assert extract_candidate_urls(b'{"next":"/api/plain/1"}') == ("/api/plain/1",)


def test_observed_targets_are_same_origin_in_scope_unique_and_capped() -> None:
    links = "".join(
        f'<a href="/api/item/{index}">{index}</a>' for index in range(MAX_OBSERVED_TARGETS + 2)
    )
    body = (
        f"<html>{links}"
        '<a href="/api/item/0">duplicate</a>'
        '<a href="/admin/private">excluded</a>'
        '<a href="https://other.example.test:443/api/item/999">external</a>'
        '<a href="/api/item/3%0aX">encoded newline</a>'
        '<a href="javascript:alert(1)">script</a>'
        '<a href="mailto:user@example.test">mail</a>'
        "</html>"
    ).encode()
    evidence = sample_evidence()
    rules = sample_engagement_rules()

    targets = observed_targets(evidence, _response_artifact(body), rules, now=NOW)

    assert len(targets) == MAX_OBSERVED_TARGETS
    assert all(target.target.origin == ORIGIN for target in targets)
    assert all(target.target.method == "GET" for target in targets)
    assert len({(item.target.origin, item.target.path) for item in targets}) == len(targets)
    assert all(not item.target.path.startswith("/admin") for item in targets)
    assert all("%0a" not in item.target.path for item in targets)
    assert all(item.evidence_ref == evidence.evidence_id for item in targets)


def test_observed_targets_build_valid_intents_for_long_paths() -> None:
    long_path = "/api/" + "segment/" * 40 + "leaf"
    body = f'<html><a href="{long_path}">deep link</a></html>'.encode()
    rules = _with_paths(sample_engagement_rules(), allowed=["/"], excluded=[])

    targets = observed_targets(sample_evidence(), _response_artifact(body), rules, now=NOW)

    assert [target.target.path for target in targets] == [long_path]


def test_observed_targets_reject_expired_engagement() -> None:
    body = b'<html><a href="/api/users/42">user</a></html>'

    assert (
        observed_targets(
            sample_evidence(), _response_artifact(body), sample_engagement_rules(), now=LATER
        )
        == ()
    )


def test_build_inventory_keeps_owning_profile_and_templates_ids() -> None:
    evidence = sample_evidence()
    body = b'<html><a href="/api/users/42">user</a></html>'
    snapshot = build_inventory(
        evidence, _response_artifact(body), sample_engagement_rules(), now=NOW
    )

    assert [(route.method, route.path_template) for route in snapshot.routes] == [
        ("GET", "/api/orders/{id}"),
        ("GET", "/api/users/{id}"),
    ]
    assert [(item.object_type, item.object_value) for item in snapshot.objects] == [
        ("orders", "ord_001"),
        ("users", "42"),
    ]
    assert all(item.owning_profile == "user_b" for item in snapshot.objects)
    assert all(item.evidence_ref == evidence.evidence_id for item in snapshot.objects)


def test_build_inventory_extracts_forms_and_typed_parameters() -> None:
    evidence = sample_evidence()
    body = (
        b'<html><a href="/api/orders?status=open&page=2">orders</a>'
        b'<form method="post" action="/api/orders">'
        b'<input name="sku" type="text">'
        b'<input name="quantity" type="number">'
        b'<input name="express" type="checkbox">'
        b'<input name="bad name" type="text">'
        b"</form></html>"
    )

    snapshot = build_inventory(
        evidence, _response_artifact(body), sample_engagement_rules(), now=NOW
    )

    assert [(route.method, route.path_template) for route in snapshot.routes] == [
        ("GET", "/api/orders"),
        ("GET", "/api/orders/{id}"),
        ("POST", "/api/orders"),
    ]
    assert [
        (parameter.name, parameter.location, parameter.observed_type)
        for parameter in snapshot.parameters
    ] == [
        ("express", ParameterLocation.FORM, ParameterType.BOOLEAN),
        ("page", ParameterLocation.QUERY, ParameterType.INTEGER),
        ("quantity", ParameterLocation.FORM, ParameterType.NUMBER),
        ("sku", ParameterLocation.FORM, ParameterType.STRING),
        ("status", ParameterLocation.QUERY, ParameterType.STRING),
        # The templated route records its placeholder as a PATH parameter.
        ("id", ParameterLocation.PATH, ParameterType.STRING),
    ]
    assert all(
        parameter.owning_profile == "user_b" and parameter.evidence_ref == evidence.evidence_id
        for parameter in snapshot.parameters
    )
    assert [(form.method, form.action_url, form.field_names) for form in snapshot.forms] == [
        (
            "POST",
            f"{ORIGIN}/api/orders",
            ("sku", "quantity", "express"),
        )
    ]


def test_build_inventory_records_path_placeholders_with_occurrence_names() -> None:
    evidence = sample_evidence()
    body = b'<html><a href="/api/cart/7/items/9">cart</a></html>'
    rules = _with_paths(sample_engagement_rules(), allowed=["/"], excluded=[])

    snapshot = build_inventory(evidence, _response_artifact(body), rules, now=NOW)

    path_parameters = [
        (parameter.route_method, parameter.path_template, parameter.name, parameter.source)
        for parameter in snapshot.parameters
        if parameter.location is ParameterLocation.PATH
    ]
    # One placeholder per template occurrence; repeats get a 1-based suffix.
    assert ("GET", "/api/orders/{id}", "id", "path_template") in path_parameters
    assert ("GET", "/api/cart/{id}/items/{id}", "id", "path_template") in path_parameters
    assert ("GET", "/api/cart/{id}/items/{id}", "id2", "path_template") in path_parameters
    assert all(item.owning_profile == "user_b" for item in snapshot.parameters)


def test_build_inventory_skips_forms_and_parameters_outside_scope() -> None:
    evidence = sample_evidence()
    body = (
        b'<html><a href="/api/orders?status=open">orders</a>'
        b'<form method="post" action="/admin/login">'
        b'<input name="password" type="password">'
        b"</form></html>"
    )

    snapshot = build_inventory(
        evidence, _response_artifact(body), sample_engagement_rules(), now=NOW
    )

    assert snapshot.forms == ()
    assert all(route.path_template != "/admin/login" for route in snapshot.routes)
    assert all(parameter.name != "password" for parameter in snapshot.parameters)
    # Only the in-scope evidence route's own parameters survive: its query
    # parameter plus the PATH placeholder of its own templated route.
    assert [(parameter.name, parameter.location) for parameter in snapshot.parameters] == [
        ("status", ParameterLocation.QUERY),
        ("id", ParameterLocation.PATH),
    ]


def test_what_a_page_asked_for_comes_before_its_many_links() -> None:
    links = "".join(f'<a href="/a/{number}">x</a>' for number in range(50)).encode()
    asked = [
        {"method": "GET", "url": f"{ORIGIN}/api/orders/1001", "fields": []},
        {"method": "GET", "url": "http://other.example.test/x", "fields": []},
        {"method": "POST", "url": f"{ORIGIN}/api/basket", "fields": ["sku"]},
    ]
    rules = _with_paths(sample_engagement_rules(), allowed=["/"], excluded=[])
    evidence = sample_evidence()
    artifact = _response_artifact(links, requests=asked)

    targets = observed_targets(evidence, artifact, rules, now=NOW)
    assert "/api/orders/1001" in [item.target.path for item in targets]
    assert {item.target.origin for item in targets} == {ORIGIN}
    forms = build_inventory(evidence, artifact, rules, now=NOW).forms
    assert [(form.method, form.path_template, form.field_names) for form in forms] == [
        ("POST", "/api/basket", ("sku",))
    ]


def test_a_target_cannot_pretend_that_a_page_asked_for_something() -> None:
    body = b'{"bytes": "{\\"requests\\": [{\\"method\\": \\"GET\\", \\"url\\": \\"/x\\"}]}"}'
    assert browser_requests(_response_artifact(body, content_type="application/json")) == []
