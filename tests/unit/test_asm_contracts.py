"""Discovery scope and attack-surface contract rules (ADR 014)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from policy_engine.validators import discovery_host_violations, intent_violations
from pydantic import ValidationError

from contracts.api_models import CreateAssessmentRequest, ScopeUpdateRequest
from contracts.asm import Asset, AssetRelationship, ToolRun, asset_id_for, canonical_asset_key
from contracts.assessment import (
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import AssetKind, ErrorCode, RelationshipBasis, ToolRunStatus
from contracts.public_suffixes import is_shared_domain
from contracts.validation import host_in_domain, normalize_hostname, validate_http_url
from tests.fixtures.samples import (
    LATER,
    NOW,
    sample_action_intent,
    sample_asset,
    sample_asset_relationship,
    sample_discovery_scope,
    sample_engagement_rules,
    sample_tool_run,
)

LABEL = st.from_regex(r"[a-z][a-z0-9]{0,10}", fullmatch=True)


def discovery_rules() -> EngagementRules:
    return sample_engagement_rules().model_copy(update={"discovery": sample_discovery_scope()})


def allowed(host: str) -> bool:
    return discovery_host_violations(discovery_rules(), host, now=NOW) == ()


def changed(model: Any, **overrides: Any) -> Any:
    """Revalidate a sample with changes; ``model_copy`` would skip validation."""

    return type(model).model_validate({**model.model_dump(), **overrides})


@pytest.mark.parametrize(
    "host", ["example.test", "app.example.test", "a.b.example.test", "APP.Example.Test."]
)
def test_hosts_inside_the_root_domain_are_allowed(host: str) -> None:
    assert allowed(host)


@pytest.mark.parametrize(
    "host",
    [
        "notexample.test",
        "example.test.evil.test",
        "evil.test",
        "payments.example.test",
        "api.payments.example.test",
        "PAYMENTS.example.test.",
        "*.example.test",
        "app.example.test:443",
        "user@app.example.test",
        "app..example.test",
        "app.example.test/",
        "app.example.test\n",
        "\u0430pp.example.test",
        "127.0.0.1",
        "",
    ],
)
def test_outside_excluded_and_malformed_hosts_are_denied(host: str) -> None:
    violations = discovery_host_violations(discovery_rules(), host, now=NOW)
    assert [item.code for item in violations] == [ErrorCode.SCOPE_VIOLATION]


def test_excluding_a_host_does_not_exclude_a_lookalike_sibling() -> None:
    assert allowed("mypayments.example.test")


def test_discovery_is_denied_unless_the_engagement_opts_in() -> None:
    rules = sample_engagement_rules()
    assert rules.discovery is None
    assert discovery_host_violations(rules, "app.example.test", now=NOW)


def test_expired_authorization_denies_discovery() -> None:
    violations = discovery_host_violations(
        discovery_rules(), "app.example.test", now=LATER + timedelta(seconds=1)
    )
    assert ErrorCode.UNAUTHORIZED_ACTION in {item.code for item in violations}


def test_discovery_scope_never_authorizes_a_connection() -> None:
    intent = sample_action_intent()
    target = intent.target.model_copy(update={"origin": "https://app.example.test:443"})
    intent = intent.model_copy(update={"target": target})
    assert allowed("app.example.test")
    messages = [item.message for item in intent_violations(discovery_rules(), intent, now=NOW)]
    assert any("not in the engagement scope" in message for message in messages)


@given(prefix=LABEL, label=LABEL)
def test_domain_match_respects_label_boundaries(prefix: str, label: str) -> None:
    root = f"{label}.test"
    assert host_in_domain(f"{prefix}.{root}", root)
    assert not host_in_domain(f"{prefix}{root}", root)


@pytest.mark.parametrize("host", ["127.1", "2130706433", "0x7f.0x1", "10.0.0.1."])
def test_ip_like_names_are_not_hostnames(host: str) -> None:
    with pytest.raises(ValueError, match="numeric label"):
        normalize_hostname(host)


@pytest.mark.parametrize("root", ["test", "*.example.test", "b\u00fccher.test", "10.0.0.1"])
def test_unsafe_root_domains_are_rejected(root: str) -> None:
    with pytest.raises(ValidationError):
        DiscoveryScope(root_domains=[root])


def test_discovery_scope_requires_a_root_and_meaningful_exclusions() -> None:
    with pytest.raises(ValidationError, match="at least 1 item"):
        DiscoveryScope(root_domains=[])
    with pytest.raises(ValidationError, match="not inside any root domain"):
        DiscoveryScope(root_domains=["example.test"], excluded_hosts=["pay.exmaple.test"])
    with pytest.raises(ValidationError, match="completely excluded"):
        DiscoveryScope(root_domains=["example.test"], excluded_hosts=["example.test"])


@pytest.mark.parametrize(
    ("kind", "raw", "expected"),
    [
        (AssetKind.HOSTNAME, "App.Example.Test.", "app.example.test"),
        (AssetKind.IP_ADDRESS, "2001:DB8:0:0::1", "2001:db8::1"),
        (AssetKind.IP_ADDRESS, "::ffff:203.0.113.10", "203.0.113.10"),
        (AssetKind.WEB_ORIGIN, "HTTPS://App.Example.Test:443/", "https://app.example.test:443"),
        (AssetKind.WEB_ORIGIN, "http://[2001:DB8::1]:80", "http://[2001:db8::1]:80"),
        (AssetKind.TECHNOLOGY, "  Apache   Tomcat ", "apache tomcat"),
    ],
)
def test_equivalent_spellings_share_one_asset(kind: AssetKind, raw: str, expected: str) -> None:
    assert canonical_asset_key(kind, raw) == expected
    assert canonical_asset_key(kind, expected) == expected
    assert asset_id_for("eng_001", kind, raw) == asset_id_for("eng_001", kind, expected)


def test_asset_ids_are_isolated_per_engagement() -> None:
    assert asset_id_for("eng_001", AssetKind.HOSTNAME, "a.test") != asset_id_for(
        "eng_002", AssetKind.HOSTNAME, "a.test"
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"asset_id": "ast_other"},
        {"canonical_key": "App.example.test"},
        {"canonical_key": "other.example.test"},
        {"engagement_id": "eng_002"},
        {"last_seen_at": NOW - timedelta(days=1)},
    ],
)
def test_inconsistent_assets_are_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        changed(sample_asset(), **overrides)
    assert isinstance(changed(sample_asset()), Asset)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"output_truncated": True}, "must be PARTIAL"),
        ({"records_rejected": 1}, "must be PARTIAL"),
        ({"exit_code": 1}, "exit code 0"),
        ({"exit_code": None}, "exit code 0"),
        ({"output_sha256": None}, "provided together"),
        ({"status": ToolRunStatus.PARTIAL}, "state a limitation"),
        ({"status": ToolRunStatus.CANCELLED}, "state a limitation"),
        ({"status": ToolRunStatus.TIMED_OUT, "limitation": "timeout"}, "require an error_code"),
        (
            {
                "status": ToolRunStatus.BLOCKED,
                "limitation": "denied",
                "error_code": ErrorCode.SCOPE_VIOLATION,
            },
            "never started",
        ),
        ({"tool_version": "latest"}, "semantic versioning"),
        ({"image_digest": "dnsx:latest"}, "string_pattern_mismatch"),
    ],
)
def test_tool_runs_cannot_overstate_their_outcome(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        changed(sample_tool_run(), **overrides)


def test_partial_run_keeps_its_output_and_limitation() -> None:
    run: ToolRun = changed(
        sample_tool_run(),
        status=ToolRunStatus.PARTIAL,
        records_rejected=2,
        limitation="2 lines could not be parsed",
    )
    assert run.output_ref is not None


@pytest.mark.parametrize("basis", [RelationshipBasis.OBSERVED, RelationshipBasis.DERIVED])
def test_factual_relationships_require_observations(basis: RelationshipBasis) -> None:
    with pytest.raises(ValidationError, match="require observation references"):
        changed(sample_asset_relationship(), basis=basis, observation_refs=[])


def test_hypothesis_relationship_may_lack_observations_but_not_identity() -> None:
    link = sample_asset_relationship()
    guess: AssetRelationship = changed(
        link, basis=RelationshipBasis.HYPOTHESIS, observation_refs=[]
    )
    assert guess.relationship_id == link.relationship_id
    with pytest.raises(ValidationError, match="must be derived"):
        changed(link, from_asset_id=link.to_asset_id, to_asset_id=link.from_asset_id)


@pytest.mark.parametrize(
    ("domain", "shared"),
    [
        ("co.uk", True),
        ("github.io", True),
        # ``*.ck`` and ``!www.ck``
        ("anything.ck", True),
        ("www.ck", False),
        ("kawasaki.jp", True),
        ("city.kawasaki.jp", False),
        # Listed in Unicode, compared in ASCII.
        ("xn--55qx5d.cn", True),
        ("example.co.uk", False),
        ("example.com", False),
        ("example.test", False),
    ],
)
def test_domains_that_strangers_share_are_known(domain: str, shared: bool) -> None:
    assert is_shared_domain(domain) is shared


def test_a_request_cannot_map_a_shared_domain_but_a_record_stays_readable() -> None:
    discovery = DiscoveryScope(root_domains=["example.test", "co.uk"])
    target = EngagementTarget(origins=["https://app.example.test:443"], allowed_paths=["/"])
    with pytest.raises(ValidationError, match=r"co\.uk: anyone can register"):
        ScopeUpdateRequest(target=target, discovery=discovery)
    with pytest.raises(ValidationError, match=r"co\.uk: anyone can register"):
        CreateAssessmentRequest(
            name="shared",
            target_origins=["https://app.example.test:443"],
            approved_by="owner",
            expires_at=datetime(2999, 1, 1, tzinfo=UTC),
            discovery=discovery,
        )


def test_an_assessment_cannot_allow_destructive_tests() -> None:
    with pytest.raises(ValidationError, match="destructive testing does not exist"):
        CreateAssessmentRequest(
            name="x",
            target_origins=["https://shop.example.test:443"],
            approved_by="security-lead",
            expires_at=datetime(2030, 1, 1, tzinfo=UTC),
            constraints=EngagementConstraints(
                allowed_categories=["reconnaissance"], destructive_testing=True
            ),
        )


@pytest.mark.parametrize("bad", ["\r\nX-Injected: 1", " b", "\x00", "\x7f"])
def test_a_recorded_url_has_no_line_breaks_or_control_characters(bad: str) -> None:
    with pytest.raises(ValueError, match="whitespace"):
        validate_http_url(f"https://example.test:443/a{bad}")
