"""Policy for tools behind the gateway (ADR 016): every case is deny by default."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from policy_engine.gateway import (
    TOOL_CAPABILITIES,
    dns_violations,
    path_readings,
    tool_grant_violations,
    web_violations,
)
from policy_engine.validators import origin_violations
from pydantic import ValidationError

from contracts.assessment import (
    AuthorizationGrant,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import ActionType, GatewayOutcome, ToolCapability
from contracts.gateway import (
    GatewayDnsQuery,
    GatewayQuestion,
    GatewayResult,
    GatewayWebRequest,
)
from tests.fixtures.samples import REAL_WORLD_PROOF

NOW = datetime(2026, 12, 21, tzinfo=UTC)
PUBLIC = "93.184.216.34"


def _rules(**changes: object) -> EngagementRules:
    values: dict[str, object] = {
        "engagement_id": "eng_1",
        "target": EngagementTarget(
            origins=["https://app.example.test:443", "https://*.apps.example.test:443"],
            allowed_paths=["/"],
            excluded_paths=["/admin", "/api/private"],
        ),
        "authorization": AuthorizationGrant(
            approved=True, approved_by="owner", expires_at=NOW + timedelta(hours=1)
        ),
        "constraints": EngagementConstraints(allowed_categories=["recon"]),
        "allow_wildcard_origins": True,
        "discovery": DiscoveryScope(
            root_domains=["example.test"], excluded_hosts=["pay.apps.example.test"]
        ),
        **REAL_WORLD_PROOF,
    }
    return EngagementRules.model_validate(values | changes)


def _web(**changes: object) -> GatewayWebRequest:
    values: dict[str, object] = {
        "method": "GET",
        "scheme": "https",
        "host": "app.example.test",
        "port": 443,
        "path": "/",
        "resolved_ips": [PUBLIC],
    }
    return GatewayWebRequest.model_validate(values | changes)


def _web_ok(rules: EngagementRules | None = None, **changes: object) -> bool:
    return not web_violations(rules or _rules(), ToolCapability.WEB, _web(**changes), now=NOW)


def _dns_ok(name: str, record_type: str = "A", rules: EngagementRules | None = None) -> bool:
    query = GatewayDnsQuery(name=name, record_type=record_type)
    return not dns_violations(rules or _rules(), ToolCapability.DNS, query, now=NOW)


def test_web_requests_need_an_authorized_origin() -> None:
    assert _web_ok()
    assert _web_ok(host="shop.apps.example.test")
    assert _web_ok(resolved_ips=[])
    # In discovery scope, but no origin authorizes a connection to it.
    assert _dns_ok("mail.example.test")
    assert not _web_ok(host="mail.example.test")
    assert not _web_ok(host="pay.apps.example.test"), "exclusion beats a wildcard origin"
    assert not _web_ok(scheme="http", port=80)
    assert not _web_ok(port=8443)


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "OPTIONS", "TRACE"])
def test_only_read_only_methods_are_allowed(method: str) -> None:
    assert not _web_ok(method=method)


@pytest.mark.parametrize(
    "path",
    [
        "/admin",
        "/admin/users",
        "/ADMIN",
        "/%61dmin",
        "/%2561dmin",
        "//admin",
        "/./admin",
        "/x/../admin",
        "/x/%2e%2e/admin",
        "/x%2f..%2fadmin",
        "/admin;v=1",
        "/x;a/..;b/admin",
        "/\\admin",
        "/admin/../public",
        "/api/x/../private",
        "/%25252561dmin",
        "/x%00/admin",
        "/x%0a",
    ],
)
def test_excluded_paths_cannot_be_disguised(path: str) -> None:
    assert not _web_ok(path=path)


@pytest.mark.parametrize("path", ["/", "/administrator", "/api", "/caf%C3%A9", "/a%20b", "/x/%ff"])
def test_ordinary_paths_still_work(path: str) -> None:
    assert _web_ok(path=path)


def test_an_allowed_prefix_cannot_be_escaped() -> None:
    target = EngagementTarget(origins=["https://app.example.test:443"], allowed_paths=["/public"])
    rules = _rules(target=target)
    assert _web_ok(rules, path="/public/page")
    for path in ("/", "/public/../secret", "/public/%2e%2e/secret", "/PUBLIC"):
        assert not _web_ok(rules, path=path), path


def test_encoded_exclusions_match_their_plain_form() -> None:
    target = EngagementTarget(
        origins=["https://app.example.test:443"],
        allowed_paths=["/"],
        excluded_paths=["/caf%C3%A9"],
    )
    rules = _rules(target=target)
    assert not _web_ok(rules, path="/caf%c3%a9/menu")
    assert path_readings("/%252525252541") is None


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1"]
)
def test_one_forbidden_address_rejects_the_request(address: str) -> None:
    assert not _web_ok(resolved_ips=[PUBLIC, address])


def test_dns_covers_discovery_scope_and_target_hosts_only() -> None:
    assert _dns_ok("a.b.example.test")
    assert _dns_ok("EXAMPLE.test.")
    assert not _dns_ok("example.test.evil.example")
    assert not _dns_ok("notexample.test")
    assert not _dns_ok("x.pay.apps.example.test")
    assert not _dns_ok("example.test", "ANY")
    assert not _dns_ok("example.test", "TYPE252")
    without_discovery = _rules(discovery=None)
    assert _dns_ok("app.example.test", rules=without_discovery)
    assert not _dns_ok("other.example.test", rules=without_discovery)


def test_passive_sources_are_a_fixed_list() -> None:
    def ok(rules: EngagementRules | None = None, **changes: object) -> bool:
        request = _web(host="crt.sh", **changes)
        capability = ToolCapability.PASSIVE_SOURCE
        return not web_violations(rules or _rules(), capability, request, now=NOW)

    assert ok()
    assert not ok(scheme="http", port=80)
    assert not ok(port=5432)
    assert not ok(method="POST")
    assert not ok(resolved_ips=["10.0.0.5"])
    assert not ok(_rules(discovery=None))
    # The target is not a source, and a source is not a target.
    source = ToolCapability.PASSIVE_SOURCE
    assert web_violations(_rules(), source, _web(), now=NOW)
    assert not _web_ok(host="crt.sh")


def test_each_capability_is_exclusive() -> None:
    query = GatewayDnsQuery(name="example.test", record_type="A")
    assert dns_violations(_rules(), ToolCapability.WEB, query, now=NOW)
    assert dns_violations(_rules(), ToolCapability.PASSIVE_SOURCE, query, now=NOW)
    assert web_violations(_rules(), ToolCapability.DNS, _web(), now=NOW)


def test_expired_authorization_stops_everything() -> None:
    later = NOW + timedelta(hours=2)
    query = GatewayDnsQuery(name="example.test", record_type="A")
    assert tool_grant_violations(_rules(), "httpx", now=later)
    assert dns_violations(_rules(), ToolCapability.DNS, query, now=later)
    assert web_violations(_rules(), ToolCapability.WEB, _web(), now=later)


def test_grants_need_an_approved_tool_and_action_type() -> None:
    assert set(TOOL_CAPABILITIES) == {"subfinder", "dnsx", "httpx", "katana"}
    for tool in TOOL_CAPABILITIES:
        assert not tool_grant_violations(_rules(), tool, now=NOW)
    assert tool_grant_violations(_rules(), "nmap", now=NOW)
    assert tool_grant_violations(_rules(discovery=None), "subfinder", now=NOW)
    only_http = _rules(allowed_action_types=[ActionType.HTTP_REQUEST])
    assert tool_grant_violations(only_http, "httpx", now=NOW)


def test_contracts_reject_ambiguous_or_silent_messages() -> None:
    with pytest.raises(ValidationError):
        GatewayQuestion()
    with pytest.raises(ValidationError):
        GatewayQuestion(dns=GatewayDnsQuery(name="a.test", record_type="A"), web=_web())
    with pytest.raises(ValidationError):
        _web(path="/page?token=secret")
    with pytest.raises(ValidationError):
        GatewayResult(decision_id="dec_1", outcome=GatewayOutcome.TRUNCATED, duration_ms=1)


def test_the_web_scan_leaves_excluded_hosts_alone_too() -> None:
    """A wildcard origin covers them, and a page may link to them."""

    rules = _rules()
    assert not origin_violations(rules, "https://shop.apps.example.test:443")
    for host in ("pay.apps.example.test", "x.PAY.apps.example.test"):
        assert origin_violations(rules, f"https://{host}:443"), host


def test_a_target_cannot_be_excluded_at_the_same_time() -> None:
    target = EngagementTarget(origins=["https://pay.apps.example.test:443"], allowed_paths=["/"])
    with pytest.raises(ValidationError, match="excluded host"):
        _rules(target=target)


@pytest.mark.parametrize("tool_id", ["subfinder", "dnsx", "httpx", "katana"])
def test_no_tool_runs_for_a_recorded_shared_domain(tool_id: str) -> None:
    rules = _rules(discovery=DiscoveryScope(root_domains=["example.test", "co.uk"]))
    reasons = [violation.message for violation in tool_grant_violations(rules, tool_id, now=NOW)]
    assert reasons == ["anyone can register names below root domain 'co.uk'"]
