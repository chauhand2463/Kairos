"""What tool records prove about the attack surface (ADR 018)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from api.services.asset_mapping import AssetPlan, plan_assets
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from contracts.asm import Asset, asset_id_for
from contracts.assessment import (
    AuthorizationGrant,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import AssetKind, AssetState, RelationshipBasis, ScopeStatus
from contracts.runner import DnsAnswer, FoundHost, ToolRecord, WebAnswer, WildcardProbe
from contracts.validation import normalize_hostname
from tests.fixtures.samples import REAL_WORLD_PROOF

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
RULES = EngagementRules(
    engagement_id="eng_1",
    target=EngagementTarget(
        origins=["http://app.example.test:8000", "http://93.184.216.34:80"], allowed_paths=["/"]
    ),
    authorization=AuthorizationGrant(
        approved=True, approved_by="owner", expires_at=NOW + timedelta(minutes=1)
    ),
    constraints=EngagementConstraints(allowed_categories=["recon"]),
    discovery=DiscoveryScope(root_domains=["example.test"], excluded_hosts=["hr.example.test"]),
    **REAL_WORLD_PROOF,
)


def _plan(
    tool_id: str,
    records: list[ToolRecord],
    *,
    inputs: tuple[str, ...] = (),
    complete: bool = True,
    probes: tuple[WildcardProbe, ...] = (),
) -> AssetPlan:
    return plan_assets(
        RULES,
        tool_run_id="trn_1",
        tool_id=tool_id,
        inputs=inputs,
        records=records,
        probes=probes,
        complete=complete,
        authorized_at=NOW,
        # After the authorization ended: what was found keeps its scope.
        observed_at=NOW + timedelta(hours=1),
    )


def _asset(plan: AssetPlan, kind: AssetKind, value: str) -> Asset:
    return plan.assets[asset_id_for("eng_1", kind, value)]


def _host(plan: AssetPlan, name: str) -> Asset:
    return _asset(plan, AssetKind.HOSTNAME, name)


def _links(plan: AssetPlan) -> set[tuple[str, str, str, str]]:
    return {
        (
            plan.assets[link.from_asset_id].canonical_key,
            link.type.value,
            plan.assets[link.to_asset_id].canonical_key,
            link.basis.value,
        )
        for link in plan.relationships.values()
    }


def _fixture(tool_id: str) -> list[ToolRecord]:
    path = FIXTURES / "tools" / f"{tool_id}.records.json"
    return [ToolRecord.model_validate(item) for item in json.loads(path.read_text("utf-8"))]


def test_hostname_rules_are_shared_with_the_runner() -> None:
    cases = json.loads((FIXTURES / "hostnames.json").read_text("utf-8"))
    for value, expected in cases.items():
        if expected is None:
            with pytest.raises(ValueError, match="hostname"):
                normalize_hostname(value)
        else:
            assert normalize_hostname(value) == expected


def test_passive_names_stay_candidates() -> None:
    plan = _plan("subfinder", _fixture("subfinder"))
    host = _host(plan, "app.example.test")
    assert (host.state, host.scope_status) == (AssetState.CANDIDATE, ScopeStatus.IN_SCOPE)
    assert ("app.example.test", "SUBDOMAIN_OF", "example.test", "DERIVED") in _links(plan)
    observation = next(o for o in plan.observations.values() if o.asset_id == host.asset_id)
    assert observation.attributes == {"sources": ["hackertarget"], "line": 2}
    assert observation.confidence < 1


def test_an_excluded_host_is_remembered_but_out_of_scope() -> None:
    record = ToolRecord(line=1, found=FoundHost(host="pay.hr.example.test"))
    assert _host(_plan("subfinder", [record]), "pay.hr.example.test").scope_status is (
        ScopeStatus.OUT_OF_SCOPE
    )


PROBES = tuple(WildcardProbe(zone="example.test", host=f"k{n}.example.test") for n in range(2))


def _probed(*answers: list[str], status: str = "NXDOMAIN") -> list[ToolRecord]:
    """The answers to ``PROBES``, on lines of their own."""

    return [
        ToolRecord(
            line=100 + index,
            dns=DnsAnswer(
                host=probe.host, status="NOERROR" if addresses else status, addresses=addresses
            ),
        )
        for index, (probe, addresses) in enumerate(zip(PROBES, answers, strict=False))
    ]


def test_dns_answers_become_states_and_links() -> None:
    plan = _plan("dnsx", _fixture("dnsx") + _probed([], []), probes=PROBES)
    assert _host(plan, "app.example.test").state is AssetState.RESOLVED
    assert _host(plan, "missing.example.test").state is AssetState.UNRESOLVED
    assert _host(plan, "dangling.example.test").state is AssetState.UNRESOLVED
    cdn = _host(plan, "edge.cdn.test")
    assert (cdn.state, cdn.scope_status) == (AssetState.CANDIDATE, ScopeStatus.OUT_OF_SCOPE)
    address = _asset(plan, AssetKind.IP_ADDRESS, "203.0.113.10")
    assert address.scope_status is ScopeStatus.UNKNOWN, "an address may be shared hosting"
    links = _links(plan)
    assert {
        ("app.example.test", "RESOLVES_TO", "2001:db8::10", "OBSERVED"),
        ("www.example.test", "RESOLVES_TO", "203.0.113.10", "OBSERVED"),
        ("www.example.test", "ALIAS_OF", "edge.cdn.test", "OBSERVED"),
        ("www.example.test", "ALIAS_OF", "node1.cdn.test", "DERIVED"),
    } <= links


@pytest.mark.parametrize(
    ("status", "addresses", "complete", "state"),
    [
        # The status is that of the last query; an address outweighs it.
        ("SERVFAIL", ["192.0.2.1"], False, AssetState.RESOLVED),
        ("NXDOMAIN", [], False, AssetState.UNRESOLVED),
        ("NOERROR", [], True, AssetState.UNRESOLVED),
        # The address query may have failed: this proves nothing.
        ("NOERROR", [], False, AssetState.CANDIDATE),
    ],
)
def test_a_missing_address_needs_proof(
    status: str, addresses: list[str], complete: bool, state: AssetState
) -> None:
    answer = DnsAnswer(host="app.example.test", status=status, addresses=addresses)
    records = [ToolRecord(line=1, dns=answer), *_probed([], [])]
    plan = _plan("dnsx", records, complete=complete, probes=PROBES)
    assert _host(plan, "app.example.test").state is state


@pytest.mark.parametrize(
    ("probed", "complete", "state"),
    [
        # Nobody else gets an answer, so this name was made on purpose.
        (_probed([], []), False, AssetState.RESOLVED),
        (_probed(["192.0.2.1"], ["192.0.2.1"]), True, AssetState.WILDCARD_AMBIGUOUS),
        # A name of its own next to the wildcard.
        (_probed(["192.0.2.9"], ["192.0.2.9"]), True, AssetState.RESOLVED),
        # A pool that rotates may give any address to any name.
        (_probed(["192.0.2.8"], ["192.0.2.9"]), True, AssetState.WILDCARD_AMBIGUOUS),
        # One lost, or failed: the zone was not checked.
        (_probed([]), True, AssetState.WILDCARD_AMBIGUOUS),
        (_probed([], [], status="SERVFAIL"), False, AssetState.WILDCARD_AMBIGUOUS),
        ([], True, AssetState.WILDCARD_AMBIGUOUS),
    ],
)
def test_a_wildcard_never_passes_for_a_host(
    probed: list[ToolRecord], complete: bool, state: AssetState
) -> None:
    answer = DnsAnswer(host="app.example.test", status="NOERROR", addresses=["192.0.2.1"])
    records = [ToolRecord(line=1, dns=answer), *probed]
    plan = _plan("dnsx", records, complete=complete, probes=PROBES)
    assert _host(plan, "app.example.test").state is state
    names = {asset.canonical_key for asset in plan.assets.values()}
    assert not names & {probe.host for probe in PROBES}


def test_a_root_domain_is_not_compared_with_a_wildcard() -> None:
    """Its parent is not ours to ask."""

    answer = DnsAnswer(host="example.test", status="NOERROR", addresses=["192.0.2.1"])
    plan = _plan("dnsx", [ToolRecord(line=1, dns=answer)])
    assert _host(plan, "example.test").state is AssetState.RESOLVED


def test_web_answers_become_origins_and_technologies() -> None:
    plan = _plan("httpx", _fixture("httpx"))
    origin = _asset(plan, AssetKind.WEB_ORIGIN, "http://app.example.test:8000")
    assert (origin.state, origin.scope_status) == (AssetState.HTTP_LIVE, ScopeStatus.IN_SCOPE)
    other = _asset(plan, AssetKind.WEB_ORIGIN, "https://app.example.test:443")
    assert other.scope_status is ScopeStatus.OUT_OF_SCOPE
    links = _links(plan)
    assert ("app.example.test", "SERVES", "http://app.example.test:8000", "OBSERVED") in links
    assert ("http://app.example.test:8000", "USES", "wordpress", "INFERRED") in links
    wordpress = _asset(plan, AssetKind.TECHNOLOGY, "wordpress")
    versions = {
        (o.raw_value, o.attributes["version"], o.attributes["origin"])
        for o in plan.observations.values()
        if o.asset_id == wordpress.asset_id
    }
    assert ("WordPress:6.4.2", "6.4.2", "http://app.example.test:8000") in versions
    assert len(versions) == 3


def test_an_address_can_serve_an_origin() -> None:
    answer = WebAnswer(origin="http://93.184.216.34:80", status_code=200)
    links = _links(_plan("httpx", [ToolRecord(line=1, web=answer)]))
    assert links == {("93.184.216.34", "SERVES", "http://93.184.216.34:80", "OBSERVED")}


def test_silence_counts_only_after_a_complete_run() -> None:
    origin = "http://app.example.test:8000"
    dns = _plan("dnsx", [], inputs=("App.example.test",))
    assert _host(dns, "app.example.test").state is AssetState.UNRESOLVED
    web = _plan("httpx", [], inputs=(origin,))
    assert _asset(web, AssetKind.WEB_ORIGIN, origin).state is AssetState.NO_HTTP
    said = next(iter(web.observations.values())).attributes
    assert said == {"answered": False, "known": True, "line": None}
    # A root domain without known names still exists.
    assert not _plan("subfinder", [], inputs=("example.test",)).assets
    assert not _plan("dnsx", [], inputs=("app.example.test",), complete=False).assets


def test_mapping_twice_gives_the_same_ids() -> None:
    assert _plan("dnsx", _fixture("dnsx")) == _plan("dnsx", _fixture("dnsx"))


@given(names=st.lists(st.text(min_size=1, max_size=30), max_size=5))
def test_no_technology_name_can_break_a_run(names: list[str]) -> None:
    try:
        answer = WebAnswer(origin="http://93.184.216.34:80", status_code=200, technologies=names)
    except ValidationError:
        return
    plan = _plan("httpx", [ToolRecord(line=1, web=answer)])
    guesses = [link for link in plan.relationships.values() if link.type.value == "USES"]
    assert all(link.basis is RelationshipBasis.INFERRED for link in guesses)
