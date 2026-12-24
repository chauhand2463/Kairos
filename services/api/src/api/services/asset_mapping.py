"""Turn the records of one tool run into assets, observations and links (ADR 018).

Pure code, no I/O. The runner reads the output; this module decides what it
proves and whether the engagement covers it. Nothing here authorizes a
connection: the gateway evaluates policy again before every one.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final
from urllib.parse import urlsplit

from policy_engine.gateway import dns_violations, tool_input_violations
from policy_engine.validators import discovery_host_violations
from pydantic import JsonValue

from contracts.asm import (
    Asset,
    AssetObservation,
    AssetRelationship,
    asset_id_for,
    canonical_asset_key,
    relationship_id_for,
)
from contracts.assessment import EngagementRules
from contracts.enums import (
    AssetKind,
    AssetState,
    RelationshipBasis,
    RelationshipType,
    ScopeStatus,
    ToolCapability,
)
from contracts.gateway import GatewayDnsQuery
from contracts.runner import DnsAnswer, FoundHost, ToolRecord, WebAnswer, WildcardProbe
from contracts.validation import host_in_domain

# How far one report is trusted. A name in a public dataset may be long gone, and
# a fingerprint is a guess from a header or a page.
HEARSAY: Final = 0.5
FINGERPRINT: Final = 0.7
MEASURED: Final = 1.0


@dataclass(slots=True)
class AssetPlan:
    """What one run adds, keyed by id so that a repeated fact stays one row."""

    assets: dict[str, Asset] = field(default_factory=dict)
    observations: dict[str, AssetObservation] = field(default_factory=dict)
    relationships: dict[str, AssetRelationship] = field(default_factory=dict)


def plan_assets(
    rules: EngagementRules,
    *,
    tool_run_id: str,
    tool_id: str,
    inputs: Iterable[str],
    records: Iterable[ToolRecord],
    probes: Iterable[WildcardProbe] = (),
    complete: bool,
    unanswered: Collection[str] = (),
    authorized_at: datetime,
    observed_at: datetime,
) -> AssetPlan:
    """Map one run. ``complete`` means that a missing answer really is "nothing",
    except for the ``unanswered`` origins, which may or may not have a web server.

    ``authorized_at`` is when the run was allowed. Scope is judged for that moment,
    so an authorization that ends during a run does not relabel what it found.
    """

    mapper = _Mapper(rules, tool_run_id, tool_id, complete, authorized_at, observed_at)
    records = list(records)
    zone_of = {probe.host: probe.zone for probe in probes}
    if tool_id == "dnsx":
        mapper.wildcards(records, zone_of)
    answered: set[str] = set()
    for record in records:
        if record.dns is not None and record.dns.host in zone_of:
            continue  # says something about its zone only
        if record.found is not None:
            mapper.found(record.line, record.found)
        elif record.dns is not None:
            answered.add(record.dns.host)
            mapper.dns(record.line, record.dns)
        elif record.web is not None:
            answered.add(record.web.origin)
            mapper.web(record.line, record.web)
    if tool_id == "katana":
        mapper.crawled(inputs, records)
    if complete:
        mapper.silent(inputs, answered, frozenset(unanswered))
    return mapper.plan


@dataclass(frozen=True, slots=True)
class _Zone:
    """What a zone answers for names that do not exist. Nothing is the normal case."""

    answers: frozenset[str] = frozenset()
    # The probes got different answers, so a new answer proves nothing either.
    rotates: bool = False


_NO_WILDCARD: Final = _Zone()


def _answer(record: DnsAnswer) -> frozenset[str]:
    return frozenset((*record.addresses, *record.aliases))


class _Mapper:
    def __init__(
        self,
        rules: EngagementRules,
        tool_run_id: str,
        tool_id: str,
        complete: bool,
        authorized_at: datetime,
        observed_at: datetime,
    ) -> None:
        self.plan = AssetPlan()
        self._rules = rules
        self._tool_run_id = tool_run_id
        self._tool_id = tool_id
        self._complete = complete
        self._authorized_at = authorized_at
        self._now = observed_at
        self._zones: dict[str, _Zone] = {}

    def wildcards(self, records: Iterable[ToolRecord], zone_of: Mapping[str, str]) -> None:
        """Learn from the random names which zones answer for every name."""

        lines = {record.dns.host: record for record in records if record.dns is not None}
        by_zone: dict[str, list[ToolRecord | None]] = {}
        for host, zone in zone_of.items():
            by_zone.setdefault(zone, []).append(lines.get(host))
        for zone, answers in by_zone.items():
            known = [record.dns for record in answers if record is not None and record.dns]
            seen = [_answer(dns) for dns in known]
            if any(seen):
                self._zones[zone] = _Zone(frozenset().union(*seen), len(set(seen)) > 1)
                first = next(r for r in answers if r is not None and r.dns and _answer(r.dns))
                self._observe(
                    first.line,
                    self._host(zone),
                    f"*.{zone}",
                    MEASURED,
                    {"wildcard": True, "answers": [*sorted(self._zones[zone].answers)]},
                )
            elif len(known) == len(answers) and all(
                dns.status == "NXDOMAIN" or self._complete for dns in known
            ):
                self._zones[zone] = _NO_WILDCARD

    def _is_ambiguous(self, record: DnsAnswer) -> bool:
        """True when the name may exist only because its zone answers for all names."""

        zone = record.host.partition(".")[2]
        if discovery_host_violations(self._rules, zone, now=self._authorized_at):
            # Above a root domain, or outside discovery: nothing may be asked there.
            return False
        known = self._zones.get(zone)
        if known is None:
            return True  # not checked, so not ruled out
        return known.rotates or bool(known.answers & _answer(record))

    def found(self, line: int, record: FoundHost) -> None:
        host = self._host(record.host)
        self._observe(line, host, record.host, HEARSAY, {"sources": list(record.sources)})

    def dns(self, line: int, record: DnsAnswer) -> None:
        state = AssetState.CANDIDATE
        ambiguous = bool(record.addresses) and self._is_ambiguous(record)
        if record.addresses:
            state = AssetState.WILDCARD_AMBIGUOUS if ambiguous else AssetState.RESOLVED
        elif record.status == "NXDOMAIN" or self._complete:
            # Without either, a failed address query would look like a dead host.
            state = AssetState.UNRESOLVED
        host = self._host(record.host, state)
        seen = self._observe(
            line,
            host,
            record.host,
            MEASURED,
            {
                "status": record.status,
                "ttl": record.ttl,
                "addresses": list(record.addresses),
                "aliases": list(record.aliases),
                "wildcard_ambiguous": ambiguous,
            },
        )
        for address in record.addresses:
            target = self._asset(AssetKind.IP_ADDRESS, address)
            self._observe(line, target, address, MEASURED, {"host": record.host})
            self._link(RelationshipType.RESOLVES_TO, host, target, seen)
        for position, alias in enumerate(record.aliases):
            if alias == record.host:
                continue
            target = self._host(alias)
            self._observe(line, target, alias, MEASURED, {"alias_of": record.host})
            # Only the nearest name is the answer for this host. It is an alias of
            # the others through the chain.
            basis = RelationshipBasis.DERIVED if position else RelationshipBasis.OBSERVED
            self._link(RelationshipType.ALIAS_OF, host, target, seen, basis=basis)

    def web(self, line: int, record: WebAnswer) -> None:
        origin = self._origin(record.origin, AssetState.HTTP_LIVE)
        seen = self._observe(
            line,
            origin,
            record.origin,
            MEASURED,
            {
                "status_code": record.status_code,
                "title": record.title,
                "web_server": record.web_server,
                "content_type": record.content_type,
                "location": record.location,
                "technologies": list(record.technologies),
            },
        )
        name = urlsplit(record.origin).hostname or ""
        try:
            server = self._asset(AssetKind.IP_ADDRESS, name)
        except ValueError:
            server = self._host(name)
        self._observe(line, server, name, MEASURED, {"origin": record.origin})
        self._link(RelationshipType.SERVES, server, origin, seen)
        for technology in record.technologies:
            self._technology(line, origin, technology)

    def crawled(self, inputs: Iterable[str], records: Iterable[ToolRecord]) -> None:
        """The crawled origins themselves. Their pages are endpoints, not assets."""

        pages = [(record.line, record.page) for record in records if record.page is not None]
        for value in inputs:
            origin = canonical_asset_key(AssetKind.WEB_ORIGIN, value)
            mine = [(line, page) for line, page in pages if page.origin == origin]
            first = next((line for line, page in mine if page.status_code is not None), None)
            state = AssetState.CANDIDATE if first is None else AssetState.HTTP_LIVE
            asset = self._origin(origin, state)
            if first is not None:
                self._observe(first, asset, origin, MEASURED, {"addresses_found": len(mine)})

    def _technology(self, line: int, origin: Asset, technology: str) -> None:
        product, _, version = technology.partition(":")
        try:
            used = self._asset(AssetKind.TECHNOLOGY, product)
        except ValueError:
            # No usable name. The origin's observation still quotes it.
            return
        guess = self._observe(
            line,
            used,
            technology,
            FINGERPRINT,
            {"origin": origin.canonical_key, "version": version or None},
        )
        self._link(
            RelationshipType.USES,
            origin,
            used,
            guess,
            confidence=FINGERPRINT,
            basis=RelationshipBasis.INFERRED,
        )

    def silent(self, inputs: Iterable[str], answered: set[str], unknown: frozenset[str]) -> None:
        """A complete run asked about every input, so silence is an answer too."""

        for value in inputs:
            if self._tool_id == "dnsx":
                asset = self._host(
                    canonical_asset_key(AssetKind.HOSTNAME, value), AssetState.UNRESOLVED
                )
            elif self._tool_id == "httpx":
                origin = canonical_asset_key(AssetKind.WEB_ORIGIN, value)
                state = AssetState.CANDIDATE if origin in unknown else AssetState.NO_HTTP
                asset = self._origin(origin, state)
            else:
                return
            if asset.canonical_key not in answered:
                known = asset.canonical_key not in unknown
                self._observe(
                    0, asset, asset.canonical_key, MEASURED, {"answered": False, "known": known}
                )

    def _host(self, name: str, state: AssetState = AssetState.CANDIDATE) -> Asset:
        outside = dns_violations(
            self._rules,
            ToolCapability.DNS,
            GatewayDnsQuery(name=name, record_type="A"),
            now=self._authorized_at,
        )
        return self._asset(AssetKind.HOSTNAME, name, state, _scope(not outside))

    def _origin(self, value: str, state: AssetState) -> Asset:
        outside = tool_input_violations(self._rules, "httpx", [value], now=self._authorized_at)
        return self._asset(AssetKind.WEB_ORIGIN, value, state, _scope(not outside))

    def _asset(
        self,
        kind: AssetKind,
        value: str,
        state: AssetState = AssetState.CANDIDATE,
        # An address or a product belongs to nobody just because a target uses it.
        scope: ScopeStatus = ScopeStatus.UNKNOWN,
    ) -> Asset:
        engagement_id = self._rules.engagement_id
        asset_id = asset_id_for(engagement_id, kind, value)
        known = self.plan.assets.get(asset_id)
        if known is not None and (known.state is not AssetState.CANDIDATE or state is known.state):
            return known
        asset = Asset(
            asset_id=asset_id,
            engagement_id=engagement_id,
            kind=kind,
            canonical_key=canonical_asset_key(kind, value),
            state=state,
            scope_status=scope,
            first_seen_at=self._now,
            last_seen_at=self._now,
        )
        self.plan.assets[asset_id] = asset
        return asset

    def _observe(
        self,
        line: int,
        asset: Asset,
        raw_value: str,
        confidence: float,
        attributes: Mapping[str, JsonValue],
    ) -> str:
        """Add one observation. ``line`` 0 stands for "no line in the output"."""

        parts = [self._tool_run_id, asset.asset_id, line]
        digest = hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()
        observation_id = f"obs_{digest[:32]}"
        self.plan.observations.setdefault(
            observation_id,
            AssetObservation(
                observation_id=observation_id,
                engagement_id=asset.engagement_id,
                asset_id=asset.asset_id,
                tool_run_id=self._tool_run_id,
                source=self._tool_id,
                observed_at=self._now,
                raw_value=raw_value,
                attributes={**attributes, "line": line or None},
                confidence=confidence,
            ),
        )
        if asset.kind is AssetKind.HOSTNAME and self._rules.discovery is not None:
            for root in self._rules.discovery.root_domains:
                if asset.canonical_key != root and host_in_domain(asset.canonical_key, root):
                    self._link(
                        RelationshipType.SUBDOMAIN_OF,
                        asset,
                        self._host(root),
                        observation_id,
                        basis=RelationshipBasis.DERIVED,
                    )
        return observation_id

    def _link(
        self,
        kind: RelationshipType,
        source: Asset,
        target: Asset,
        observation_id: str,
        *,
        confidence: float = MEASURED,
        basis: RelationshipBasis = RelationshipBasis.OBSERVED,
    ) -> None:
        if source.asset_id == target.asset_id:
            return
        relationship_id = relationship_id_for(
            source.engagement_id, kind, source.asset_id, target.asset_id
        )
        known = self.plan.relationships.get(relationship_id)
        references = {observation_id, *(known.observation_refs if known else ())}
        self.plan.relationships[relationship_id] = AssetRelationship(
            relationship_id=relationship_id,
            engagement_id=source.engagement_id,
            type=kind,
            from_asset_id=source.asset_id,
            to_asset_id=target.asset_id,
            basis=basis,
            confidence=confidence,
            observation_refs=sorted(references),
            first_seen_at=self._now,
            last_seen_at=self._now,
        )


def _scope(inside: bool) -> ScopeStatus:
    return ScopeStatus.IN_SCOPE if inside else ScopeStatus.OUT_OF_SCOPE
