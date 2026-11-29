"""Deterministic, evidence-driven passive discovery.

This module never resolves DNS, opens a socket, reads a lab filesystem, or
follows a route from a model's imagination. It parses only HTTP response bytes
that the worker already captured through the scope-aware proxy and whose hashes
the caller has verified. Every candidate is re-checked against the engagement
before it can become an ActionIntent.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex
from policy_engine.validators import intent_violations, path_allowed

from contracts.action import ActionIntent, Target
from contracts.assessment import EngagementRules
from contracts.enums import ActionType, RiskLevel
from contracts.evidence import Evidence

MAX_DISCOVERY_TARGETS = 8
MAX_OBSERVED_TARGETS = 8
MAX_PASSIVE_TARGETS = MAX_DISCOVERY_TARGETS + MAX_OBSERVED_TARGETS
MAX_INVENTORY_OBJECTS = 32
MAX_EXTRACTED_LINKS = 200
MAX_ARTIFACT_BYTES = 2_000_000

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I
)
_ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_HEX_RE = re.compile(r"^[0-9a-f]{24,64}$", re.I)
_NUMERIC_RE = re.compile(r"^\d{1,19}$")
_OPAQUE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*[_-][A-Za-z0-9_-]*\d[A-Za-z0-9_-]*$")
_JS_URL_RE = re.compile(r"""["'](/[^"'\s]{1,500}|https?://[^"'\s]{1,500})["']""")
_BLOCKED_SCHEMES = ("javascript:", "mailto:", "data:", "tel:", "about:", "blob:", "file:")
_HTML_LINK_ATTRIBUTES = {
    "a": "href",
    "area": "href",
    "form": "action",
    "iframe": "src",
    "img": "src",
    "link": "href",
    "script": "src",
}


@dataclass(frozen=True, slots=True)
class ObservedTarget:
    """A passive GET candidate derived from a verified observed response."""

    target: Target
    evidence_ref: str
    source_url: str


@dataclass(frozen=True, slots=True)
class InventoryRoute:
    """A normalized route whose existence is backed by stored evidence."""

    method: str
    path_template: str
    evidence_ref: str
    first_seen_at: datetime
    observed_url: str


@dataclass(frozen=True, slots=True)
class InventoryObject:
    """An object identifier first seen by an authenticated or anonymous role."""

    object_type: str
    object_value: str
    owning_profile: str
    evidence_ref: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class InventorySnapshot:
    routes: tuple[InventoryRoute, ...]
    objects: tuple[InventoryObject, ...]


def discover_passive_targets(
    rules: EngagementRules, *, limit: int = MAX_DISCOVERY_TARGETS
) -> list[Target]:
    """Return a sorted, capped set of in-scope passive GET targets.

    Excluded paths win over allowed paths through the same ``path_allowed``
    predicate used by the policy engine. Wildcard origins are ignored here:
    the runner only probes a concrete origin that preflight has already checked.
    """

    if limit < 1:
        return []
    origins = sorted({origin for origin in rules.target.origins if "*" not in origin})
    if not origins:
        return []
    paths = sorted(
        {path for path in rules.target.allowed_paths if path and path_allowed(rules, path)}
    )
    return [Target(origin=origins[0], path=path, method="GET") for path in paths[:limit]]


def template_segment(segment: str) -> str | None:
    """Return the normalized placeholder for an identifier-like path segment."""

    raw = unquote(segment)
    if _UUID_RE.fullmatch(raw):
        return "{uuid}"
    if _ULID_RE.fullmatch(raw):
        return "{ulid}"
    if _HEX_RE.fullmatch(raw):
        return "{hash}"
    if _NUMERIC_RE.fullmatch(raw) or _OPAQUE_ID_RE.fullmatch(raw):
        return "{id}"
    return None


def normalize_path(path: str) -> str:
    """Template numeric, UUID, ULID and long-hash segments in a URL path."""

    parts = urlsplit(path)
    segments = [template_segment(segment) or segment for segment in parts.path.split("/")]
    return "/".join(segments)


def endpoint_key(method: str, path: str) -> str:
    """Return the stable ``METHOD /template/path`` inventory key."""

    return f"{method.upper()} {normalize_path(path)}"


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attribute = _HTML_LINK_ATTRIBUTES.get(tag.lower())
        if attribute is None:
            return
        for key, value in attrs:
            if key.lower() == attribute and value and len(self.links) < MAX_EXTRACTED_LINKS:
                self.links.append(value)


def _artifact_parts(artifact_bytes: bytes) -> tuple[bytes, dict[str, str]]:
    """Decode the proxy envelope into response body bytes and headers.

    The proxy stores ``{"bytes": "<canonical-json-string>"}`` where the inner
    object carries ``status``, ``headers`` and base64 ``body_b64``. Plain body
    bytes are also accepted so the parser stays usable for direct unit tests;
    no network access is involved in either path.
    """

    if len(artifact_bytes) > MAX_ARTIFACT_BYTES:
        return b"", {}
    raw = artifact_bytes
    with suppress(UnicodeDecodeError, json.JSONDecodeError):
        outer = json.loads(raw.decode("utf-8"))
        if isinstance(outer, dict) and isinstance(outer.get("bytes"), str):
            raw = str(outer["bytes"]).encode("utf-8")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw, {}
    if not isinstance(payload, dict):
        return raw, {}
    raw_headers = payload.get("headers")
    headers = (
        {str(key).lower(): str(value) for key, value in raw_headers.items()}
        if isinstance(raw_headers, dict)
        else {}
    )
    encoded = payload.get("body_b64")
    if not isinstance(encoded, str):
        return raw, headers
    try:
        return base64.b64decode(encoded, validate=True), headers
    except (ValueError, binascii.Error):
        return b"", headers


def _json_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _json_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_strings(child)


def extract_candidate_urls(artifact_bytes: bytes) -> tuple[str, ...]:
    """Extract URL-like strings from one captured HTTP response artifact."""

    body, headers = _artifact_parts(artifact_bytes)
    text = body.decode("utf-8", errors="replace")
    content_type = headers.get("content-type", "").lower()
    links: list[str] = []

    if "html" in content_type or text.lstrip().startswith("<"):
        parser = _LinkParser()
        parser.feed(text)
        links.extend(parser.links)
    if "json" in content_type or "javascript" in content_type or not links:
        with suppress(json.JSONDecodeError):
            links.extend(_json_strings(json.loads(text)))
    if "javascript" in content_type or not links:
        links.extend(match.group(1) for match in _JS_URL_RE.finditer(text))

    unique = sorted({value.strip() for value in links if value and value.strip()})
    return tuple(unique[:MAX_EXTRACTED_LINKS])


def _resolve_candidate(base_url: str, raw: str) -> tuple[str, str] | None:
    """Resolve one observed link to a concrete origin and path."""

    value = raw.strip()
    if not value or value.startswith("#") or value.lower().startswith(_BLOCKED_SCHEMES):
        return None
    try:
        absolute = urljoin(base_url, value)
        parts = urlsplit(absolute)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        if parts.username is not None or parts.password is not None:
            return None
        host = parts.hostname
        if not host:
            return None
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
    except ValueError:
        return None
    decoded_path = unquote(path)
    if not path.startswith("/") or any(
        char in path + decoded_path for char in ("\r", "\n", "\t", " ", "\\")
    ):
        return None
    host_display = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_display}:{port}", path


def _candidate_intent(assessment_id: str, evidence: Evidence, target: Target) -> ActionIntent:
    digest = sha256_hex(
        canonical_json_bytes([evidence.evidence_id, target.origin, target.path, target.method])
    )[:20]
    return ActionIntent(
        action_id=f"act_{digest}",
        assessment_id=assessment_id,
        task_id=f"tsk_{digest}",
        action_type=ActionType.HTTP_REQUEST,
        target=target,
        # Authentication workflows are not part of this increment. Never
        # replay an observed link under a session the platform cannot manage.
        auth_profile="anonymous",
        risk_level=RiskLevel.PASSIVE,
        purpose=f"Verify passive route {target.path} observed in evidence {evidence.evidence_id}",
        expected_evidence=["http_exchange"],
        timeout_seconds=15,
    )


def observed_targets(
    evidence: Evidence,
    artifact_bytes: bytes,
    rules: EngagementRules,
    *,
    now: datetime,
    limit: int = MAX_OBSERVED_TARGETS,
) -> tuple[ObservedTarget, ...]:
    """Return in-scope passive candidates from one verified response artifact."""

    if limit < 1:
        return ()
    found: dict[tuple[str, str], ObservedTarget] = {}
    base_url = evidence.target.url
    for raw in extract_candidate_urls(artifact_bytes):
        resolved = _resolve_candidate(base_url, raw)
        if resolved is None:
            continue
        origin, path = resolved
        key = (origin, path)
        if key in found:
            continue
        target = Target(origin=origin, path=path, method="GET")
        intent = _candidate_intent(evidence.assessment_id, evidence, target)
        if intent_violations(rules, intent, now=now):
            continue
        found[key] = ObservedTarget(
            target=intent.target,
            evidence_ref=evidence.evidence_id,
            source_url=base_url,
        )
        if len(found) >= limit:
            break
    return tuple(found[key] for key in sorted(found))


def _object_type(segments: list[str], index: int) -> str:
    for previous in reversed(segments[:index]):
        clean = unquote(previous).lower()
        if clean.isalnum() and template_segment(previous) is None:
            return clean
    return "object"


def _objects_from_url(url: str, evidence: Evidence) -> Iterator[InventoryObject]:
    parts = urlsplit(url)
    segments = parts.path.strip("/").split("/") if parts.path.strip("/") else []
    for index, segment in enumerate(segments):
        if template_segment(segment) is None:
            continue
        value = unquote(segment)
        if not value or len(value) > 1000:
            continue
        yield InventoryObject(
            object_type=_object_type(segments, index),
            object_value=value,
            owning_profile=evidence.context.auth_profile,
            evidence_ref=evidence.evidence_id,
            created_at=evidence.observed_at,
        )


def build_inventory(
    evidence: Evidence,
    artifact_bytes: bytes,
    rules: EngagementRules,
    *,
    now: datetime,
) -> InventorySnapshot:
    """Build evidence-backed route and object inventory from one observation."""

    candidates = observed_targets(evidence, artifact_bytes, rules, now=now)
    candidate_urls = [f"{item.target.origin}{item.target.path}" for item in candidates]
    route_urls = [evidence.target.url, *candidate_urls]

    route_keys: dict[tuple[str, str], InventoryRoute] = {}
    for item in candidates:
        key = (item.target.method, normalize_path(item.target.path))
        route_keys[key] = InventoryRoute(
            method=item.target.method,
            path_template=normalize_path(item.target.path),
            evidence_ref=item.evidence_ref,
            first_seen_at=evidence.observed_at,
            observed_url=f"{item.target.origin}{item.target.path}",
        )
    own_path = urlsplit(evidence.target.url).path or "/"
    own_key = (evidence.target.method, normalize_path(own_path))
    if own_key not in route_keys:
        route_keys[own_key] = InventoryRoute(
            method=evidence.target.method,
            path_template=own_key[1],
            evidence_ref=evidence.evidence_id,
            first_seen_at=evidence.observed_at,
            observed_url=evidence.target.url,
        )

    objects: dict[tuple[str, str, str], InventoryObject] = {}
    for url in dict.fromkeys(route_urls):
        for observed in _objects_from_url(url, evidence):
            objects[(observed.object_type, observed.object_value, observed.owning_profile)] = (
                observed
            )

    return InventorySnapshot(
        routes=tuple(
            sorted(route_keys.values(), key=lambda route: (route.method, route.path_template))
        ),
        objects=tuple(
            sorted(objects.values(), key=lambda obj: (obj.object_type, obj.object_value))[
                :MAX_INVENTORY_OBJECTS
            ]
        ),
    )
