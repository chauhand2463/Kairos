"""Deterministic, evidence-driven passive discovery.

This module never resolves DNS, opens a socket, reads a lab filesystem, or
follows a route from a model's imagination. It parses only HTTP response bytes
that the worker already captured through the scope-aware proxy and whose hashes
the caller has verified. Every candidate is re-checked against the engagement
before it can become an ActionIntent.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex
from evidence.http_artifact import browser_requests, decode_http_artifact
from policy_engine.validators import intent_violations, origin_violations, path_allowed

from contracts.action import ActionIntent, Target
from contracts.assessment import EngagementRules
from contracts.enums import ActionType, ParameterLocation, ParameterType, RiskLevel
from contracts.evidence import Evidence
from contracts.validation import ALLOWED_HTTP_METHODS, validate_parameter_name

MAX_DISCOVERY_TARGETS = 8
MAX_OBSERVED_TARGETS = 8
# Pages per scan. Every user opens all of them, so three logins make four times as many requests.
MAX_PASSIVE_TARGETS = 50
MAX_INVENTORY_OBJECTS = 32
MAX_INVENTORY_PARAMETERS = 128
MAX_INVENTORY_FORMS = 32
MAX_FORM_FIELDS = 64
MAX_QUERY_PARAMETERS = 64
MAX_JSON_PARAMETERS = 64
MAX_EXTRACTED_LINKS = 200

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I
)
_PLACEHOLDER_RE = re.compile(r"^\{([a-z]+)\}$")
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
class InventoryParameter:
    """A route parameter observed in query strings, forms or JSON bodies."""

    route_method: str
    path_template: str
    name: str
    location: ParameterLocation
    observed_type: ParameterType
    source: str
    owning_profile: str
    evidence_ref: str
    first_seen_at: datetime


@dataclass(frozen=True, slots=True)
class InventoryForm:
    """An HTML form discovered in a verified response body."""

    method: str
    action_url: str
    path_template: str
    field_names: tuple[str, ...]
    owning_profile: str
    evidence_ref: str
    first_seen_at: datetime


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
    parameters: tuple[InventoryParameter, ...]
    forms: tuple[InventoryForm, ...]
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


@dataclass(frozen=True, slots=True)
class _FormSpec:
    action: str
    method: str
    fields: tuple[tuple[str, str], ...]


_FORM_FIELD_TAGS = frozenset({"input", "select", "textarea", "button"})
_FORM_NUMBER_TYPES = frozenset({"number", "range"})


class _PageParser(HTMLParser):
    """Bounded HTML parser for links, forms and their named controls."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[_FormSpec] = []
        self._form: dict[str, Any] | None = None

    def _flush_form(self) -> None:
        if self._form is None:
            return
        fields = tuple(self._form["fields"][:MAX_FORM_FIELDS])
        self.forms.append(
            _FormSpec(
                action=str(self._form["action"]),
                method=str(self._form["method"]),
                fields=fields,
            )
        )
        self._form = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        attribute = _HTML_LINK_ATTRIBUTES.get(lowered)
        if attribute is not None:
            for key, value in attrs:
                if key.lower() == attribute and value and len(self.links) < MAX_EXTRACTED_LINKS:
                    self.links.append(value)
        values = {key.lower(): value for key, value in attrs}
        if lowered == "form":
            self._flush_form()
            method = (values.get("method") or "GET").upper()
            self._form = {
                "action": values.get("action") or "",
                "method": method if method in ALLOWED_HTTP_METHODS else "GET",
                "fields": [],
            }
            return
        if lowered not in _FORM_FIELD_TAGS or self._form is None:
            return
        name = values.get("name")
        if not name:
            return
        input_type = (values.get("type") or "").lower() if lowered == "input" else ""
        self._form["fields"].append((name, input_type))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._flush_form()

    def close(self) -> None:
        self._flush_form()
        super().close()


def _parse_html(text: str) -> _PageParser:
    parser = _PageParser()
    with suppress(ValueError):
        parser.feed(text)
        parser.close()
    return parser


def _safe_parameter_name(value: str) -> str | None:
    try:
        return validate_parameter_name(value)
    except ValueError:
        return None


def _observed_parameter_type(value: str) -> ParameterType:
    text = value.strip()
    if not text:
        return ParameterType.UNKNOWN
    if text.lower() in {"true", "false"}:
        return ParameterType.BOOLEAN
    if re.fullmatch(r"-?\d{1,19}", text):
        return ParameterType.INTEGER
    if re.fullmatch(r"-?(?:\d+\.\d+|\d+[eE][+-]?\d+)", text):
        return ParameterType.NUMBER
    return ParameterType.STRING


def _form_field_type(input_type: str) -> ParameterType:
    if input_type in _FORM_NUMBER_TYPES:
        return ParameterType.NUMBER
    if input_type in {"checkbox", "radio"}:
        return ParameterType.BOOLEAN
    return ParameterType.STRING


def _content_type(headers: dict[str, str]) -> str:
    return headers.get("content-type", "").lower()


def _extract_form_specs(artifact_bytes: bytes) -> tuple[_FormSpec, ...]:
    # A script's POST is a form without a <form>: the browser saw it, nobody sent it.
    scripted = [
        _FormSpec(item["url"], item["method"], tuple((name, "") for name in item["fields"]))
        for item in browser_requests(artifact_bytes)
        if item["method"] in ALLOWED_HTTP_METHODS - {"GET", "HEAD", "OPTIONS"}
    ]
    body, headers = _artifact_parts(artifact_bytes)
    text = body.decode("utf-8", errors="replace")
    forms = scripted
    if "html" in _content_type(headers) or text.lstrip().startswith("<"):
        forms = scripted + _parse_html(text).forms
    return tuple(forms[:MAX_INVENTORY_FORMS])


def _artifact_parts(artifact_bytes: bytes) -> tuple[bytes, dict[str, str]]:
    _, headers, body = decode_http_artifact(artifact_bytes)
    return body, headers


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
        parser = _parse_html(text)
        links.extend(parser.links)
    if "json" in content_type or "javascript" in content_type or not links:
        with suppress(json.JSONDecodeError):
            # Most JSON text is data. A name such as "alice" is not the page /alice.
            links.extend(
                value
                for value in _json_strings(json.loads(text))
                if value.strip().startswith(("/", "http://", "https://"))
            )
    if "javascript" in content_type or not links:
        links.extend(match.group(1) for match in _JS_URL_RE.finditer(text))

    unique = sorted({value.strip() for value in links if value and value.strip()})
    # First what the page really asked for, so that a page full of links cannot hide it.
    asked = [item["url"] for item in browser_requests(artifact_bytes) if item["method"] == "GET"]
    return tuple(dict.fromkeys([*asked, *unique]))[:MAX_EXTRACTED_LINKS]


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
        # Observed paths can be long; the contract caps purpose at 300 chars.
        purpose=(f"Verify passive route {target.path} observed in evidence {evidence.evidence_id}")[
            :300
        ],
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


def observed_objects_from_url(url: str, evidence: Evidence) -> Iterator[InventoryObject]:
    """Extract object observations from one evidence-backed URL."""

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


def _route_in_scope(rules: EngagementRules, origin: str, path: str) -> bool:
    """True only when both the origin and the path are explicitly in scope."""

    return not origin_violations(rules, origin) and path_allowed(rules, path)


def _query_pairs(url: str) -> tuple[tuple[str, str], ...]:
    with suppress(ValueError):
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        return tuple(pairs[:MAX_QUERY_PARAMETERS])
    return ()


def _json_pairs(body: bytes, content_type: str) -> tuple[tuple[str, ParameterType], ...]:
    """Return top-level JSON keys and their observed scalar types."""

    text = body.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if "json" not in content_type and not stripped.startswith(("{", "[")):
        return ()
    with suppress(json.JSONDecodeError):
        payload = json.loads(text)
        objects: list[dict[str, Any]] = []
        if isinstance(payload, dict):
            objects.append(payload)
        elif isinstance(payload, list):
            objects.extend(item for item in payload[:8] if isinstance(item, dict))
        pairs: list[tuple[str, ParameterType]] = []
        for item in objects:
            for key, value in item.items():
                observed: ParameterType
                if isinstance(value, bool):
                    observed = ParameterType.BOOLEAN
                elif isinstance(value, int):
                    observed = ParameterType.INTEGER
                elif isinstance(value, float):
                    observed = ParameterType.NUMBER
                elif isinstance(value, str):
                    observed = _observed_parameter_type(value)
                elif isinstance(value, list):
                    observed = ParameterType.ARRAY
                elif isinstance(value, dict):
                    observed = ParameterType.OBJECT
                else:
                    observed = ParameterType.UNKNOWN
                pairs.append((str(key), observed))
                if len(pairs) >= MAX_JSON_PARAMETERS:
                    return tuple(pairs)
        return tuple(pairs)
    return ()


def build_inventory(
    evidence: Evidence,
    artifact_bytes: bytes,
    rules: EngagementRules,
    *,
    now: datetime,
) -> InventorySnapshot:
    """Build evidence-backed route, form, parameter and object inventory."""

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

    profile = evidence.context.auth_profile
    own_route = own_key
    parameters: dict[tuple[str, str, str, ParameterLocation, str], InventoryParameter] = {}
    forms: dict[tuple[str, str, str], InventoryForm] = {}

    def add_parameter(
        route: tuple[str, str],
        name: str,
        location: ParameterLocation,
        observed_type: ParameterType,
        source: str,
    ) -> None:
        cleaned = _safe_parameter_name(name)
        if cleaned is None:
            return
        key = (route[0], route[1], cleaned, location, profile)
        existing = parameters.get(key)
        if existing is None:
            parameters[key] = InventoryParameter(
                route_method=route[0],
                path_template=route[1],
                name=cleaned,
                location=location,
                observed_type=observed_type,
                source=source,
                owning_profile=profile,
                evidence_ref=evidence.evidence_id,
                first_seen_at=evidence.observed_at,
            )
        elif (
            existing.observed_type is ParameterType.UNKNOWN
            and observed_type is not ParameterType.UNKNOWN
        ):
            parameters[key] = InventoryParameter(
                route_method=existing.route_method,
                path_template=existing.path_template,
                name=existing.name,
                location=existing.location,
                observed_type=observed_type,
                source=existing.source,
                owning_profile=existing.owning_profile,
                evidence_ref=existing.evidence_ref,
                first_seen_at=existing.first_seen_at,
            )

    # Query parameters are read from the raw observed links and the evidence
    # URL. The normalized inventory routes drop query strings, so using those
    # routes here would silently discard every parameter.
    for raw in dict.fromkeys([evidence.target.url, *extract_candidate_urls(artifact_bytes)]):
        resolved = _resolve_candidate(evidence.target.url, raw)
        if resolved is None:
            continue
        origin, path = resolved
        if not _route_in_scope(rules, origin, path):
            continue
        route = own_route if raw == evidence.target.url else ("GET", normalize_path(path))
        try:
            absolute = urljoin(evidence.target.url, raw)
        except ValueError:
            continue
        for name, value in _query_pairs(absolute):
            add_parameter(
                route,
                name,
                ParameterLocation.QUERY,
                _observed_parameter_type(value),
                "query_string",
            )

    # JSON response keys are body parameters of the request that returned them.
    body, headers = _artifact_parts(artifact_bytes)
    for name, observed_type in _json_pairs(body, _content_type(headers)):
        add_parameter(own_route, name, ParameterLocation.BODY, observed_type, "json_body")

    # Forms are recorded only when their action stays inside the engagement.
    for spec in _extract_form_specs(artifact_bytes):
        resolved = _resolve_candidate(evidence.target.url, spec.action)
        if resolved is None:
            continue
        origin, path = resolved
        if not _route_in_scope(rules, origin, path):
            continue
        template = normalize_path(path)
        route = (spec.method, template)
        action_url = f"{origin}{path}"
        field_names = tuple(
            dict.fromkeys(
                cleaned
                for raw, _input_type in spec.fields
                if (cleaned := _safe_parameter_name(raw)) is not None
            )
        )
        form_key = (spec.method, action_url, profile)
        previous = forms.get(form_key)
        merged = (
            tuple(dict.fromkeys((*previous.field_names, *field_names))) if previous else field_names
        )
        forms[form_key] = InventoryForm(
            method=spec.method,
            action_url=action_url,
            path_template=template,
            field_names=merged[:MAX_FORM_FIELDS],
            owning_profile=profile,
            evidence_ref=evidence.evidence_id,
            first_seen_at=evidence.observed_at,
        )
        if route not in route_keys:
            route_keys[route] = InventoryRoute(
                method=route[0],
                path_template=route[1],
                evidence_ref=evidence.evidence_id,
                first_seen_at=evidence.observed_at,
                observed_url=action_url,
            )
        for raw, input_type in spec.fields:
            add_parameter(
                route,
                raw,
                ParameterLocation.FORM,
                _form_field_type(input_type),
                "form_field",
            )
        absolute = urljoin(evidence.target.url, spec.action)
        for name, value in _query_pairs(absolute):
            add_parameter(
                route,
                name,
                ParameterLocation.QUERY,
                _observed_parameter_type(value),
                "form_action",
            )

    # Path placeholders are recorded as PATH parameters so active probing can
    # exercise them. A name is the placeholder stem; a placeholder repeated in
    # one template gets a 1-based occurrence suffix (id, id2, ...), which the
    # probe planner decodes back into a segment position.
    for route_method, path_template in sorted(route_keys):
        counts: dict[str, int] = {}
        for segment in path_template.split("/"):
            match = _PLACEHOLDER_RE.fullmatch(segment)
            if match is None:
                continue
            stem = match.group(1)
            counts[stem] = counts.get(stem, 0) + 1
            add_parameter(
                (route_method, path_template),
                stem if counts[stem] == 1 else f"{stem}{counts[stem]}",
                ParameterLocation.PATH,
                ParameterType.STRING,
                "path_template",
            )

    objects: dict[tuple[str, str, str], InventoryObject] = {}
    for url in dict.fromkeys(route_urls):
        for observed in observed_objects_from_url(url, evidence):
            objects[(observed.object_type, observed.object_value, observed.owning_profile)] = (
                observed
            )

    return InventorySnapshot(
        routes=tuple(
            sorted(route_keys.values(), key=lambda route: (route.method, route.path_template))
        ),
        parameters=tuple(
            sorted(
                parameters.values(),
                key=lambda item: (item.path_template, item.name, item.location.value),
            )[:MAX_INVENTORY_PARAMETERS]
        ),
        forms=tuple(
            sorted(forms.values(), key=lambda form: (form.method, form.action_url))[
                :MAX_INVENTORY_FORMS
            ]
        ),
        objects=tuple(
            sorted(objects.values(), key=lambda obj: (obj.object_type, obj.object_value))[
                :MAX_INVENTORY_OBJECTS
            ]
        ),
    )
