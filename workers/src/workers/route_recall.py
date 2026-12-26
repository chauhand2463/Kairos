"""Two-role route discovery and route-recall evaluation.

This module is pure logic: no sockets, no browser, no ZAP, no Langfuse. It
consumes route observations produced by browser discovery and compares them
against an independently maintained route oracle (ground truth) to compute
per-role route recall.

Route recall is computed independently per role:

    Route Recall = Discovered Expected Routes / Total Expected Routes

A combined score must never conceal a role below the 90% threshold.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from urllib.parse import parse_qsl, urlsplit

# Tracking parameters stripped during canonicalization. These are never
# meaningful route distinctions for recall purposes.
TRACKING_PARAMETERS: Final[frozenset[str]] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
        "ref",
        "sessionid",
        "session_id",
    }
)


def _normalize_hostname(host: str) -> str:
    return host.strip().lower()


def _normalize_path(path: str) -> str:
    """Normalize a route path: collapse duplicate slashes, strip trailing slash
    (except root), and percent-decode once."""
    if not path:
        path = "/"
    decoded = path
    try:
        from urllib.parse import unquote

        decoded = unquote(path)
    except Exception:  # pragma: no cover - unquote is reliable
        decoded = path
    parts = [segment for segment in decoded.split("/") if segment != ""]
    normalized = "/" + "/".join(parts)
    return normalized if normalized != "/" else "/"


def canonicalize_route(
    method: str,
    url: str,
    *,
    strip_tracking: bool = True,
) -> str:
    """Return a canonical ``METHOD host:port path`` route key.

    Query parameters are canonicalized by name (sorted), with configured
    tracking parameters removed. Empty query strings after stripping are
    dropped entirely. HTTP method is upper-cased.
    """

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = _normalize_hostname(parts.hostname or "")
    port = parts.port or (443 if scheme == "https" else 80)
    path = _normalize_path(parts.path or "/")
    query = ""
    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        kept = [
            (name, value)
            for name, value in pairs
            if not (strip_tracking and name.lower() in TRACKING_PARAMETERS)
        ]
        if kept:
            kept = sorted(kept, key=lambda item: (item[0], item[1]))
            query = "&".join(f"{name}={value}" for name, value in kept)
    method = method.upper()
    if query:
        return f"{method} {host}:{port}{path}?{query}"
    return f"{method} {host}:{port}{path}"


@dataclass(frozen=True, slots=True)
class RouteObservation:
    """One route observed during browser discovery."""

    route_key: str
    provenance: str  # navigation | anchor_link | client_side_route | form_action | redirect | network_observation
    evidence_ref: str
    observed_at: datetime
    role: str
    status_code: int | None = None


@dataclass(frozen=True, slots=True)
class RouteOracleEntry:
    """One independently maintained expected route."""

    route_key: str
    role: str
    description: str | None = None
    source: str | None = None  # openapi | sitemap | curated | route_definitions


@dataclass(frozen=True, slots=True)
class RouteRecallResult:
    """Per-role route-recall evaluation."""

    role: str
    expected_routes: frozenset[str]
    discovered_routes: frozenset[str]
    discovered_expected: frozenset[str]
    recall: float
    precision: float
    unique_route_count: int
    duplicate_observations: int
    unreachable_routes: frozenset[str]
    failed_navigation_count: int
    authentication_failure_count: int
    unexpected_routes: frozenset[str]
    execution_duration_seconds: float
    browser_backend: str
    evidence_refs: frozenset[str] = frozenset()


def evaluate_recall(
    *,
    role: str,
    oracle: Mapping[str, RouteOracleEntry],
    observations: Iterable[RouteObservation],
    failed_navigations: int = 0,
    authentication_failures: int = 0,
    execution_duration_seconds: float = 0.0,
    browser_backend: str = "playwright-chromium",
) -> RouteRecallResult:
    """Evaluate route recall for one role against the route oracle.

    Only oracle entries whose role matches are considered. Discovered routes
    are de-duplicated by canonical route key.
    """

    expected = frozenset(
        entry.route_key for entry in oracle.values() if entry.role == role or entry.role == "*"
    )
    discovered: dict[str, RouteObservation] = {}
    evidence_refs: set[str] = set()
    duplicate_count = 0
    for observation in observations:
        if observation.role not in (role, "*"):
            continue
        if observation.route_key in discovered:
            duplicate_count += 1
            continue
        discovered[observation.route_key] = observation
        if observation.evidence_ref:
            evidence_refs.add(observation.evidence_ref)

    discovered_expected = frozenset(discovered.keys()) & expected
    unexpected = frozenset(discovered.keys()) - expected
    unreachable = expected - frozenset(discovered.keys())
    total_expected = len(expected)
    recall = (len(discovered_expected) / total_expected) if total_expected else 0.0
    total_discovered = len(discovered)
    precision = (len(discovered_expected) / total_discovered) if total_discovered else 0.0

    return RouteRecallResult(
        role=role,
        expected_routes=expected,
        discovered_routes=frozenset(discovered.keys()),
        discovered_expected=discovered_expected,
        recall=recall,
        precision=precision,
        unique_route_count=total_discovered,
        duplicate_observations=duplicate_count,
        unreachable_routes=unreachable,
        failed_navigation_count=failed_navigations,
        authentication_failure_count=authentication_failures,
        unexpected_routes=unexpected,
        execution_duration_seconds=execution_duration_seconds,
        browser_backend=browser_backend,
        evidence_refs=frozenset(sorted(evidence_refs)),
    )


def combined_recall_ok(
    results: Mapping[str, RouteRecallResult], *, threshold: float = 0.90
) -> bool:
    """True only when every role meets the threshold independently."""

    if not results:
        return False
    return all(result.recall >= threshold for result in results.values())


__all__ = [
    "TRACKING_PARAMETERS",
    "RouteObservation",
    "RouteOracleEntry",
    "RouteRecallResult",
    "canonicalize_route",
    "combined_recall_ok",
    "evaluate_recall",
]
