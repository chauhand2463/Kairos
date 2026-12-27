"""What a finished scan may tell the AI, and the only way to hand it over.

The AI gets page paths, field names, login roles and weakness classes. It never gets
the site's address, query values, page contents, login names or passwords.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict
from urllib.parse import urlsplit

from model_gateway.prompts import ContextUnavailableError

from agents import PageObservation
from aihacker_database.repositories import ParameterRecord, RouteRecord
from contracts.assessment import AuthProfile
from contracts.evidence import Evidence
from contracts.finding import Finding
from contracts.interfaces import ObjectStore
from orchestrator.discovery import normalize_path

CONTEXT_PREFIX = "model-context/"
# shortcut: pages past this limit are left out, split the question when real sites reach it
MAX_PAGES = 150
MAX_FIELDS = 30
MAX_REFS = 5

_PLAIN = re.compile(r"[\w.~$:\[\]-]{0,40}|\{[a-z]+\}", re.ASCII)
_PEOPLE = frozenset(
    [
        "account",
        "accounts",
        "author",
        "authors",
        "customer",
        "customers",
        "member",
        "members",
        "people",
        "profile",
        "profiles",
        "u",
        "user",
        "users",
    ]
)
_NOT_A_PERSON = frozenset(
    ["login", "logout", "me", "new", "password", "register", "search", "signin", "signup"]
)


def _is_plain(name: str) -> bool:
    """False for text that may be a person's data or a code, not a name the site chose."""

    long_code = len(name) >= 16 and any(letter.isdigit() for letter in name)
    return _PLAIN.fullmatch(name) is not None and not long_code


def page_name(method: str, path: str) -> str:
    """``GET /users/{value}``: a page without ids, codes or people's names."""

    segments: list[str] = []
    before = ""
    for segment in normalize_path(path).split("/"):
        keep = not segment or segment.startswith("{") or segment.lower() in _NOT_A_PERSON
        person = before in _PEOPLE and not keep
        segments.append("{value}" if person or not _is_plain(segment) else segment)
        before = segment.lower()
    return f"{method} {'/'.join(segments)}"


def surface_pages(
    routes: Iterable[RouteRecord],
    parameters: Iterable[ParameterRecord],
    evidence: Iterable[Evidence],
    findings: Iterable[Finding],
    profiles: Iterable[AuthProfile],
) -> tuple[PageObservation, ...]:
    roles = {item.profile_id: f"{item.role} {n}" for n, item in enumerate(profiles, start=1)}
    refs: dict[str, list[str]] = defaultdict(list)
    fields: dict[str, set[str]] = defaultdict(set)
    logins: dict[str, set[str]] = defaultdict(set)
    weaknesses: dict[str, set[str]] = defaultdict(set)

    for item in evidence:
        page = page_name(item.target.method, urlsplit(item.target.url).path)
        refs[page].append(item.evidence_id)
        logins[page].add(roles.get(item.context.auth_profile, "anonymous"))
    page_of_route = {}
    for route in routes:
        page = page_of_route[route.route_id] = page_name(route.method, route.path_template)
        if route.evidence_ref is not None:
            refs[page].append(route.evidence_ref)
    for parameter in parameters:
        known = page_of_route.get(parameter.route_id)
        if known is not None and _is_plain(parameter.name):
            fields[known].add(parameter.name)
    for finding in findings:
        page = page_name(finding.affected.method, urlsplit(finding.affected.url).path)
        weaknesses[page].add(finding.classification.cwe)

    pages = [
        PageObservation(
            page=page,
            fields=tuple(sorted(fields[page])[:MAX_FIELDS]),
            requested_by=tuple(sorted(logins[page])),
            weaknesses=tuple(sorted(weaknesses[page])),
            evidence_refs=tuple(dict.fromkeys(found))[:MAX_REFS],
        )
        for page, found in refs.items()
    ]
    # The pages with most to say come first, so a very big site loses the least.
    pages.sort(key=lambda item: (not item.weaknesses, not item.fields, item.page))
    return tuple(pages[:MAX_PAGES])


def context_text(pages: Iterable[PageObservation]) -> str:
    return json.dumps({"pages": [asdict(page) for page in pages]}, separators=(",", ":"))


class StoredContextResolver:
    """Give the AI gateway the prepared summaries, never any other stored file."""

    def __init__(self, objects: ObjectStore) -> None:
        self._objects = objects

    async def resolve(self, ref: str) -> str:
        key = ref.removeprefix("object://")
        if re.fullmatch(CONTEXT_PREFIX + r"[0-9a-f]{64}\.json", key) is None:
            raise ContextUnavailableError("only a prepared scan summary may be sent to the AI")
        return (await self._objects.get(key)).decode("utf-8")
