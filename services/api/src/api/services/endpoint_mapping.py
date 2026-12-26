"""Turn the pages of one crawl into endpoints (ADR 020).

Pure code, no I/O. An endpoint is a lead: nobody has tested it, and the scan does
not read this list.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator
from datetime import datetime

from policy_engine.gateway import path_permitted
from policy_engine.validators import origin_violations

from aihacker_database import GatewayPage
from contracts.asm import WebEndpoint, asset_id_for, endpoint_id_for
from contracts.assessment import EngagementRules
from contracts.enums import AssetKind, EndpointSource, ScopeStatus
from contracts.runner import PageAnswer, ToolRecord

MAX_PARAMETERS = 1000


def in_scope(rules: EngagementRules, origin: str, path: str) -> bool:
    return not origin_violations(rules, origin) and path_permitted(rules, path)


def refused_off_scope(rules: EngagementRules, requests: Iterable[GatewayPage]) -> int:
    """Refused requests that policy could never allow, such as a redirect elsewhere.

    They hide nothing of the site being crawled.
    """

    return sum(
        not request.allowed and not in_scope(rules, request.origin, request.path)
        for request in requests
    )


def plan_endpoints(
    rules: EngagementRules,
    *,
    assessment_id: str,
    tool_run_id: str,
    records: Iterable[ToolRecord],
    requests: Collection[GatewayPage],
    observed_at: datetime,
) -> list[WebEndpoint]:
    """One endpoint for each origin, method and path, however often it was seen.

    The crawler follows redirects by itself and reports the last page under the
    first address. ``requests`` says what each address itself answered.
    """

    answers: dict[tuple[str, str, str], int | None] = {}
    for request in requests:
        key = (request.origin, request.method, request.path)
        if answers.get(key) is None:
            answers[key] = request.status_code

    endpoints: dict[str, WebEndpoint] = {}
    for record in records:
        page = record.page
        if page is None:
            continue
        status = answers.get((page.origin, page.method, page.path), page.status_code)
        for method, path, source, linked_from, names, code in _addresses(page, status, rules):
            endpoint_id = endpoint_id_for(assessment_id, page.origin, method, path)
            known = endpoints.get(endpoint_id)
            if known is not None:
                endpoints[endpoint_id] = known.model_copy(
                    update={
                        "parameters": _merged(known.parameters, names),
                        "status_code": code if known.status_code is None else known.status_code,
                    }
                )
                continue
            inside = in_scope(rules, page.origin, path)
            endpoints[endpoint_id] = WebEndpoint(
                endpoint_id=endpoint_id,
                engagement_id=rules.engagement_id,
                assessment_id=assessment_id,
                asset_id=asset_id_for(rules.engagement_id, AssetKind.WEB_ORIGIN, page.origin),
                tool_run_id=tool_run_id,
                line=record.line,
                origin=page.origin,
                method=method,
                path=path,
                source=source,
                linked_from=linked_from,
                parameters=_merged([], names),
                status_code=code,
                scope_status=ScopeStatus.IN_SCOPE if inside else ScopeStatus.OUT_OF_SCOPE,
                first_seen_at=observed_at,
                last_seen_at=observed_at,
            )
    return list(endpoints.values())


def _addresses(
    page: PageAnswer, status: int | None, rules: EngagementRules
) -> Iterator[tuple[str, str, EndpointSource, str | None, list[str], int | None]]:
    """The page itself, then the targets of its forms whose origin is in scope.

    Same-origin and cross-origin form actions are both recorded when the form's
    origin is inside the engagement; a form whose origin is out of scope is left
    out entirely. Path exclusion is reflected in the endpoint's scope_status by
    the caller, not by dropping the form here.
    """

    source = EndpointSource.LINK if page.linked_from else EndpointSource.START
    yield page.method, page.path, source, page.linked_from, page.parameters, status
    if status is not None and 300 <= status < 400:
        return  # these forms belong to the page that the redirect led to
    here = f"{page.origin}{page.path}"
    for form in page.forms:
        if not origin_violations(rules, form.origin):
            yield form.method, form.path, EndpointSource.FORM, here, form.fields, None


def _merged(known: Iterable[str], new: Iterable[str]) -> list[str]:
    return sorted({*known, *new})[:MAX_PARAMETERS]
