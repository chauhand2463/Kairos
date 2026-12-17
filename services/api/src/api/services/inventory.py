"""Evidence-backed inventory assembly shared by API services.

The inventory is derived only from rows the runner stored from verified
response artifacts. It never reads lab files, ground truth or target internals.
"""

from __future__ import annotations

from typing import Any

from contracts.api_models import (
    InventoryForm,
    InventoryObject,
    InventoryParameter,
    InventoryRoute,
    InventorySnapshot,
)
from contracts.enums import ParameterLocation, ParameterType


def build_inventory_snapshot(unit: Any, assessment_id: str) -> InventorySnapshot:
    """Return the stored route/parameter/form/object inventory for one assessment."""

    route_records = unit.routes.list(assessment_id)
    route_index = {route.route_id: route for route in route_records}
    routes = [
        InventoryRoute(
            method=route.method,
            path_template=route.path_template,
            observed_url=route.observed_url,
            evidence_ref=route.evidence_ref,
            first_seen_at=route.first_seen_at,
        )
        for route in route_records
    ]
    parameters = [
        InventoryParameter(
            route_method=route.method,
            route_path_template=route.path_template,
            name=parameter.name,
            location=ParameterLocation(parameter.location),
            observed_type=ParameterType(parameter.observed_type),
            source=parameter.source,
            owning_profile=parameter.owning_profile,
            evidence_ref=parameter.evidence_ref,
            first_seen_at=parameter.first_seen_at,
        )
        for parameter in unit.parameters.list(assessment_id)
        if (route := route_index.get(parameter.route_id)) is not None
    ]
    forms = [
        InventoryForm(
            method=form.method,
            action_url=form.action_url,
            path_template=form.path_template,
            field_names=list(form.field_names),
            owning_profile=form.owning_profile,
            evidence_ref=form.evidence_ref,
            first_seen_at=form.first_seen_at,
        )
        for form in unit.forms.list(assessment_id)
    ]
    objects = [
        InventoryObject(
            object_type=item.object_type,
            object_value=item.object_value,
            owning_profile=item.owning_profile or "anonymous",
            evidence_ref=item.evidence_ref,
            created_at=item.created_at,
        )
        for item in unit.objects.list(assessment_id)
    ]
    return InventorySnapshot(
        assessment_id=assessment_id,
        routes=routes,
        parameters=parameters,
        forms=forms,
        objects=objects,
    )
