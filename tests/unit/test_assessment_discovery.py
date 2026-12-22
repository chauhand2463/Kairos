"""Discovery scope is retained when an assessment is created."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from api.services.assessment_service import AssessmentService

from contracts.api_models import CreateAssessmentRequest
from contracts.assessment import DiscoveryScope
from contracts.enums import AssessmentState
from tests.unit.phase1_fakes import FakeUnitOfWorkFactory, InMemoryWorkflowStore


def test_create_persists_discovery_scope_in_engagement_rules() -> None:
    store = InMemoryWorkflowStore(state=AssessmentState.CREATED)
    service = AssessmentService(
        cast("Any", FakeUnitOfWorkFactory(store)),
        cast("Any", object()),
        cast("Any", object()),
    )
    request = CreateAssessmentRequest(
        name="Example assessment",
        target_origins=["https://example.com:443"],
        approved_by="security-owner",
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        discovery=DiscoveryScope(
            root_domains=["example.com"],
            excluded_hosts=["staging.example.com"],
        ),
    )

    detail = service.create(request)

    assert detail.rules.discovery == request.discovery
    assert store.rules is not None
    assert store.rules.discovery == request.discovery
