"""Engagement configuration validation on scope updates."""

from __future__ import annotations

from typing import Any, cast

import pytest
from api.services.assessment_service import AssessmentService

from contracts.api_models import ScopeUpdateRequest
from contracts.assessment import EngagementTarget
from contracts.enums import AssessmentState
from tests.fixtures.samples import sample_engagement_rules
from tests.unit.phase1_fakes import FakeUnitOfWorkFactory, InMemoryWorkflowStore


def test_update_scope_rejects_private_ranges_without_cidrs() -> None:
    store = InMemoryWorkflowStore(
        state=AssessmentState.CREATED,
        rules=sample_engagement_rules(),
    )
    service = AssessmentService(
        FakeUnitOfWorkFactory(store),
        cast("Any", object()),
        cast("Any", object()),
    )
    request = ScopeUpdateRequest(
        target=EngagementTarget(origins=["https://example.test:443"], allowed_paths=["/"]),
        allow_private_ranges=True,
        allowed_private_cidrs=[],
    )
    with pytest.raises(ValueError, match="non-empty allowed_private_cidrs"):
        service.update_scope(store.assessment_id, request)
