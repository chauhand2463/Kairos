"""Engagement configuration validation on scope updates."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from api.services.assessment_service import AssessmentService

from contracts.api_models import ScopeUpdateRequest
from contracts.assessment import EngagementTarget
from contracts.enums import AssessmentState, ScanProfile
from tests.fixtures.samples import sample_engagement_rules
from tests.unit.phase1_fakes import FakeUnitOfWorkFactory, InMemoryWorkflowStore


def test_update_scope_rejects_private_ranges_without_cidrs() -> None:
    store = InMemoryWorkflowStore(
        state=AssessmentState.CREATED,
        rules=sample_engagement_rules(),
    )
    service = AssessmentService(
        cast("Any", FakeUnitOfWorkFactory(store)),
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


def test_start_blocks_persisted_active_profile_without_matching_categories() -> None:
    base = sample_engagement_rules()
    now = datetime.now(UTC)
    rules = base.model_copy(
        update={
            "scan_profile": ScanProfile.ACTIVE,
            "authorization": base.authorization.model_copy(
                update={"expires_at": now + timedelta(hours=1)}
            ),
        }
    )
    assert rules.constraints.allowed_categories == ["reconnaissance", "authorization"]
    store = InMemoryWorkflowStore(state=AssessmentState.CREATED, rules=rules)
    service = AssessmentService(
        cast("Any", FakeUnitOfWorkFactory(store)),
        cast("Any", object()),
        cast("Any", object()),
    )

    detail = service.start(store.assessment_id)

    assert detail.assessment.state is AssessmentState.BLOCKED
    assert detail.assessment.terminal_reason is not None
    assert "matching its active checks" in detail.assessment.terminal_reason
    assert "ASSESSMENT_BLOCKED" in store.event_types
