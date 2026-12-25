"""The service refuses a scope that the engagement does not permit."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from api.services.assessment_service import AssessmentService

from contracts.api_models import CreateAssessmentRequest, ScopeUpdateRequest
from contracts.assessment import EngagementTarget
from contracts.enums import AssessmentState, EngagementType, ScanProfile
from tests.fixtures.samples import REAL_WORLD_PROOF, sample_engagement_rules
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


LAB_CIDR = "172.23.0.0/16"


def _service(
    store: InMemoryWorkflowStore, lab_networks: tuple[str, ...] = (LAB_CIDR,)
) -> AssessmentService:
    return AssessmentService(
        cast("Any", FakeUnitOfWorkFactory(store)),
        cast("Any", object()),
        cast("Any", object()),
        lab_networks=lab_networks,
    )


def _created(**changes: Any) -> InMemoryWorkflowStore:
    base = sample_engagement_rules()
    expires_at = datetime.now(UTC) + timedelta(hours=1)
    grant = base.authorization.model_copy(update={"expires_at": expires_at})
    return InMemoryWorkflowStore(
        state=AssessmentState.CREATED,
        rules=base.model_copy(update={"authorization": grant} | changes),
    )


def _create_request(origin: str, **changes: Any) -> CreateAssessmentRequest:
    values: dict[str, Any] = {
        "name": "scope",
        "target_origins": [origin],
        "approved_by": "security-owner",
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
    }
    return CreateAssessmentRequest.model_validate(values | changes)


@pytest.mark.parametrize(
    ("request_", "networks", "problem"),
    [
        (_create_request("https://example.com:443"), (LAB_CIDR,), "only accepts lab targets"),
        (_create_request("https://93.184.216.34:443"), (LAB_CIDR,), "only accepts lab targets"),
        (
            _create_request(
                "http://192.168.1.10:80",
                allow_private_ranges=True,
                allowed_private_cidrs=["192.168.1.0/24"],
            ),
            (LAB_CIDR,),
            "outside the lab network; use 172.23.0.0/16",
        ),
        (_create_request("http://aegis-shop:8000"), (), "no lab network"),
    ],
)
def test_create_refuses_a_lab_assessment_outside_the_lab(
    request_: CreateAssessmentRequest, networks: tuple[str, ...], problem: str
) -> None:
    store = _created()
    with pytest.raises(ValueError, match=problem):
        _service(store, networks).create(request_)
    assert store.audit == []


def test_a_scope_change_cannot_turn_a_lab_assessment_public() -> None:
    store = _created()
    request = ScopeUpdateRequest(
        target=EngagementTarget(origins=["https://example.com:443"], allowed_paths=["/"])
    )
    with pytest.raises(ValueError, match="only accepts lab targets"):
        _service(store).update_scope(store.assessment_id, request)
    assert store.audit == []


def test_a_scope_change_can_repair_a_scope_that_may_not_start() -> None:
    broken = EngagementTarget(origins=["https://example.com:443"], allowed_paths=["/"])
    store = _created(target=broken)
    fixed = EngagementTarget(origins=["http://aegis-shop:8000"], allowed_paths=["/"])
    detail = _service(store).update_scope(
        store.assessment_id,
        ScopeUpdateRequest(
            target=fixed, allow_private_ranges=True, allowed_private_cidrs=[LAB_CIDR]
        ),
    )
    assert detail.rules.target == fixed


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        (
            {"target": EngagementTarget(origins=["https://example.com:443"], allowed_paths=["/"])},
            "only accepts lab targets",
        ),
        (
            {"allow_private_ranges": True, "allowed_private_cidrs": ["172.16.0.0/12"]},
            "outside the lab network",
        ),
        (
            {"engagement_type": EngagementType.REAL_WORLD, "evidence_of_authorization": "x"},
            "evidence_of_authorization",
        ),
    ],
)
def test_start_blocks_an_older_assessment_that_breaks_the_rules(
    changes: dict[str, Any], problem: str
) -> None:
    store = _created(**changes)
    detail = _service(store).start(store.assessment_id)
    assert detail.assessment.state is AssessmentState.BLOCKED
    assert problem in (detail.assessment.terminal_reason or "")


def test_the_audit_keeps_the_permission_a_start_relied_on() -> None:
    proof = REAL_WORLD_PROOF | {"engagement_type": EngagementType.REAL_WORLD}
    store = _created(**proof)
    detail = _service(store).start(store.assessment_id)
    assert detail.assessment.state is AssessmentState.PREFLIGHT
    (event,) = [item for item in store.audit if item["action"] == "start_assessment"]
    recorded = event["payload"]["authorization"]
    assert recorded["engagement_type"] == "REAL_WORLD"
    assert recorded["evidence_of_authorization"] == proof["evidence_of_authorization"]
