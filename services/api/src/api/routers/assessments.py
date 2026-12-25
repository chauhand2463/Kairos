"""Assessment lifecycle endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from api.auth import require_api_token
from api.deps import get_assessment_service
from api.services.assessment_service import AssessmentService
from contracts.api_models import (
    AssessmentDetail,
    AssessmentListResponse,
    AssetListResponse,
    AuthProfileDraft,
    CancelAssessmentRequest,
    CreateAssessmentRequest,
    EndpointListResponse,
    EvidenceListResponse,
    FindingListResponse,
    HypothesisListResponse,
    InventorySnapshot,
    LifecycleRequest,
    MappingSnapshot,
    PossibleCveResponse,
    ProbeActionRequest,
    ProbeResponse,
    RevokeAssessmentRequest,
    ScopeUpdateRequest,
    TaskListResponse,
    WorkerTokenRequest,
    WorkerTokenResponse,
)
from contracts.enums import AssetKind, ScopeStatus

router = APIRouter(
    prefix="/assessments",
    tags=["assessments"],
    dependencies=[Depends(require_api_token)],
)

Service = Annotated[AssessmentService, Depends(get_assessment_service)]


@router.get("", response_model=AssessmentListResponse)
def list_assessments(service: Service, limit: int = 50, offset: int = 0) -> AssessmentListResponse:
    return service.list_assessments(limit=limit, offset=offset)


@router.post("", response_model=AssessmentDetail, status_code=status.HTTP_201_CREATED)
def create_assessment(request: CreateAssessmentRequest, service: Service) -> AssessmentDetail:
    return service.create(request)


@router.get("/{assessment_id}", response_model=AssessmentDetail)
def get_assessment(assessment_id: str, service: Service) -> AssessmentDetail:
    return service.get_detail(assessment_id)


@router.put("/{assessment_id}/scope", response_model=AssessmentDetail)
def update_scope(
    assessment_id: str, request: ScopeUpdateRequest, service: Service
) -> AssessmentDetail:
    return service.update_scope(assessment_id, request)


@router.post("/{assessment_id}/auth-profiles", response_model=AssessmentDetail)
def add_auth_profile(
    assessment_id: str, request: AuthProfileDraft, service: Service
) -> AssessmentDetail:
    return service.add_auth_profile(assessment_id, request)


@router.post("/{assessment_id}/start", response_model=AssessmentDetail)
def start_assessment(assessment_id: str, service: Service) -> AssessmentDetail:
    return service.start(assessment_id)


@router.post("/{assessment_id}/pause", response_model=AssessmentDetail)
def pause_assessment(
    assessment_id: str, request: LifecycleRequest, service: Service
) -> AssessmentDetail:
    return service.pause(assessment_id, request)


@router.post("/{assessment_id}/resume", response_model=AssessmentDetail)
def resume_assessment(
    assessment_id: str, request: LifecycleRequest, service: Service
) -> AssessmentDetail:
    return service.resume(assessment_id, request)


@router.post("/{assessment_id}/cancel", response_model=AssessmentDetail)
def cancel_assessment(
    assessment_id: str, request: CancelAssessmentRequest, service: Service
) -> AssessmentDetail:
    return service.cancel(assessment_id, request)


@router.post("/{assessment_id}/revoke", response_model=AssessmentDetail)
def revoke_assessment(
    assessment_id: str, request: RevokeAssessmentRequest, service: Service
) -> AssessmentDetail:
    return service.revoke(assessment_id, request)


@router.post(
    "/{assessment_id}/worker-token",
    response_model=WorkerTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
def issue_worker_token(
    assessment_id: str, request: WorkerTokenRequest, service: Service
) -> WorkerTokenResponse:
    return service.issue_worker_token(assessment_id, request.scope, request.ttl_seconds)


@router.post("/{assessment_id}/policy-check", response_model=ProbeResponse)
def policy_check(
    assessment_id: str, request: ProbeActionRequest, service: Service
) -> ProbeResponse:
    return service.policy_check(assessment_id, request)


@router.post("/{assessment_id}/scope-check")
def scope_check(assessment_id: str, service: Service) -> dict[str, object]:
    return service.scope_check(assessment_id)


@router.get("/{assessment_id}/tasks", response_model=TaskListResponse)
def list_tasks(assessment_id: str, service: Service) -> TaskListResponse:
    return service.list_tasks(assessment_id)


@router.get("/{assessment_id}/inventory", response_model=InventorySnapshot)
def get_inventory(assessment_id: str, service: Service) -> InventorySnapshot:
    return service.inventory(assessment_id)


@router.get("/{assessment_id}/mapping", response_model=MappingSnapshot)
def get_mapping(assessment_id: str, service: Service) -> MappingSnapshot:
    return service.mapping(assessment_id)


@router.get("/{assessment_id}/assets", response_model=AssetListResponse)
def list_assets(
    assessment_id: str,
    service: Service,
    kind: AssetKind | None = None,
    scope_status: ScopeStatus | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AssetListResponse:
    return service.list_assets(
        assessment_id, kind=kind, scope_status=scope_status, limit=limit, offset=offset
    )


@router.get("/{assessment_id}/endpoints", response_model=EndpointListResponse)
def list_endpoints(
    assessment_id: str,
    service: Service,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EndpointListResponse:
    return service.list_endpoints(assessment_id, limit=limit, offset=offset)


@router.get("/{assessment_id}/possible-cves", response_model=PossibleCveResponse)
def list_possible_cves(assessment_id: str, service: Service) -> PossibleCveResponse:
    return service.possible_cves(assessment_id)


@router.get("/{assessment_id}/evidence", response_model=EvidenceListResponse)
def list_evidence(assessment_id: str, service: Service) -> EvidenceListResponse:
    return service.list_evidence(assessment_id)


@router.get("/{assessment_id}/findings", response_model=FindingListResponse)
def list_findings(assessment_id: str, service: Service) -> FindingListResponse:
    return service.list_findings(assessment_id)


@router.get("/{assessment_id}/hypotheses", response_model=HypothesisListResponse)
def list_hypotheses(assessment_id: str, service: Service) -> HypothesisListResponse:
    return service.list_hypotheses(assessment_id)
