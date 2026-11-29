"""Audit event listing and hash-chain verification."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from api.auth import require_api_token
from api.deps import get_assessment_service
from api.services.assessment_service import AssessmentService
from contracts.api_models import AuditEventListResponse, AuditVerificationResult

router = APIRouter(
    prefix="/audit",
    tags=["audit"],
    dependencies=[Depends(require_api_token)],
)

Service = Annotated[AssessmentService, Depends(get_assessment_service)]


@router.get("", response_model=AuditEventListResponse)
def list_audit(
    service: Service,
    assessment_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> AuditEventListResponse:
    return service.list_audit(assessment_id=assessment_id, limit=limit, offset=offset)


@router.post("/verify", response_model=AuditVerificationResult)
def verify_audit(service: Service) -> AuditVerificationResult:
    return service.verify_audit()
