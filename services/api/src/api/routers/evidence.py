"""Evidence detail endpoint with verified, redacted previews."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from api.auth import require_api_token
from api.deps import get_assessment_service
from api.services.assessment_service import AssessmentService
from contracts.api_models import EvidenceView

router = APIRouter(
    prefix="/evidence",
    tags=["evidence"],
    dependencies=[Depends(require_api_token)],
)


@router.get("/{evidence_id}", response_model=EvidenceView)
def get_evidence(
    evidence_id: str,
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> EvidenceView:
    return service.evidence_view(evidence_id)
