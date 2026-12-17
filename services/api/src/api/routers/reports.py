"""Report generation, retrieval and finding replay endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status

from api.auth import require_api_token
from api.deps import get_report_service
from api.services.report_service import ReportService
from contracts.api_models import (
    GenerateReportRequest,
    ReportArtifactListResponse,
    ReportContent,
)
from contracts.reporting import FindingReplay, ReportArtifact

router = APIRouter(
    prefix="/assessments",
    tags=["reports"],
    dependencies=[Depends(require_api_token)],
)

Service = Annotated[ReportService, Depends(get_report_service)]


@router.post(
    "/{assessment_id}/reports",
    response_model=ReportArtifact,
    status_code=status.HTTP_201_CREATED,
)
def generate_report(
    assessment_id: str, request: GenerateReportRequest, service: Service
) -> ReportArtifact:
    return service.generate_report(assessment_id, request)


@router.get("/{assessment_id}/reports", response_model=ReportArtifactListResponse)
def list_reports(assessment_id: str, service: Service) -> ReportArtifactListResponse:
    return service.list_reports(assessment_id)


@router.get("/{assessment_id}/reports/{report_id}", response_model=ReportContent)
def get_report(assessment_id: str, report_id: str, service: Service) -> ReportContent:
    return service.report_content(assessment_id, report_id)


@router.get(
    "/{assessment_id}/findings/{finding_id}/replay",
    response_model=FindingReplay,
)
def get_finding_replay(assessment_id: str, finding_id: str, service: Service) -> FindingReplay:
    return service.finding_replay(assessment_id, finding_id)
