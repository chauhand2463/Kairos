"""Asset mapping API snapshots use persisted assets and mapper-job states."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

from api.services.assessment_service import AssessmentService

from contracts.asm import Asset, asset_id_for
from contracts.enums import AssetKind, ScopeStatus, ToolRunStatus
from tests.unit.phase1_fakes import FakeAssessmentRepository, InMemoryWorkflowStore


def test_asset_mapping_reports_assets_unknown_scope_and_job_progress() -> None:
    store = InMemoryWorkflowStore()
    now = datetime.now(UTC)
    assets = [
        Asset(
            asset_id=asset_id_for("eng_001", AssetKind.HOSTNAME, host),
            engagement_id="eng_001",
            kind=AssetKind.HOSTNAME,
            canonical_key=host,
            scope_status=scope,
            first_seen_at=now,
            last_seen_at=now,
        )
        for host, scope in (
            ("example.com", ScopeStatus.IN_SCOPE),
            ("unknown.example.com", ScopeStatus.UNKNOWN),
        )
    ]
    jobs = [
        SimpleNamespace(job=SimpleNamespace(tool_run_id="run_queued"), status="QUEUED"),
        SimpleNamespace(job=SimpleNamespace(tool_run_id="run_running"), status="CLAIMED"),
        SimpleNamespace(job=SimpleNamespace(tool_run_id="run_partial"), status="FINISHED"),
    ]
    runs = [SimpleNamespace(tool_run_id="run_partial", status=ToolRunStatus.PARTIAL)]

    class Unit:
        assessments = FakeAssessmentRepository(store)
        tool_jobs = SimpleNamespace(list_for_assessment=lambda _assessment_id: jobs)
        tool_runs = SimpleNamespace(list=lambda _assessment_id: runs)
        assets = SimpleNamespace(
            list=lambda _engagement_id, *, limit, offset: assets[offset : offset + limit],
            count=lambda _engagement_id, *, scope_status=None: (
                sum(asset.scope_status is scope_status for asset in assets)
                if scope_status is not None
                else len(assets)
            ),
        )

        def __enter__(self) -> Unit:
            return self

        def __exit__(self, *_exc_info: object) -> None:
            return None

    service = AssessmentService(
        cast("Any", lambda: Unit()),
        cast("Any", object()),
        cast("Any", object()),
    )

    snapshot = service.asset_mapping(store.assessment_id, limit=1)

    assert snapshot.total_assets == 2
    assert snapshot.unknown_assets == 1
    assert len(snapshot.assets) == 1
    assert snapshot.progress.jobs_total == 3
    assert snapshot.progress.jobs_queued == 1
    assert snapshot.progress.jobs_running == 1
    assert snapshot.progress.jobs_finished == 1
    assert snapshot.progress.non_successful_runs == 1
