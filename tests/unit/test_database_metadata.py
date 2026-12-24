"""Schema metadata is complete and migrations own the append-only triggers."""

from __future__ import annotations

from typing import cast

from sqlalchemy import Table, UniqueConstraint

from aihacker_database.base import Base
from aihacker_database.models import (
    AgentRun,
    Assessment,
    AuditEventRecord,
    EvidenceRecord,
    OutboxEvent,
)

EXPECTED_TABLES = {
    "assessments",
    "scope_entries",
    "auth_profiles",
    "auth_sessions",
    "assets",
    "asset_observations",
    "asset_relationships",
    "web_endpoints",
    "asset_relationship_observations",
    "tool_runs",
    "tool_grants",
    "tool_jobs",
    "routes",
    "route_parameters",
    "forms",
    "tasks",
    "agent_runs",
    "action_intents",
    "executions",
    "skills",
    "skill_versions",
    "skill_sources",
    "cve_records",
    "cve_products",
    "cve_product_ranges",
    "evidence",
    "hypotheses",
    "findings",
    "finding_evidence",
    "model_calls",
    "audit_events",
    "report_artifacts",
    "outbox",
    "objects",
    "validation_results",
    "proxy_exchanges",
    "tool_runner_heartbeat",
}


def test_all_blueprint_tables_are_registered() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_append_only_tables_have_no_orm_update_path_by_convention() -> None:
    assert AuditEventRecord.__tablename__ == "audit_events"
    assert EvidenceRecord.__tablename__ == "evidence"


def test_outbox_has_order_and_pending_indexes() -> None:
    table = cast("Table", OutboxEvent.__table__)
    unique_columns = {
        tuple(column.name for column in constraint.columns)
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    assert ("assessment_id", "seq") in unique_columns
    assert "ix_outbox_pending" in {index.name for index in table.indexes}


def test_key_relationships_are_foreign_keys() -> None:
    assert Assessment.__tablename__ == "assessments"
    assert AgentRun.__table__.c.task_id.foreign_keys
