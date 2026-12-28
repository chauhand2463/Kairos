"""Append-only tables also refuse TRUNCATE, and their parents refuse to be deleted.

Revision ID: t1u2v3w4x5y6
Revises: s0t1u2v3w4x5
Create date: 2026-12-28
"""

from __future__ import annotations

from alembic import op

revision = "t1u2v3w4x5y6"
down_revision = "s0t1u2v3w4x5"
branch_labels = None
depends_on = None

_APPEND_ONLY = (
    "audit_events",
    "evidence",
    "report_artifacts",
    "validation_results",
    "proxy_exchanges",
    "tool_runs",
    "asset_observations",
    "asset_relationship_observations",
)
# These cascaded, but the row trigger refused the cascade with a confusing error.
_PARENTS = (
    ("fk_evidence_assessment_id_assessments", "evidence", "assessment_id", "assessments"),
    ("fk_evidence_task_id_tasks", "evidence", "task_id", "tasks"),
    (
        "validation_results_assessment_id_fkey",
        "validation_results",
        "assessment_id",
        "assessments",
    ),
    (
        "fk_report_artifacts_assessment_id_assessments",
        "report_artifacts",
        "assessment_id",
        "assessments",
    ),
)


def _set_ondelete(action: str) -> None:
    for name, table, column, parent in _PARENTS:
        op.drop_constraint(name, table, type_="foreignkey")
        op.create_foreign_key(name, table, parent, [column], [column], ondelete=action)


def upgrade() -> None:
    for table in _APPEND_ONLY:
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION reject_append_only_mutation()
            """
        )
    _set_ondelete("RESTRICT")


def downgrade() -> None:
    _set_ondelete("CASCADE")
    for table in _APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
