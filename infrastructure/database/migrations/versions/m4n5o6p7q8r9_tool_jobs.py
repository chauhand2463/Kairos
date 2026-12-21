"""Queue of requested tool runs for the tool runner (ADR 017).

Revision ID: m4n5o6p7q8r9
Revises: l3m4n5o6p7q8
Create date: 2026-12-21
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "m4n5o6p7q8r9"
down_revision = "l3m4n5o6p7q8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tool_jobs",
        sa.Column("tool_run_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("assessment_id", sa.String(128), nullable=False),
        sa.Column("task_id", sa.String(128), nullable=False),
        sa.Column("job", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("grant_id", sa.String(128), nullable=True),
        sa.Column("policy_decision_id", sa.String(128), nullable=True),
        sa.PrimaryKeyConstraint("tool_run_id", name="pk_tool_jobs"),
        sa.UniqueConstraint("grant_id", name="uq_tool_jobs_grant_id"),
        sa.ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            name="fk_tool_jobs_assessment_id_assessments",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"], ["tasks.task_id"], name="fk_tool_jobs_task_id_tasks", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["grant_id"],
            ["tool_grants.grant_id"],
            name="fk_tool_jobs_grant_id_tool_grants",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "status IN ('QUEUED', 'CLAIMED', 'FINISHED')", name=op.f("ck_tool_jobs_known_status")
        ),
        sa.CheckConstraint(
            "status <> 'CLAIMED' OR (grant_id IS NOT NULL AND claimed_at IS NOT NULL "
            "AND deadline_at IS NOT NULL AND policy_decision_id IS NOT NULL)",
            name=op.f("ck_tool_jobs_claim_is_granted"),
        ),
    )
    op.create_index("ix_tool_jobs_assessment_id", "tool_jobs", ["assessment_id"])
    op.create_index("ix_tool_jobs_task_id", "tool_jobs", ["task_id"])
    op.create_index("ix_tool_jobs_queue", "tool_jobs", ["status", "created_at"])


def downgrade() -> None:
    op.drop_table("tool_jobs")
