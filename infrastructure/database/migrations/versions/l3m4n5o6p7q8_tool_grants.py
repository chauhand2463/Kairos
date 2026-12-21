"""Short-lived grants that let one tool run use the tool gateway (ADR 016).

Only the SHA-256 of a grant token is stored.

Revision ID: l3m4n5o6p7q8
Revises: k2l3m4n5o6p7
Create date: 2026-12-21
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "l3m4n5o6p7q8"
down_revision = "k2l3m4n5o6p7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tool_grants",
        sa.Column("grant_id", sa.String(128), nullable=False),
        sa.Column("token_sha256", sa.String(64), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("assessment_id", sa.String(128), nullable=False),
        sa.Column("task_id", sa.String(128), nullable=False),
        sa.Column("tool_id", sa.String(128), nullable=False),
        sa.Column("capability", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("grant_id", name="pk_tool_grants"),
        sa.UniqueConstraint("token_sha256", name="uq_tool_grants_token_sha256"),
        sa.ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            name="fk_tool_grants_assessment_id_assessments",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"], ["tasks.task_id"], name="fk_tool_grants_task_id_tasks", ondelete="CASCADE"
        ),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_tool_grants_time_order")),
    )
    op.create_index("ix_tool_grants_assessment_id", "tool_grants", ["assessment_id"])
    op.create_index("ix_tool_grants_task_id", "tool_grants", ["task_id"])


def downgrade() -> None:
    op.drop_table("tool_grants")
