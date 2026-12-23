"""When a tool runner last asked for work (ADR 019).

Revision ID: o6p7q8r9s0t1
Revises: n5o6p7q8r9s0
Create date: 2026-12-23
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "o6p7q8r9s0t1"
down_revision = "n5o6p7q8r9s0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tool_runner_heartbeat",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_tool_runner_heartbeat_single_row")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tool_runner_heartbeat")),
    )


def downgrade() -> None:
    op.drop_table("tool_runner_heartbeat")
