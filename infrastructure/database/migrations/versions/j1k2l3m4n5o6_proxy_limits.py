"""Cross-process proxy rate and concurrency counters.

Revision ID: j1k2l3m4n5o6
Revises: i9j0k1l2m3n4
Create date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "j1k2l3m4n5o6"
down_revision = "i9j0k1l2m3n4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "proxy_rate_tokens",
        sa.Column("bucket_key", sa.String(length=300), primary_key=True),
        sa.Column("tokens", sa.Float(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_table(
        "proxy_concurrency",
        sa.Column("assessment_id", sa.String(length=128), primary_key=True),
        sa.Column("active", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    op.create_table(
        "proxy_global_concurrency",
        sa.Column("slot", sa.String(length=32), primary_key=True),
        sa.Column("active", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    op.execute("INSERT INTO proxy_global_concurrency (slot, active) VALUES ('global', 0)")


def downgrade() -> None:
    op.drop_table("proxy_global_concurrency")
    op.drop_table("proxy_concurrency")
    op.drop_table("proxy_rate_tokens")
