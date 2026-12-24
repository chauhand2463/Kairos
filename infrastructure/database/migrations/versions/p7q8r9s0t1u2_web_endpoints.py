"""Addresses found by the crawler (ADR 020).

Revision ID: p7q8r9s0t1u2
Revises: o6p7q8r9s0t1
Create date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "p7q8r9s0t1u2"
down_revision = "o6p7q8r9s0t1"
branch_labels = None
depends_on = None

_INDEXED = ("assessment_id", "asset_id", "tool_run_id")


def upgrade() -> None:
    op.create_table(
        "web_endpoints",
        sa.Column("endpoint_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("assessment_id", sa.String(128), nullable=False),
        sa.Column("asset_id", sa.String(128), nullable=False),
        sa.Column("tool_run_id", sa.String(128), nullable=False),
        sa.Column("line", sa.Integer(), nullable=False),
        sa.Column("origin", sa.String(2000), nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("path", sa.String(2000), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("linked_from", sa.String(2300), nullable=True),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("scope_status", sa.String(32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("endpoint_id", name=op.f("pk_web_endpoints")),
        sa.ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            name=op.f("fk_web_endpoints_assessment_id_assessments"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            name=op.f("fk_web_endpoints_asset_id_assets"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tool_run_id", "engagement_id"],
            ["tool_runs.tool_run_id", "tool_runs.engagement_id"],
            name=op.f("fk_web_endpoints_tool_run_id_tool_runs"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "last_seen_at >= first_seen_at", name=op.f("ck_web_endpoints_seen_order")
        ),
        sa.CheckConstraint(
            "status_code BETWEEN 100 AND 599", name=op.f("ck_web_endpoints_status_range")
        ),
    )
    for column in _INDEXED:
        op.create_index(op.f(f"ix_web_endpoints_{column}"), "web_endpoints", [column])


def downgrade() -> None:
    op.drop_table("web_endpoints")
