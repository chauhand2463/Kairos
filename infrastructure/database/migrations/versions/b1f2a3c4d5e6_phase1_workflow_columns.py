"""phase 1 workflow controls and audit ordering

Revision ID: b1f2a3c4d5e6
Revises: e71d4ea53cc4
Create Date: 2026-11-29 13:10:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "b1f2a3c4d5e6"
down_revision: str | None = "e71d4ea53cc4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "assessments",
        sa.Column("paused", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column(
        "assessments",
        sa.Column("requests_used", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    op.add_column(
        "assessments",
        sa.Column("rules", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "assessments",
        sa.Column("preflight", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column("assessments", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "assessments", sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True)
    )

    # The audit hash chain needs a deterministic insertion order. Existing
    # deployments have no rows, but the UPDATE keeps the migration safe for a
    # database that already recorded events.
    op.add_column("audit_events", sa.Column("seq", sa.BigInteger(), nullable=True))
    op.execute(
        """
        UPDATE audit_events AS target
        SET seq = source.rn
        FROM (
            SELECT event_id,
                   row_number() OVER (ORDER BY timestamp, event_id) - 1 AS rn
            FROM audit_events
        ) AS source
        WHERE target.event_id = source.event_id
        """
    )
    op.alter_column("audit_events", "seq", nullable=False)
    op.create_unique_constraint("uq_audit_events_seq", "audit_events", ["seq"])


def downgrade() -> None:
    op.drop_constraint("uq_audit_events_seq", "audit_events", type_="unique")
    op.drop_column("audit_events", "seq")
    op.drop_column("assessments", "finished_at")
    op.drop_column("assessments", "started_at")
    op.drop_column("assessments", "preflight")
    op.drop_column("assessments", "rules")
    op.drop_column("assessments", "requests_used")
    op.drop_column("assessments", "paused")
