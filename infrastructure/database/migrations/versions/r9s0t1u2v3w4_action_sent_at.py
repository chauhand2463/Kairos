"""Remember when a state-changing action was sent (ADR 022).

Revision ID: r9s0t1u2v3w4
Revises: q8r9s0t1u2v3
Create date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "r9s0t1u2v3w4"
down_revision = "q8r9s0t1u2v3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("action_intents", sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True))
    # Nobody recorded whether an older form action had already left. Treat it as
    # sent: an inconclusive result is better than submitting the form again.
    op.execute("UPDATE action_intents SET sent_at = created_at WHERE risk_level = 'STATE_CHANGING'")


def downgrade() -> None:
    op.drop_column("action_intents", "sent_at")
