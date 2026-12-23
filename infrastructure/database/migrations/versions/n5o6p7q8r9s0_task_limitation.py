"""Tasks can say what they leave unknown (ADR 019).

Revision ID: n5o6p7q8r9s0
Revises: m4n5o6p7q8r9
Create date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "n5o6p7q8r9s0"
down_revision = "m4n5o6p7q8r9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tasks", sa.Column("limitation", sa.String(1000), nullable=True))


def downgrade() -> None:
    op.drop_column("tasks", "limitation")
