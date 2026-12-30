"""Record the pre-login session page and whether login replaced the session id.

Revision ID: u2v3w4x5y6z7
Revises: t1u2v3w4x5y6
Create date: 2026-12-30
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "u2v3w4x5y6z7"
down_revision = "t1u2v3w4x5y6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_profiles", sa.Column("session_init_path", sa.String(2000), nullable=True))
    # Nullable: null means the scan had no pre-login page to judge rotation.
    op.add_column("auth_sessions", sa.Column("session_rotated", sa.Boolean(), nullable=True))


def downgrade() -> None:
    op.drop_column("auth_sessions", "session_rotated")
    op.drop_column("auth_profiles", "session_init_path")
