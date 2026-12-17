"""Report artifacts are immutable once generated.

Revision ID: g7a8b9c0d1e2
Revises: f6a7b8c9d0e1
Create date: 2026-12-17
"""

from __future__ import annotations

from alembic import op

revision = "g7a8b9c0d1e2"
down_revision = "f6a7b8c9d0e1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TRIGGER report_artifacts_append_only
        BEFORE UPDATE OR DELETE ON report_artifacts
        FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS report_artifacts_append_only ON report_artifacts")
    # The shared reject_append_only_mutation() function is left in place; it is
    # also used by the append-only audit and evidence triggers.
