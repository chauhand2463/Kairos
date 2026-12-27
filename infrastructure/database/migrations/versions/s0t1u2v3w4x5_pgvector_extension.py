"""Enable the pgvector extension (ADR 004).

Revision ID: s0t1u2v3w4x5
Revises: r9s0t1u2v3w4
Create date: 2026-12-27
"""

from __future__ import annotations

from alembic import op

revision = "s0t1u2v3w4x5"
down_revision = "r9s0t1u2v3w4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")


def downgrade() -> None:
    # Extensions are database-scoped, while integration tests migrate isolated
    # schemas in the same database. Only drop the extension this schema owns.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1
                FROM pg_extension e
                JOIN pg_namespace n ON n.oid = e.extnamespace
                WHERE e.extname = 'vector'
                  AND n.nspname = current_schema()
            ) THEN
                DROP EXTENSION vector;
            END IF;
        END
        $$
        """
    )
