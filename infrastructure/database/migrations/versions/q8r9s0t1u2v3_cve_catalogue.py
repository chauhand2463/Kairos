"""CVEs of known products, with the versions they affect (ADR 021).

Revision ID: q8r9s0t1u2v3
Revises: p7q8r9s0t1u2
Create date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "q8r9s0t1u2v3"
down_revision = "p7q8r9s0t1u2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cve_records",
        sa.Column(
            "facts", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
    )
    op.create_table(
        "cve_products",
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("product", name=op.f("pk_cve_products")),
    )
    op.create_table(
        "cve_product_ranges",
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("cve_id", sa.String(64), nullable=False),
        sa.Column("ranges", postgresql.JSONB(), nullable=False),
        sa.Column("requires", postgresql.JSONB(), nullable=False),
        sa.PrimaryKeyConstraint("product", "cve_id", name=op.f("pk_cve_product_ranges")),
        sa.ForeignKeyConstraint(
            ["product"],
            ["cve_products.product"],
            name=op.f("fk_cve_product_ranges_product_cve_products"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["cve_id"],
            ["cve_records.cve_id"],
            name=op.f("fk_cve_product_ranges_cve_id_cve_records"),
            ondelete="CASCADE",
        ),
    )
    op.create_index(op.f("ix_cve_product_ranges_cve_id"), "cve_product_ranges", ["cve_id"])


def downgrade() -> None:
    op.drop_table("cve_product_ranges")
    op.drop_table("cve_products")
    op.drop_column("cve_records", "facts")
