"""Persistent proxy exchange log (Burp Suite-style HTTP history).

Every request/response that passes through the egress proxy is recorded here so
operators can inspect traffic history across worker restarts. Bodies are stored
base64-encoded to safely carry arbitrary binary content.

Revision ID: i9j0k1l2m3n4
Revises: h8b9c0d1e2f3
Create date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "i9j0k1l2m3n4"
down_revision = "h8b9c0d1e2f3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "proxy_exchanges",
        sa.Column("exchange_id", sa.String(length=128), nullable=False),
        sa.Column(
            "assessment_id",
            sa.String(length=128),
            sa.ForeignKey("assessments.assessment_id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("action_id", sa.String(length=128), nullable=True, index=True),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("url", sa.String(length=2000), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("response_time_ms", sa.Integer(), nullable=True),
        sa.Column(
            "request_headers",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("request_body_b64", sa.Text(), nullable=True),
        sa.Column(
            "response_headers",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("response_body_b64", sa.Text(), nullable=True),
        sa.Column(
            "resolved_ips",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            index=True,
        ),
        sa.PrimaryKeyConstraint("exchange_id", name=op.f("pk_proxy_exchanges")),
    )
    op.create_index(
        op.f("ix_proxy_exchanges_assessment_created"),
        "proxy_exchanges",
        ["assessment_id", "created_at"],
    )
    op.create_index(op.f("ix_proxy_exchanges_method"), "proxy_exchanges", ["method"])
    op.create_index(op.f("ix_proxy_exchanges_status"), "proxy_exchanges", ["status_code"])
    op.create_index(op.f("ix_proxy_exchanges_decision"), "proxy_exchanges", ["decision"])

    op.execute(
        """
        CREATE TRIGGER proxy_exchanges_append_only
        BEFORE UPDATE OR DELETE ON proxy_exchanges
        FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS proxy_exchanges_append_only ON proxy_exchanges")
    op.drop_index(op.f("ix_proxy_exchanges_decision"), table_name="proxy_exchanges")
    op.drop_index(op.f("ix_proxy_exchanges_status"), table_name="proxy_exchanges")
    op.drop_index(op.f("ix_proxy_exchanges_method"), table_name="proxy_exchanges")
    op.drop_index(op.f("ix_proxy_exchanges_assessment_created"), table_name="proxy_exchanges")
    op.drop_table("proxy_exchanges")
