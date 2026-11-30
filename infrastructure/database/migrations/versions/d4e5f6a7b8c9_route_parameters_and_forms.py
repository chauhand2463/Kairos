"""route parameters and discovered forms

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-11-30 10:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "d4e5f6a7b8c9"
down_revision: str | None = "c3d4e5f6a7b8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "route_parameters",
        sa.Column("parameter_id", sa.String(length=128), primary_key=True),
        sa.Column(
            "assessment_id",
            sa.String(length=128),
            sa.ForeignKey("assessments.assessment_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "route_id",
            sa.String(length=128),
            sa.ForeignKey("routes.route_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("location", sa.String(length=32), nullable=False),
        sa.Column("observed_type", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("owning_profile", sa.String(length=128), nullable=False),
        sa.Column("evidence_ref", sa.String(length=128), nullable=True),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "assessment_id",
            "route_id",
            "name",
            "location",
            "owning_profile",
            name="uq_route_parameters_identity",
        ),
        sa.CheckConstraint("length(name) > 0", name="route_parameter_name_nonempty"),
    )
    op.create_index(
        "ix_route_parameters_assessment_id", "route_parameters", ["assessment_id"]
    )
    op.create_index("ix_route_parameters_route_id", "route_parameters", ["route_id"])

    op.create_table(
        "forms",
        sa.Column("form_id", sa.String(length=128), primary_key=True),
        sa.Column(
            "assessment_id",
            sa.String(length=128),
            sa.ForeignKey("assessments.assessment_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "route_id",
            sa.String(length=128),
            sa.ForeignKey("routes.route_id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("action_url", sa.String(length=2000), nullable=False),
        sa.Column("path_template", sa.String(length=2000), nullable=False),
        sa.Column(
            "field_names",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("owning_profile", sa.String(length=128), nullable=False),
        sa.Column("evidence_ref", sa.String(length=128), nullable=True),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "assessment_id",
            "method",
            "action_url",
            "owning_profile",
            name="uq_forms_identity",
        ),
    )
    op.create_index("ix_forms_assessment_id", "forms", ["assessment_id"])
    op.create_index("ix_forms_route_id", "forms", ["route_id"])


def downgrade() -> None:
    op.drop_index("ix_forms_route_id", table_name="forms")
    op.drop_index("ix_forms_assessment_id", table_name="forms")
    op.drop_table("forms")
    op.drop_index("ix_route_parameters_route_id", table_name="route_parameters")
    op.drop_index("ix_route_parameters_assessment_id", table_name="route_parameters")
    op.drop_table("route_parameters")
