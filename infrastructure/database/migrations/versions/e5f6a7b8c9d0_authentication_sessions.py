"""recipe-driven authentication sessions and secret-referenced intents

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-11-30 13:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "e5f6a7b8c9d0"
down_revision: str | None = "d4e5f6a7b8c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = postgresql.JSONB(astext_type=sa.Text())


def upgrade() -> None:
    op.add_column(
        "auth_profiles",
        sa.Column("login_method", sa.String(length=16), nullable=False, server_default="POST"),
    )
    op.add_column("auth_profiles", sa.Column("username_field", sa.String(length=200)))
    op.add_column("auth_profiles", sa.Column("password_field", sa.String(length=200)))
    op.add_column(
        "auth_profiles",
        sa.Column(
            "success_statuses",
            _JSONB,
            nullable=False,
            server_default=sa.text("'[200]'::jsonb"),
        ),
    )
    op.add_column(
        "auth_profiles",
        sa.Column(
            "session_token_source",
            sa.String(length=32),
            nullable=False,
            server_default="NONE",
        ),
    )
    op.add_column("auth_profiles", sa.Column("session_token_name", sa.String(length=200)))
    op.add_column("auth_profiles", sa.Column("session_header", sa.String(length=100)))
    op.add_column("auth_profiles", sa.Column("session_header_template", sa.String(length=500)))
    op.add_column("auth_profiles", sa.Column("session_secret_ref", sa.String(length=500)))
    op.add_column(
        "auth_profiles",
        sa.Column("probe_method", sa.String(length=16), nullable=False, server_default="GET"),
    )
    op.add_column(
        "auth_profiles",
        sa.Column(
            "probe_expected_statuses",
            _JSONB,
            nullable=False,
            server_default=sa.text("'[200]'::jsonb"),
        ),
    )
    op.add_column("auth_profiles", sa.Column("identity_json_path", sa.String(length=500)))
    op.add_column("auth_profiles", sa.Column("identity_secret_ref", sa.String(length=500)))

    for column in ("body_secret_refs", "header_secret_refs", "header_templates"):
        op.add_column(
            "action_intents",
            sa.Column(
                column,
                _JSONB,
                nullable=False,
                server_default=sa.text("'{}'::jsonb"),
            ),
        )

    op.create_table(
        "auth_sessions",
        sa.Column("session_id", sa.String(length=128), primary_key=True),
        sa.Column(
            "assessment_id",
            sa.String(length=128),
            sa.ForeignKey("assessments.assessment_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "profile_id",
            sa.String(length=128),
            sa.ForeignKey("auth_profiles.profile_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("session_secret_ref", sa.String(length=500), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("probe_status", sa.Integer(), nullable=True),
        sa.Column(
            "evidence_refs",
            _JSONB,
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("assessment_id", "profile_id", name="uq_auth_sessions_identity"),
    )
    op.create_index("ix_auth_sessions_assessment_id", "auth_sessions", ["assessment_id"])
    op.create_index("ix_auth_sessions_profile_id", "auth_sessions", ["profile_id"])
    op.create_index("ix_auth_sessions_status", "auth_sessions", ["status"])


def downgrade() -> None:
    op.drop_index("ix_auth_sessions_status", table_name="auth_sessions")
    op.drop_index("ix_auth_sessions_profile_id", table_name="auth_sessions")
    op.drop_index("ix_auth_sessions_assessment_id", table_name="auth_sessions")
    op.drop_table("auth_sessions")

    for column in ("header_templates", "header_secret_refs", "body_secret_refs"):
        op.drop_column("action_intents", column)

    for column in (
        "identity_secret_ref",
        "identity_json_path",
        "probe_expected_statuses",
        "probe_method",
        "session_secret_ref",
        "session_header_template",
        "session_header",
        "session_token_name",
        "session_token_source",
        "success_statuses",
        "password_field",
        "username_field",
        "login_method",
    ):
        op.drop_column("auth_profiles", column)
