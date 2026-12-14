"""assessment-scoped auth profile identities

Profile ids such as ``user_a`` are labels inside one engagement. The previous
global primary key made a second assessment for the same application fail with
a duplicate-key error. The key is now ``(assessment_id, profile_id)`` and the
session foreign key carries both columns.

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-13 12:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "f6a7b8c9d0e1"
down_revision: str | None = "e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(
        "fk_auth_sessions_profile_id_auth_profiles", "auth_sessions", type_="foreignkey"
    )
    op.drop_constraint("pk_auth_profiles", "auth_profiles", type_="primary")
    op.create_primary_key("pk_auth_profiles", "auth_profiles", ["assessment_id", "profile_id"])
    op.create_foreign_key(
        "fk_auth_sessions_assessment_id_auth_profiles",
        "auth_sessions",
        "auth_profiles",
        ["assessment_id", "profile_id"],
        ["assessment_id", "profile_id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    # Fails if two assessments already reuse the same profile id, because the
    # old schema cannot represent that data without loss.
    op.drop_constraint(
        "fk_auth_sessions_assessment_id_auth_profiles", "auth_sessions", type_="foreignkey"
    )
    op.drop_constraint("pk_auth_profiles", "auth_profiles", type_="primary")
    op.create_primary_key("pk_auth_profiles", "auth_profiles", ["profile_id"])
    op.create_foreign_key(
        "fk_auth_sessions_profile_id_auth_profiles",
        "auth_sessions",
        "auth_profiles",
        ["profile_id"],
        ["profile_id"],
        ondelete="CASCADE",
    )
