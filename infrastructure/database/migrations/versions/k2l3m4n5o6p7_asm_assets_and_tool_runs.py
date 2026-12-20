"""Attack-surface mapping: engagement-scoped assets, tool runs, observations.

``assets`` was assessment-scoped and never written by any code. It becomes the
engagement-scoped identity table of ADR 015. Composite foreign keys carry
``engagement_id`` so no row can point into another engagement.

Revision ID: k2l3m4n5o6p7
Revises: j1k2l3m4n5o6
Create date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "k2l3m4n5o6p7"
down_revision = "j1k2l3m4n5o6"
branch_labels = None
depends_on = None

_APPEND_ONLY = ("tool_runs", "asset_observations", "asset_relationship_observations")


def _refuse_if_rows_exist(table: str, reason: str) -> None:
    # Runs in the database so that offline (--sql) migrations keep the guard.
    op.execute(
        f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {table}) THEN
                RAISE EXCEPTION '{table} is not empty: {reason}';
            END IF;
        END $$
        """  # noqa: S608 - table and reason are literals in this file
    )


def _timestamp(name: str, *, nullable: bool = False) -> sa.Column[sa.DateTime]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    _refuse_if_rows_exist("assets", "old rows have no derived asset id")
    op.create_unique_constraint(
        "uq_assessments_assessment_id", "assessments", ["assessment_id", "engagement_id"]
    )

    op.drop_constraint("uq_assets_assessment_id", "assets", type_="unique")
    op.drop_constraint("fk_assets_assessment_id_assessments", "assets", type_="foreignkey")
    op.drop_index("ix_assets_assessment_id", table_name="assets")
    op.drop_column("assets", "assessment_id")
    op.drop_column("assets", "evidence_ref")
    op.alter_column("assets", "value", new_column_name="canonical_key")
    op.alter_column("assets", "first_seen_at", server_default=None)
    op.add_column("assets", sa.Column("engagement_id", sa.String(128), nullable=False))
    op.add_column("assets", sa.Column("state", sa.String(32), nullable=False))
    op.add_column("assets", sa.Column("scope_status", sa.String(32), nullable=False))
    op.add_column("assets", _timestamp("last_seen_at"))
    op.add_column("assets", _timestamp("state_observed_at", nullable=True))
    op.add_column("assets", _timestamp("scope_checked_at", nullable=True))
    op.create_unique_constraint("uq_assets_engagement_id", "assets", ["engagement_id", "asset_id"])
    op.create_check_constraint(
        op.f("ck_assets_seen_order"), "assets", "last_seen_at >= first_seen_at"
    )

    op.create_table(
        "tool_runs",
        sa.Column("tool_run_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("assessment_id", sa.String(128), nullable=False),
        sa.Column("task_id", sa.String(128), nullable=False),
        sa.Column("policy_decision_id", sa.String(128), nullable=False),
        sa.Column("tool_id", sa.Text(), nullable=False),
        sa.Column("tool_version", sa.Text(), nullable=False),
        sa.Column("image_digest", sa.String(71), nullable=False),
        sa.Column("options", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        _timestamp("started_at"),
        _timestamp("finished_at"),
        sa.Column("exit_code", sa.BigInteger(), nullable=True),
        sa.Column("output_ref", sa.Text(), nullable=True),
        sa.Column("output_sha256", sa.String(64), nullable=True),
        sa.Column("records_parsed", sa.BigInteger(), nullable=False),
        sa.Column("records_rejected", sa.BigInteger(), nullable=False),
        sa.Column("output_truncated", sa.Boolean(), nullable=False),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.Column("limitation", sa.String(1000), nullable=True),
        sa.PrimaryKeyConstraint("tool_run_id", name="pk_tool_runs"),
        sa.UniqueConstraint("engagement_id", "tool_run_id", name="uq_tool_runs_engagement_id"),
        sa.ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            name="fk_tool_runs_assessment_id_assessments",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"], ["tasks.task_id"], name="fk_tool_runs_task_id_tasks", ondelete="RESTRICT"
        ),
        sa.CheckConstraint("finished_at >= started_at", name=op.f("ck_tool_runs_time_order")),
        sa.CheckConstraint(
            "(output_ref IS NULL) = (output_sha256 IS NULL)",
            name=op.f("ck_tool_runs_output_is_hashed"),
        ),
        sa.CheckConstraint(
            "status <> 'SUCCEEDED' OR (exit_code IS NOT NULL AND exit_code = 0 "
            "AND output_ref IS NOT NULL AND NOT output_truncated AND records_rejected = 0)",
            name=op.f("ck_tool_runs_success_is_complete"),
        ),
        sa.CheckConstraint(
            "status = 'SUCCEEDED' OR limitation IS NOT NULL",
            name=op.f("ck_tool_runs_incomplete_is_explained"),
        ),
    )
    op.create_index("ix_tool_runs_assessment_id", "tool_runs", ["assessment_id"])
    op.create_index("ix_tool_runs_task_id", "tool_runs", ["task_id"])

    op.create_table(
        "asset_observations",
        sa.Column("observation_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("asset_id", sa.String(128), nullable=False),
        sa.Column("tool_run_id", sa.String(128), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        _timestamp("observed_at"),
        sa.Column("raw_value", sa.String(2000), nullable=False),
        sa.Column("attributes", postgresql.JSONB(), nullable=False),
        sa.Column("confidence", sa.Double(), nullable=False),
        sa.PrimaryKeyConstraint("observation_id", name="pk_asset_observations"),
        sa.UniqueConstraint(
            "engagement_id", "observation_id", name="uq_asset_observations_engagement_id"
        ),
        sa.ForeignKeyConstraint(
            ["asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            name="fk_asset_observations_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tool_run_id", "engagement_id"],
            ["tool_runs.tool_run_id", "tool_runs.engagement_id"],
            name="fk_asset_observations_tool_run_id_tool_runs",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "confidence BETWEEN 0 AND 1", name=op.f("ck_asset_observations_confidence_range")
        ),
    )
    op.create_index(
        "ix_asset_observations_history", "asset_observations", ["asset_id", "observed_at"]
    )
    op.create_index("ix_asset_observations_tool_run_id", "asset_observations", ["tool_run_id"])

    op.create_table(
        "asset_relationships",
        sa.Column("relationship_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("type", sa.String(32), nullable=False),
        sa.Column("from_asset_id", sa.String(128), nullable=False),
        sa.Column("to_asset_id", sa.String(128), nullable=False),
        sa.Column("basis", sa.String(32), nullable=False),
        sa.Column("confidence", sa.Double(), nullable=False),
        _timestamp("first_seen_at"),
        _timestamp("last_seen_at"),
        sa.PrimaryKeyConstraint("relationship_id", name="pk_asset_relationships"),
        sa.UniqueConstraint(
            "engagement_id", "relationship_id", name="uq_asset_relationships_engagement_id"
        ),
        sa.ForeignKeyConstraint(
            ["from_asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            name="fk_asset_relationships_from_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["to_asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            name="fk_asset_relationships_to_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "from_asset_id <> to_asset_id", name=op.f("ck_asset_relationships_distinct_assets")
        ),
        sa.CheckConstraint(
            "confidence BETWEEN 0 AND 1", name=op.f("ck_asset_relationships_confidence_range")
        ),
        sa.CheckConstraint(
            "last_seen_at >= first_seen_at", name=op.f("ck_asset_relationships_seen_order")
        ),
    )
    op.create_index(
        "ix_asset_relationships_from_asset_id", "asset_relationships", ["from_asset_id"]
    )
    op.create_index("ix_asset_relationships_to_asset_id", "asset_relationships", ["to_asset_id"])

    op.create_table(
        "asset_relationship_observations",
        sa.Column("relationship_id", sa.String(128), nullable=False),
        sa.Column("observation_id", sa.String(128), nullable=False),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.PrimaryKeyConstraint(
            "relationship_id", "observation_id", name="pk_asset_relationship_observations"
        ),
        sa.ForeignKeyConstraint(
            ["relationship_id", "engagement_id"],
            ["asset_relationships.relationship_id", "asset_relationships.engagement_id"],
            name="fk_asset_relationship_observations_relationship",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["observation_id", "engagement_id"],
            ["asset_observations.observation_id", "asset_observations.engagement_id"],
            name="fk_asset_relationship_observations_observation",
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_asset_relationship_observations_observation_id",
        "asset_relationship_observations",
        ["observation_id"],
    )

    for table in _APPEND_ONLY:
        op.execute(
            f"""
            CREATE TRIGGER {table}_append_only
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation()
            """
        )


def downgrade() -> None:
    # The old table ties an asset to one assessment; an engagement can have many.
    _refuse_if_rows_exist("assets", "the old schema cannot represent these rows")
    _refuse_if_rows_exist("tool_runs", "the old schema cannot represent these rows")
    op.drop_table("asset_relationship_observations")
    op.drop_table("asset_relationships")
    op.drop_table("asset_observations")
    op.drop_table("tool_runs")

    op.drop_constraint(op.f("ck_assets_seen_order"), "assets", type_="check")
    op.drop_constraint("uq_assets_engagement_id", "assets", type_="unique")
    for column in (
        "scope_checked_at",
        "state_observed_at",
        "last_seen_at",
        "scope_status",
        "state",
        "engagement_id",
    ):
        op.drop_column("assets", column)
    op.alter_column("assets", "first_seen_at", server_default=sa.text("now()"))
    op.alter_column("assets", "canonical_key", new_column_name="value")
    op.add_column("assets", sa.Column("evidence_ref", sa.String(128), nullable=True))
    op.add_column("assets", sa.Column("assessment_id", sa.String(128), nullable=False))
    op.create_index("ix_assets_assessment_id", "assets", ["assessment_id"])
    op.create_foreign_key(
        "fk_assets_assessment_id_assessments",
        "assets",
        "assessments",
        ["assessment_id"],
        ["assessment_id"],
        ondelete="CASCADE",
    )
    op.create_unique_constraint(
        "uq_assets_assessment_id", "assets", ["assessment_id", "kind", "value"]
    )
    op.drop_constraint("uq_assessments_assessment_id", "assessments", type_="unique")
