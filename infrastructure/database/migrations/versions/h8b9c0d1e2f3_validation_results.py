"""Persisted validation results; append-only like audit and evidence.

A validation row is written once when the differential validator confirms a
finding. Replay and reports read these rows instead of reconstructing verdicts
from audit events; the audit reconstruction remains only as a legacy fallback.

Revision ID: h8b9c0d1e2f3
Revises: g7a8b9c0d1e2
Create date: 2026-12-20
"""

from __future__ import annotations

from alembic import op

revision = "h8b9c0d1e2f3"
down_revision = "g7a8b9c0d1e2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE validation_results (
            validation_id VARCHAR(128) PRIMARY KEY,
            assessment_id VARCHAR(128) NOT NULL
                REFERENCES assessments (assessment_id) ON DELETE CASCADE,
            candidate_id VARCHAR(128) NOT NULL,
            validator VARCHAR(200) NOT NULL,
            checks JSONB NOT NULL,
            markers_matched JSONB NOT NULL DEFAULT '[]'::jsonb,
            evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
            verdict VARCHAR(32) NOT NULL,
            reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )
    op.create_index(
        op.f("ix_validation_results_assessment_id"), "validation_results", ["assessment_id"]
    )
    op.create_index(
        op.f("ix_validation_results_candidate_id"), "validation_results", ["candidate_id"]
    )
    op.execute(
        """
        CREATE TRIGGER validation_results_append_only
        BEFORE UPDATE OR DELETE ON validation_results
        FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS validation_results_append_only ON validation_results")
    op.execute("DROP TABLE IF EXISTS validation_results")
