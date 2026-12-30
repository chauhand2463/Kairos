"""Schema v1: the blueprint's 20 tables plus outbox and discovered objects.

Identifiers are opaque strings, timestamps are timezone-aware, flexible
versioned payloads are JSONB. Append-only enforcement lives in the
migration's triggers, not in application convention.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Double,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from aihacker_database.base import Base


class Assessment(Base):
    __tablename__ = "assessments"
    # Lets child rows prove that their engagement is this assessment's.
    __table_args__ = (UniqueConstraint("assessment_id", "engagement_id"),)

    assessment_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    terminal_reason: Mapped[str | None] = mapped_column(String(500))
    paused: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    requests_used: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    rules: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    preflight: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ScopeEntry(Base):
    __tablename__ = "scope_entries"
    __table_args__ = (UniqueConstraint("assessment_id", "origin", "path"),)

    scope_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    origin: Mapped[str] = mapped_column(String(500), nullable=False)
    path: Mapped[str] = mapped_column(String(2000), nullable=False, default="/")
    methods: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    excluded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes: Mapped[str | None] = mapped_column(String(500))


class AuthProfile(Base):
    __tablename__ = "auth_profiles"

    # Profile ids are operator labels scoped to one engagement; two
    # assessments may legitimately both define "user_a".
    profile_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    role: Mapped[str] = mapped_column(String(100), nullable=False)
    login_type: Mapped[str] = mapped_column(String(32), nullable=False)
    username_secret_ref: Mapped[str | None] = mapped_column(String(500))
    password_secret_ref: Mapped[str | None] = mapped_column(String(500))
    login_url: Mapped[str | None] = mapped_column(String(2000))
    session_probe_path: Mapped[str | None] = mapped_column(String(2000))
    session_init_path: Mapped[str | None] = mapped_column(String(2000))
    login_method: Mapped[str] = mapped_column(String(16), nullable=False, default="POST")
    username_field: Mapped[str | None] = mapped_column(String(200))
    password_field: Mapped[str | None] = mapped_column(String(200))
    success_statuses: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[200]'::jsonb")
    )
    session_token_source: Mapped[str] = mapped_column(String(32), nullable=False, default="NONE")
    session_token_name: Mapped[str | None] = mapped_column(String(200))
    session_header: Mapped[str | None] = mapped_column(String(100))
    session_header_template: Mapped[str | None] = mapped_column(String(500))
    session_secret_ref: Mapped[str | None] = mapped_column(String(500))
    probe_method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    probe_expected_statuses: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[200]'::jsonb")
    )
    identity_json_path: Mapped[str | None] = mapped_column(String(500))
    identity_secret_ref: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    __table_args__ = (
        UniqueConstraint("assessment_id", "profile_id"),
        ForeignKeyConstraint(
            ["assessment_id", "profile_id"],
            ["auth_profiles.assessment_id", "auth_profiles.profile_id"],
            ondelete="CASCADE",
        ),
    )

    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    session_secret_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    probe_status: Mapped[int | None] = mapped_column(Integer)
    session_rotated: Mapped[bool | None] = mapped_column(Boolean)
    evidence_refs: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    error_code: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Asset(Base):
    """Engagement-scoped identity; its history lives in ``asset_observations``."""

    __tablename__ = "assets"
    __table_args__ = (
        # Target of the composite foreign keys that keep engagements apart.
        UniqueConstraint("engagement_id", "asset_id"),
        CheckConstraint("last_seen_at >= first_seen_at", name="seen_order"),
    )

    # Derived from engagement, kind and canonical key, so it is also the
    # uniqueness guarantee for that triple.
    asset_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    canonical_key: Mapped[str] = mapped_column(String(2000), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    scope_status: Mapped[str] = mapped_column(String(32), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # When state and scope were last actually reported; NULL means never.
    state_observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scope_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ToolRun(Base):
    """Terminal record of one tool run; append-only via the migration trigger."""

    __tablename__ = "tool_runs"
    __table_args__ = (
        UniqueConstraint("engagement_id", "tool_run_id"),
        ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("finished_at >= started_at", name="time_order"),
        CheckConstraint("(output_ref IS NULL) = (output_sha256 IS NULL)", name="output_is_hashed"),
        CheckConstraint(
            "status <> 'SUCCEEDED' OR (exit_code IS NOT NULL AND exit_code = 0 "
            "AND output_ref IS NOT NULL AND NOT output_truncated AND records_rejected = 0)",
            name="success_is_complete",
        ),
        CheckConstraint(
            "status = 'SUCCEEDED' OR limitation IS NOT NULL", name="incomplete_is_explained"
        ),
    )

    tool_run_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    # Policy decisions live in the audit chain, not in a table of their own.
    policy_decision_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool_version: Mapped[str] = mapped_column(Text, nullable=False)
    image_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Windows-style exit codes exceed a signed 32-bit integer.
    exit_code: Mapped[int | None] = mapped_column(BigInteger)
    output_ref: Mapped[str | None] = mapped_column(Text)
    output_sha256: Mapped[str | None] = mapped_column(String(64))
    records_parsed: Mapped[int] = mapped_column(BigInteger, nullable=False)
    records_rejected: Mapped[int] = mapped_column(BigInteger, nullable=False)
    output_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    limitation: Mapped[str | None] = mapped_column(String(1000))


class ToolGrant(Base):
    """Permission for one tool run to use the gateway. Holds no token value."""

    __tablename__ = "tool_grants"
    __table_args__ = (
        ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("expires_at > created_at", name="time_order"),
    )

    grant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    token_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    tool_id: Mapped[str] = mapped_column(String(128), nullable=False)
    capability: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ToolJob(Base):
    """One requested tool run. Its terminal record is the ``ToolRun`` of the same id."""

    __tablename__ = "tool_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("status IN ('QUEUED', 'CLAIMED', 'FINISHED')", name="known_status"),
        CheckConstraint(
            "status <> 'CLAIMED' OR (grant_id IS NOT NULL AND claimed_at IS NOT NULL "
            "AND deadline_at IS NOT NULL AND policy_decision_id IS NOT NULL)",
            name="claim_is_granted",
        ),
        Index("ix_tool_jobs_queue", "status", "created_at"),
    )

    tool_run_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The ``ToolJob`` contract, exactly as the runner receives it.
    job: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    grant_id: Mapped[str | None] = mapped_column(
        ForeignKey("tool_grants.grant_id", ondelete="CASCADE"), unique=True
    )
    policy_decision_id: Mapped[str | None] = mapped_column(String(128))


class ToolRunnerHeartbeat(Base):
    """When any tool runner last asked for work. One row, overwritten."""

    __tablename__ = "tool_runner_heartbeat"
    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AssetObservation(Base):
    """One report about one asset; append-only via the migration trigger."""

    __tablename__ = "asset_observations"
    __table_args__ = (
        UniqueConstraint("engagement_id", "observation_id"),
        ForeignKeyConstraint(
            ["asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tool_run_id", "engagement_id"],
            ["tool_runs.tool_run_id", "tool_runs.engagement_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence_range"),
        Index("ix_asset_observations_history", "asset_id", "observed_at"),
    )

    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_run_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    raw_value: Mapped[str] = mapped_column(String(2000), nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    confidence: Mapped[float] = mapped_column(Double, nullable=False)


class WebEndpoint(Base):
    """An address a crawler found. Kept apart from ``routes``, which the scan tests."""

    __tablename__ = "web_endpoints"
    __table_args__ = (
        ForeignKeyConstraint(
            ["assessment_id", "engagement_id"],
            ["assessments.assessment_id", "assessments.engagement_id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tool_run_id", "engagement_id"],
            ["tool_runs.tool_run_id", "tool_runs.engagement_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("last_seen_at >= first_seen_at", name="seen_order"),
        CheckConstraint("status_code BETWEEN 100 AND 599", name="status_range"),
    )

    # Derived from assessment, origin, method and path, so it is also the
    # uniqueness guarantee for them.
    endpoint_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    tool_run_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    line: Mapped[int] = mapped_column(Integer, nullable=False)
    origin: Mapped[str] = mapped_column(String(2000), nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    path: Mapped[str] = mapped_column(String(2000), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    linked_from: Mapped[str | None] = mapped_column(String(2300))
    # Names only, never values.
    parameters: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    scope_status: Mapped[str] = mapped_column(String(32), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AssetRelationship(Base):
    __tablename__ = "asset_relationships"
    __table_args__ = (
        UniqueConstraint("engagement_id", "relationship_id"),
        ForeignKeyConstraint(
            ["from_asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["to_asset_id", "engagement_id"],
            ["assets.asset_id", "assets.engagement_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("from_asset_id <> to_asset_id", name="distinct_assets"),
        CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence_range"),
        CheckConstraint("last_seen_at >= first_seen_at", name="seen_order"),
    )

    relationship_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    from_asset_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    to_asset_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    basis: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[float] = mapped_column(Double, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AssetRelationshipObservation(Base):
    """Which observations support a relationship; append-only via trigger."""

    __tablename__ = "asset_relationship_observations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["relationship_id", "engagement_id"],
            ["asset_relationships.relationship_id", "asset_relationships.engagement_id"],
            name="fk_asset_relationship_observations_relationship",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["observation_id", "engagement_id"],
            ["asset_observations.observation_id", "asset_observations.engagement_id"],
            name="fk_asset_relationship_observations_observation",
            ondelete="RESTRICT",
        ),
    )

    relationship_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True, index=True)
    engagement_id: Mapped[str] = mapped_column(String(128), nullable=False)


class Route(Base):
    __tablename__ = "routes"
    __table_args__ = (UniqueConstraint("assessment_id", "method", "path_template"),)

    route_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("assets.asset_id", ondelete="SET NULL"), index=True
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    path_template: Mapped[str] = mapped_column(String(2000), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    observed_url: Mapped[str] = mapped_column(
        String(2000), nullable=False, server_default=text("''")
    )
    evidence_ref: Mapped[str | None] = mapped_column(String(128))


class RouteParameter(Base):
    __tablename__ = "route_parameters"
    __table_args__ = (
        UniqueConstraint("assessment_id", "route_id", "name", "location", "owning_profile"),
        CheckConstraint("length(name) > 0", name="route_parameter_name_nonempty"),
    )

    parameter_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    route_id: Mapped[str] = mapped_column(
        ForeignKey("routes.route_id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    location: Mapped[str] = mapped_column(String(32), nullable=False)
    observed_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    owning_profile: Mapped[str] = mapped_column(String(128), nullable=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(128))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DiscoveredForm(Base):
    __tablename__ = "forms"
    __table_args__ = (UniqueConstraint("assessment_id", "method", "action_url", "owning_profile"),)

    form_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    route_id: Mapped[str | None] = mapped_column(
        ForeignKey("routes.route_id", ondelete="SET NULL"), index=True
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    action_url: Mapped[str] = mapped_column(String(2000), nullable=False)
    path_template: Mapped[str] = mapped_column(String(2000), nullable=False)
    field_names: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    owning_profile: Mapped[str] = mapped_column(String(128), nullable=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(128))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Task(Base):
    __tablename__ = "tasks"

    task_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    objective: Mapped[str] = mapped_column(Text, nullable=False)
    skill_ref: Mapped[str | None] = mapped_column(String(300))
    auth_profile_id: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    dependencies: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    max_iterations: Mapped[int] = mapped_column(Integer, nullable=False, default=8)
    max_runtime_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    expected_evidence: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    limitation: Mapped[str | None] = mapped_column(String(1000))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AgentRun(Base):
    __tablename__ = "agent_runs"

    run_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_role: Mapped[str] = mapped_column(String(32), nullable=False)
    model_profile: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(64))
    run_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict
    )


class ActionIntent(Base):
    __tablename__ = "action_intents"

    action_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)
    origin: Mapped[str] = mapped_column(String(500), nullable=False)
    path: Mapped[str] = mapped_column(String(2000), nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    auth_profile: Mapped[str] = mapped_column(String(128), nullable=False)
    skill_ref: Mapped[str | None] = mapped_column(String(300))
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    expected_evidence: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    scope_reference: Mapped[str | None] = mapped_column(String(128))
    body_secret_refs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    header_secret_refs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    header_templates: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # When the proxy was allowed to send a state-changing action. Set once, before
    # sending, so a retry can never submit the same form twice (ADR 022).
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Execution(Base):
    __tablename__ = "executions"

    execution_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    action_id: Mapped[str] = mapped_column(
        ForeignKey("action_intents.action_id", ondelete="CASCADE"), nullable=False, index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer)
    request_ref: Mapped[str | None] = mapped_column(String(500))
    response_ref: Mapped[str | None] = mapped_column(String(500))
    evidence_refs: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    worker_id: Mapped[str] = mapped_column(String(128), nullable=False)
    execution_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict
    )


class Skill(Base):
    __tablename__ = "skills"

    skill_id: Mapped[str] = mapped_column(String(150), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    current_version: Mapped[str | None] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SkillVersion(Base):
    __tablename__ = "skill_versions"

    skill_id: Mapped[str] = mapped_column(
        ForeignKey("skills.skill_id", ondelete="CASCADE"), primary_key=True
    )
    version: Mapped[str] = mapped_column(String(50), primary_key=True)
    manifest: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    verification_level: Mapped[str] = mapped_column(String(32), nullable=False)
    signature: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SkillSource(Base):
    __tablename__ = "skill_sources"

    source_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    skill_id: Mapped[str] = mapped_column(
        ForeignKey("skills.skill_id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[str | None] = mapped_column(String(50))
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    uri: Mapped[str] = mapped_column(String(2000), nullable=False)
    license_spdx: Mapped[str] = mapped_column(String(100), nullable=False)
    trust_tier: Mapped[int] = mapped_column(Integer, nullable=False)
    retrieved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    claim_ids: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    __table_args__ = (CheckConstraint("trust_tier BETWEEN 1 AND 5", name="trust_tier_range"),)


class CveRecord(Base):
    __tablename__ = "cve_records"

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(200))
    product: Mapped[str | None] = mapped_column(String(200))
    affected_versions: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    fixed_versions: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    root_cause: Mapped[str | None] = mapped_column(Text)
    preconditions: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    references: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    verification: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Everything a public list says about the CVE itself (``CveFacts``, ADR 021).
    # Empty for a record that did not come from one.
    facts: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class CveProduct(Base):
    """A product whose CVEs were downloaded, and when."""

    __tablename__ = "cve_products"

    product: Mapped[str] = mapped_column(String(200), primary_key=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CveProductRange(Base):
    """The versions of one product that one CVE affects."""

    __tablename__ = "cve_product_ranges"

    product: Mapped[str] = mapped_column(
        ForeignKey("cve_products.product", ondelete="CASCADE"), primary_key=True
    )
    cve_id: Mapped[str] = mapped_column(
        ForeignKey("cve_records.cve_id", ondelete="CASCADE"), primary_key=True, index=True
    )
    ranges: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    requires: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)


class EvidenceRecord(Base):
    __tablename__ = "evidence"

    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column("type", String(50), nullable=False)
    target: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    context: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    artifacts: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    integrity: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    redacted_ref: Mapped[str | None] = mapped_column(String(500))


class HypothesisRecord(Base):
    __tablename__ = "hypotheses"

    hypothesis_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_refs: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    skill_ref: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    classification: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    severity: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    confidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    affected: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    proof: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    remediation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ValidationResultRecord(Base):
    """Persisted validator verdicts; append-only via the migration trigger."""

    __tablename__ = "validation_results"

    validation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    candidate_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    validator: Mapped[str] = mapped_column(String(200), nullable=False)
    checks: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    markers_matched: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    evidence_refs: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    reasons: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"

    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.finding_id", ondelete="CASCADE"), primary_key=True
    )
    evidence_id: Mapped[str] = mapped_column(
        ForeignKey("evidence.evidence_id", ondelete="CASCADE"), primary_key=True
    )
    relationship: Mapped[str] = mapped_column(String(50), nullable=False, default="supports")


class ModelCall(Base):
    __tablename__ = "model_calls"

    call_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(
        ForeignKey("tasks.task_id", ondelete="CASCADE"), nullable=False, index=True
    )
    request_id: Mapped[str] = mapped_column(String(128), nullable=False)
    response_id: Mapped[str | None] = mapped_column(String(128))
    agent_role: Mapped[str] = mapped_column(String(32), nullable=False)
    model_profile: Mapped[str] = mapped_column(String(100), nullable=False)
    model_id: Mapped[str] = mapped_column(String(200), nullable=False)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuditEventRecord(Base):
    __tablename__ = "audit_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False, unique=True)
    assessment_id: Mapped[str | None] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="RESTRICT"), index=True
    )
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    actor: Mapped[str] = mapped_column(String(200), nullable=False)
    action: Mapped[str] = mapped_column(String(200), nullable=False)
    decision: Mapped[str | None] = mapped_column(String(100))
    policy_version: Mapped[str | None] = mapped_column(String(100))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False)


class ReportArtifact(Base):
    __tablename__ = "report_artifacts"

    report_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(32), nullable=False)
    object_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OutboxEvent(Base):
    __tablename__ = "outbox"
    __table_args__ = (
        UniqueConstraint("assessment_id", "seq"),
        CheckConstraint("seq >= 0", name="seq_non_negative"),
        Index("ix_outbox_pending", "published_at", "assessment_id", "seq"),
    )

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False
    )
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    type: Mapped[str] = mapped_column(String(100), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0")
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DiscoveredObject(Base):
    __tablename__ = "objects"
    __table_args__ = (
        UniqueConstraint("assessment_id", "object_type", "object_value", "owning_profile"),
    )

    object_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    object_type: Mapped[str] = mapped_column(String(100), nullable=False)
    object_value: Mapped[str] = mapped_column(String(1000), nullable=False)
    owning_profile: Mapped[str | None] = mapped_column(String(128))
    evidence_ref: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProxyExchangeRecord(Base):
    """One captured HTTP request/response exchange through the egress proxy.

    Stored persistently so operators can inspect traffic history (Burp Suite-style)
    across worker restarts. Bodies are stored base64-encoded to safely carry
    arbitrary binary content.
    """

    __tablename__ = "proxy_exchanges"
    __table_args__ = (
        Index("ix_proxy_exchanges_assessment_created", "assessment_id", "created_at"),
        Index("ix_proxy_exchanges_method", "method"),
        Index("ix_proxy_exchanges_status", "status_code"),
        Index("ix_proxy_exchanges_decision", "decision"),
    )

    exchange_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.assessment_id", ondelete="CASCADE"), nullable=False, index=True
    )
    action_id: Mapped[str | None] = mapped_column(String(128), index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(String(2000), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    response_time_ms: Mapped[int | None] = mapped_column(Integer)
    request_headers: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    request_body_b64: Mapped[str | None] = mapped_column(Text)
    response_headers: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    response_body_b64: Mapped[str | None] = mapped_column(Text)
    resolved_ips: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
