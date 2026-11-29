"""Assessment, engagement, scope and authentication-profile contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    ActionType,
    AssessmentState,
    LoginType,
)
from contracts.validation import (
    require_aware_datetime,
    validate_explicit_origin,
    validate_http_method,
    validate_id,
    validate_origin_pattern,
    validate_path,
    validate_secret_ref,
    validate_token,
)


class Assessment(ContractModel):
    assessment_id: str
    name: str = Field(min_length=1, max_length=200)
    state: AssessmentState
    engagement_id: str
    created_at: datetime
    updated_at: datetime
    terminal_reason: str | None = Field(default=None, max_length=500)

    @field_validator("assessment_id", "engagement_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("created_at", "updated_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_lifecycle(self) -> Self:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not precede created_at")
        if self.state in TERMINAL_ASSESSMENT_STATES:
            if self.state is not AssessmentState.COMPLETED and self.terminal_reason is None:
                raise ValueError("non-success terminal states require a terminal_reason")
        elif self.terminal_reason is not None:
            raise ValueError("terminal_reason is only valid in a terminal state")
        return self


class AuthorizationGrant(ContractModel):
    approved: bool
    approved_by: str = Field(min_length=1, max_length=200)
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def _validate_expires_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class EngagementTarget(ContractModel):
    origins: list[str] = Field(min_length=1)
    allowed_paths: list[str] = Field(min_length=1)
    excluded_paths: list[str] = Field(default_factory=list)

    @field_validator("origins")
    @classmethod
    def _validate_origins(cls, values: list[str]) -> list[str]:
        return [validate_origin_pattern(value) for value in values]

    @field_validator("allowed_paths", "excluded_paths")
    @classmethod
    def _validate_paths(cls, values: list[str]) -> list[str]:
        return [validate_path(value) for value in values]


class EngagementConstraints(ContractModel):
    max_requests_per_second: float = Field(default=3.0, gt=0, le=1000)
    max_concurrent_requests: int = Field(default=5, ge=1, le=100)
    max_total_requests: int = Field(default=10_000, ge=1, le=1_000_000)
    destructive_testing: bool = False
    state_modification: bool = False
    allowed_categories: list[str] = Field(min_length=1)
    prohibited_categories: list[str] = Field(default_factory=list)

    @field_validator("allowed_categories", "prohibited_categories")
    @classmethod
    def _validate_categories(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class EngagementRules(ContractModel):
    """Recorded authorization and limits for one engagement."""

    engagement_id: str
    target: EngagementTarget
    authorization: AuthorizationGrant
    constraints: EngagementConstraints
    allowed_action_types: list[ActionType] = Field(default_factory=lambda: list(ActionType))
    permitted_profiles: list[str] = Field(default_factory=lambda: ["anonymous"], min_length=1)
    allow_wildcard_origins: bool = False
    allow_private_ranges: bool = False
    allowed_private_cidrs: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("engagement_id")
    @classmethod
    def _validate_engagement_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("permitted_profiles")
    @classmethod
    def _validate_profiles(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


class ScopeEntry(ContractModel):
    scope_id: str
    assessment_id: str
    origin: str
    path: str = "/"
    methods: list[str] = Field(min_length=1)
    excluded: bool = False
    notes: str | None = Field(default=None, max_length=500)

    @field_validator("scope_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return validate_explicit_origin(value)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_path(value)

    @field_validator("methods")
    @classmethod
    def _validate_methods(cls, values: list[str]) -> list[str]:
        return [validate_http_method(value) for value in values]


class AuthProfile(ContractModel):
    """An isolated session identity. Credentials are references, never values."""

    profile_id: str
    assessment_id: str
    name: str = Field(min_length=1, max_length=100)
    role: str
    login_type: LoginType
    username_secret_ref: str | None = None
    password_secret_ref: str | None = None
    login_url: str | None = Field(default=None, max_length=2000)
    session_probe_path: str | None = None

    @field_validator("profile_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("role")
    @classmethod
    def _validate_role(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("username_secret_ref", "password_secret_ref")
    @classmethod
    def _validate_secret_refs(cls, value: str | None) -> str | None:
        return None if value is None else validate_secret_ref(value)

    @field_validator("session_probe_path")
    @classmethod
    def _validate_probe_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_path(value)

    @model_validator(mode="after")
    def _check_login_shape(self) -> Self:
        if self.login_type is LoginType.NONE:
            if self.username_secret_ref is not None or self.password_secret_ref is not None:
                raise ValueError("anonymous profiles must not carry credential references")
        elif self.login_type in (LoginType.UI_FORM, LoginType.API_JSON) and (
            self.username_secret_ref is None or self.password_secret_ref is None
        ):
            raise ValueError("form and API logins require username and password references")
        return self
