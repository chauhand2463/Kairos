"""Assessment, engagement, scope and authentication-profile contracts."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Final, Self
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    ActionType,
    AssessmentState,
    EngagementType,
    LoginType,
    ScanProfile,
    SessionTokenSource,
)
from contracts.validation import (
    host_in_domain,
    normalize_hostname,
    require_aware_datetime,
    validate_absolute_http_url,
    validate_explicit_origin,
    validate_header_name,
    validate_http_method,
    validate_id,
    validate_json_path,
    validate_origin_pattern,
    validate_parameter_name,
    validate_path,
    validate_root_domain,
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
    max_total_duration_seconds: int = Field(default=3600, gt=0, le=86_400)
    destructive_testing: bool = False
    state_modification: bool = False
    allowed_categories: list[str] = Field(min_length=1)
    prohibited_categories: list[str] = Field(default_factory=list)

    @field_validator("allowed_categories", "prohibited_categories")
    @classmethod
    def _validate_categories(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]


# Categories used by the deterministic active probes. A scan profile deeper
# than PASSIVE can only plan active checks whose category is effectively
# allowed; otherwise it would silently behave like PASSIVE.
ACTIVE_CHECK_CATEGORIES: Final[frozenset[str]] = frozenset({"injection", "access_control"})
DEFAULT_ALLOWED_CATEGORIES: Final[tuple[str, ...]] = (
    "reconnaissance",
    "authorization",
    "injection",
    "access_control",
)


def has_active_check_category(constraints: EngagementConstraints) -> bool:
    """True when at least one deterministic active check category is allowed."""

    effective = set(constraints.allowed_categories) - set(constraints.prohibited_categories)
    return bool(effective & ACTIVE_CHECK_CATEGORIES)


class DiscoveryScope(ContractModel):
    """Domains an engagement may map. It never authorizes a connection.

    An excluded host also excludes everything below it and always wins.
    """

    root_domains: list[str] = Field(min_length=1, max_length=100)
    excluded_hosts: list[str] = Field(default_factory=list, max_length=1000)

    @field_validator("root_domains")
    @classmethod
    def _validate_roots(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(validate_root_domain(value) for value in values))

    @field_validator("excluded_hosts")
    @classmethod
    def _validate_excluded(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_hostname(value) for value in values))

    @model_validator(mode="after")
    def _check_exclusions(self) -> Self:
        for host in self.excluded_hosts:
            # An exclusion that matches nothing is almost always a typo, and a
            # typo here would silently leave a forbidden host in scope.
            if not any(host_in_domain(host, root) for root in self.root_domains):
                raise ValueError(f"excluded host {host!r} is not inside any root domain")
        for root in self.root_domains:
            if any(host_in_domain(root, host) for host in self.excluded_hosts):
                raise ValueError(f"root domain {root!r} is completely excluded")
        return self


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
    scan_profile: ScanProfile = ScanProfile.PASSIVE
    allow_weaponized: bool = False
    discovery: DiscoveryScope | None = None
    notes: str | None = Field(default=None, max_length=2000)
    # Real-world bug bounty engagement metadata.
    program_name: str = ""
    authorization_source: str = ""
    program_policy_reference: str | None = None
    evidence_of_authorization: str | None = None
    engagement_type: EngagementType = EngagementType.LAB

    @field_validator("engagement_id")
    @classmethod
    def _validate_engagement_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("permitted_profiles")
    @classmethod
    def _validate_profiles(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]

    def _check_excluded_origins(self) -> None:
        if self.discovery is None:
            return
        for origin in self.target.origins:
            host = (urlsplit(origin).hostname or "").lower()
            # A wildcard origin may cover an excluded host; policy refuses that host.
            if "*" not in host and any(
                host_in_domain(host, excluded) for excluded in self.discovery.excluded_hosts
            ):
                raise ValueError(f"target origin {origin!r} is on an excluded host")

    @model_validator(mode="after")
    def _check_scan_profile(self) -> Self:
        if self.scan_profile is ScanProfile.WEAPONIZED and not self.allow_weaponized:
            raise ValueError("WEAPONIZED scan profile requires allow_weaponized=true")
        self._check_excluded_origins()
        if self.allow_private_ranges and not self.allowed_private_cidrs:
            raise ValueError(
                "allow_private_ranges=true requires a non-empty allowed_private_cidrs list"
            )
        for cidr in self.allowed_private_cidrs:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR {cidr!r}") from exc
            if (
                network.is_loopback
                or network.is_link_local
                or network.is_multicast
                or network.is_unspecified
                or network.is_reserved
            ):
                raise ValueError(
                    f"CIDR {cidr!r} is not allowed; loopback/link-local/multicast/"
                    "unspecified/reserved ranges are always blocked"
                )
        return self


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
    session_init_path: str | None = None
    login_method: str = "POST"
    username_field: str | None = None
    password_field: str | None = None
    success_statuses: list[int] = Field(default_factory=lambda: [200], min_length=1)
    session_token_source: SessionTokenSource = SessionTokenSource.NONE
    session_token_name: str | None = Field(default=None, max_length=200)
    session_header: str | None = None
    session_header_template: str | None = Field(default=None, max_length=500)
    session_secret_ref: str | None = None
    probe_method: str = "GET"
    probe_expected_statuses: list[int] = Field(default_factory=lambda: [200], min_length=1)
    identity_json_path: str | None = Field(default=None, max_length=500)
    identity_secret_ref: str | None = None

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

    @field_validator("login_url")
    @classmethod
    def _validate_login_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_absolute_http_url(value)

    @field_validator("session_probe_path", "session_init_path")
    @classmethod
    def _validate_probe_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_path(value)

    @field_validator("login_method", "probe_method")
    @classmethod
    def _validate_methods(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("success_statuses", "probe_expected_statuses")
    @classmethod
    def _validate_statuses(cls, values: list[int]) -> list[int]:
        if any(not 100 <= value <= 599 for value in values):
            raise ValueError("HTTP status codes must be between 100 and 599")
        return list(dict.fromkeys(values))

    @field_validator("username_field", "password_field")
    @classmethod
    def _validate_field_names(cls, value: str | None) -> str | None:
        return None if value is None else validate_parameter_name(value)

    @field_validator("session_header")
    @classmethod
    def _validate_session_header(cls, value: str | None) -> str | None:
        return None if value is None else validate_header_name(value)

    @field_validator("session_secret_ref", "identity_secret_ref")
    @classmethod
    def _validate_auth_refs(cls, value: str | None) -> str | None:
        return None if value is None else validate_secret_ref(value)

    @field_validator("identity_json_path")
    @classmethod
    def _validate_identity_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_json_path(value)

    @model_validator(mode="after")
    def _check_login_shape(self) -> Self:
        if self.login_type is LoginType.NONE:
            forbidden = (
                self.username_secret_ref,
                self.password_secret_ref,
                self.login_url,
                self.session_probe_path,
                self.session_init_path,
                self.username_field,
                self.password_field,
                self.session_secret_ref,
                self.identity_json_path,
                self.identity_secret_ref,
            )
            if any(value is not None for value in forbidden):
                raise ValueError("anonymous profiles must not carry login configuration")
            if self.session_token_source is not SessionTokenSource.NONE:
                raise ValueError("anonymous profiles must not extract a session token")
            return self

        if self.login_type not in (LoginType.UI_FORM, LoginType.API_JSON):
            raise ValueError("only UI_FORM and API_JSON login profiles may be configured")
        required = (
            self.username_secret_ref,
            self.password_secret_ref,
            self.login_url,
            self.session_probe_path,
            self.username_field,
            self.password_field,
            self.session_secret_ref,
            self.session_header,
        )
        if any(value is None for value in required):
            raise ValueError(
                "authenticated profiles require credential refs, fields, login URL, "
                "session probe, session secret ref and session header"
            )
        if self.session_token_source is SessionTokenSource.NONE:
            raise ValueError("authenticated profiles must declare a session token source")
        if not self.session_token_name:
            raise ValueError("session token extraction requires session_token_name")
        if self.session_token_source is SessionTokenSource.JSON_BODY:
            validate_json_path(self.session_token_name or "")
        elif self.session_token_source is SessionTokenSource.COOKIE:
            validate_parameter_name(self.session_token_name or "")
        elif self.session_token_source is SessionTokenSource.HEADER:
            validate_header_name(self.session_token_name or "")
        if self.session_header_template is not None:
            if "{value}" not in self.session_header_template:
                raise ValueError("session_header_template must contain a '{value}' placeholder")
            if any(char in self.session_header_template for char in ("\r", "\n")):
                raise ValueError("session_header_template must not contain line breaks")
        if (self.identity_json_path is None) != (self.identity_secret_ref is None):
            raise ValueError("identity_json_path and identity_secret_ref must be set together")
        if self.identity_json_path is not None:
            validate_json_path(self.identity_json_path)
        return self
