"""Typed HTTP and WebSocket payload contracts shared by the API and Kairos TUI."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Self

from pydantic import Field, JsonValue, field_validator, model_validator

from contracts.action import ActionIntent
from contracts.asm import Asset, ToolRun, WebEndpoint
from contracts.assessment import (
    ACTIVE_CHECK_CATEGORIES,
    DEFAULT_ALLOWED_CATEGORIES,
    Assessment,
    AuthProfile,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
    ScopeEntry,
    has_active_check_category,
)
from contracts.audit import AuditEvent
from contracts.auth import AuthenticationResult
from contracts.authorization_proof import proof_problems
from contracts.base import ContractModel
from contracts.cve import TechnologyCves
from contracts.enums import (
    AssetKind,
    AssetState,
    EngagementType,
    ErrorCode,
    LoginType,
    MappingStatus,
    ReportFormat,
    RiskLevel,
    ScanProfile,
    ScopeStatus,
    SessionTokenSource,
    TaskStatus,
)
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import Finding, Hypothesis
from contracts.inventory import (
    InventoryForm as InventoryForm,
)
from contracts.inventory import (
    InventoryObject as InventoryObject,
)
from contracts.inventory import (
    InventoryParameter as InventoryParameter,
)
from contracts.inventory import (
    InventoryRoute as InventoryRoute,
)
from contracts.inventory import (
    InventorySnapshot as InventorySnapshot,
)
from contracts.policy import PolicyDecision
from contracts.public_suffixes import refuse_shared_root_domains
from contracts.reporting import ReportArtifact
from contracts.task import Task
from contracts.validation import (
    require_aware_datetime,
    validate_absolute_http_url,
    validate_header_name,
    validate_http_method,
    validate_id,
    validate_json_path,
    validate_origin_pattern,
    validate_parameter_name,
    validate_path,
    validate_token,
)


class AuthProfileDraft(ContractModel):
    """Auth profile input used during creation. Plaintext secrets are write-only."""

    profile_id: str
    name: str = Field(min_length=1, max_length=100)
    role: str
    login_type: LoginType
    login_url: str | None = Field(default=None, max_length=2000)
    session_probe_path: str | None = None
    session_init_path: str | None = None
    username: str | None = Field(default=None, max_length=500)
    password: str | None = Field(default=None, max_length=500)
    login_method: str = "POST"
    username_field: str | None = None
    password_field: str | None = None
    success_statuses: list[int] = Field(default_factory=lambda: [200], min_length=1)
    session_token_source: SessionTokenSource = SessionTokenSource.NONE
    session_token_name: str | None = Field(default=None, max_length=200)
    session_header: str | None = None
    session_header_template: str | None = Field(default=None, max_length=500)
    probe_method: str = "GET"
    probe_expected_statuses: list[int] = Field(default_factory=lambda: [200], min_length=1)
    identity_json_path: str | None = Field(default=None, max_length=500)

    @field_validator("profile_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("role")
    @classmethod
    def _validate_role(cls, value: str) -> str:
        return validate_token(value)

    @field_validator("login_url")
    @classmethod
    def _validate_login_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_absolute_http_url(value)

    @field_validator("session_probe_path", "session_init_path")
    @classmethod
    def _validate_probe(cls, value: str | None) -> str | None:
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

    @field_validator("identity_json_path")
    @classmethod
    def _validate_identity_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_json_path(value)

    @model_validator(mode="after")
    def _check_credentials(self) -> Self:
        if self.login_type is LoginType.NONE:
            if self.username is not None or self.password is not None:
                raise ValueError("anonymous profiles must not carry credentials")
            if self.session_init_path is not None:
                raise ValueError("anonymous profiles must not carry a pre-login session page")
            if self.session_token_source is not SessionTokenSource.NONE:
                raise ValueError("anonymous profiles must not extract a session token")
            return self
        if self.login_type not in (LoginType.UI_FORM, LoginType.API_JSON):
            raise ValueError("only UI_FORM and API_JSON login profiles may be created")
        required = (
            self.username,
            self.password,
            self.login_url,
            self.session_probe_path,
            self.username_field,
            self.password_field,
            self.session_header,
        )
        if any(value is None or value == "" for value in required):
            raise ValueError(
                "authenticated profiles require credentials, field names, login URL, "
                "session probe and session header"
            )
        if self.session_token_source is SessionTokenSource.NONE:
            raise ValueError("authenticated profiles must declare a session token source")
        if not self.session_token_name:
            raise ValueError("session token extraction requires session_token_name")
        if self.session_token_source is SessionTokenSource.JSON_BODY:
            validate_json_path(self.session_token_name)
        elif self.session_token_source is SessionTokenSource.COOKIE:
            validate_parameter_name(self.session_token_name)
        else:
            validate_header_name(self.session_token_name)
        if self.identity_json_path is not None:
            validate_json_path(self.identity_json_path)
        if (
            self.session_header_template is not None
            and "{value}" not in self.session_header_template
        ):
            raise ValueError("session_header_template must contain a '{value}' placeholder")
        return self

    def __repr__(self) -> str:
        return (
            f"AuthProfileDraft(profile_id={self.profile_id!r}, "
            f"role={self.role!r}, login_type={self.login_type.value!r})"
        )


class CreateAssessmentRequest(ContractModel):
    """Create a new assessment with authorization grant, scope, and optional profiles."""

    name: str = Field(min_length=1, max_length=200)
    engagement_id: str | None = None
    target_origins: list[str] = Field(min_length=1)
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"])
    excluded_paths: list[str] = Field(default_factory=list)
    approved_by: str = Field(min_length=1, max_length=200)
    expires_at: datetime
    allow_wildcard_origins: bool = False
    allow_private_ranges: bool = False
    allowed_private_cidrs: list[str] = Field(default_factory=list)
    constraints: EngagementConstraints = Field(
        default_factory=lambda: EngagementConstraints(
            allowed_categories=list(DEFAULT_ALLOWED_CATEGORIES),
            prohibited_categories=["denial_of_service", "persistence"],
        )
    )
    permitted_profiles: list[str] = Field(default_factory=lambda: ["anonymous"], min_length=1)
    auth_profiles: list[AuthProfileDraft] = Field(default_factory=list)
    scan_profile: ScanProfile = ScanProfile.PASSIVE
    allow_weaponized: bool = False
    # Domains to map before the scan. None skips asset mapping.
    discovery: DiscoveryScope | None = None
    notes: str | None = Field(default=None, max_length=2000)
    # Real-world bug bounty engagement metadata.
    program_name: str = ""
    authorization_source: str = ""
    program_policy_reference: str | None = None
    evidence_of_authorization: str | None = None
    engagement_type: EngagementType = EngagementType.LAB

    @field_validator("discovery")
    @classmethod
    def _refuse_shared_domains(cls, value: DiscoveryScope | None) -> DiscoveryScope | None:
        return refuse_shared_root_domains(value)

    @field_validator("constraints")
    @classmethod
    def _refuse_destructive_testing(cls, value: EngagementConstraints) -> EngagementConstraints:
        if value.destructive_testing:
            raise ValueError("destructive testing does not exist here and cannot be allowed")
        return value

    @field_validator("engagement_id")
    @classmethod
    def _validate_eng_id(cls, value: str | None) -> str | None:
        return None if value is None else validate_id(value)

    @field_validator("target_origins")
    @classmethod
    def _validate_origins(cls, values: list[str]) -> list[str]:
        return [validate_origin_pattern(value) for value in values]

    @field_validator("allowed_paths", "excluded_paths")
    @classmethod
    def _validate_paths(cls, values: list[str]) -> list[str]:
        return [validate_path(value) for value in values]

    @field_validator("expires_at")
    @classmethod
    def _validate_expiry(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @field_validator("permitted_profiles")
    @classmethod
    def _validate_profiles(cls, values: list[str]) -> list[str]:
        return [validate_token(value) for value in values]

    @model_validator(mode="after")
    def _check_wildcard_opt_in(self) -> Self:
        if not self.allow_wildcard_origins and any("*" in origin for origin in self.target_origins):
            raise ValueError("wildcard origins require allow_wildcard_origins=true")
        if self.scan_profile is ScanProfile.WEAPONIZED and not self.allow_weaponized:
            raise ValueError("WEAPONIZED scan profile requires allow_weaponized=true")
        return self

    @model_validator(mode="after")
    def _check_active_scan_categories(self) -> Self:
        if self.scan_profile is ScanProfile.PASSIVE:
            return self
        if not has_active_check_category(self.constraints):
            required = ", ".join(sorted(ACTIVE_CHECK_CATEGORIES))
            raise ValueError(
                f"{self.scan_profile.value} scan profile requires at least one allowed "
                f"category matching its active checks ({required})"
            )
        return self

    @model_validator(mode="after")
    def _check_real_world_metadata(self) -> Self:
        if self.engagement_type is EngagementType.REAL_WORLD:
            problems = proof_problems(
                program_name=self.program_name,
                authorization_source=self.authorization_source,
                evidence_of_authorization=self.evidence_of_authorization,
                program_policy_reference=self.program_policy_reference,
            )
            if problems:
                raise ValueError(
                    f"REAL_WORLD engagements need proof of permission: {'; '.join(problems)}"
                )
        return self


class ScopeUpdateRequest(ContractModel):
    target: EngagementTarget
    allow_wildcard_origins: bool = False
    allow_private_ranges: bool = False
    allowed_private_cidrs: list[str] = Field(default_factory=list)
    # Left out, the recorded domains and exclusions stay as they are: a client that
    # does not know this field must not drop an exclusion. Null removes them.
    discovery: DiscoveryScope | None = None

    @field_validator("discovery")
    @classmethod
    def _refuse_shared_domains(cls, value: DiscoveryScope | None) -> DiscoveryScope | None:
        return refuse_shared_root_domains(value)

    @model_validator(mode="after")
    def _check_wildcard_opt_in(self) -> Self:
        if not self.allow_wildcard_origins and any("*" in origin for origin in self.target.origins):
            raise ValueError("wildcard origins require allow_wildcard_origins=true")
        return self


class CancelAssessmentRequest(ContractModel):
    reason: str = Field(default="Cancelled by operator", min_length=1, max_length=500)


class RevokeAssessmentRequest(ContractModel):
    reason: str = Field(min_length=1, max_length=500)


class PreflightCheck(ContractModel):
    name: str = Field(min_length=1, max_length=100)
    passed: bool
    detail: str = Field(min_length=1, max_length=500)
    error_code: ErrorCode | None = None


class PreflightReport(ContractModel):
    assessment_id: str
    passed: bool
    checks: list[PreflightCheck] = Field(min_length=1)
    checked_at: datetime

    @field_validator("assessment_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("checked_at")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class ProbeActionRequest(ContractModel):
    origin: str
    path: str = "/"
    method: str = "GET"
    auth_profile: str = "anonymous"
    risk_level: RiskLevel = RiskLevel.PASSIVE
    purpose: str = Field(
        default="Phase 1 authorized HTTP probe through scope-aware egress proxy",
        min_length=1,
        max_length=300,
    )

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return validate_origin_pattern(value)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return validate_path(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        return validate_http_method(value)

    @field_validator("auth_profile")
    @classmethod
    def _validate_profile(cls, value: str) -> str:
        return validate_id(value)


class ProbeResponse(ContractModel):
    intent: ActionIntent
    decision: PolicyDecision
    execution: ExecutionResult | None = None
    evidence: Evidence | None = None


class AssessmentSummary(ContractModel):
    assessment: Assessment
    origins: list[str]
    paused: bool = False
    task_count: int = Field(ge=0)
    evidence_count: int = Field(ge=0)
    finding_count: int = Field(ge=0)
    requests_used: int = Field(ge=0)
    max_total_requests: int = Field(ge=1)


class AssessmentDetail(ContractModel):
    assessment: Assessment
    rules: EngagementRules
    scope_entries: list[ScopeEntry] = Field(default_factory=list)
    auth_profiles: list[AuthProfile] = Field(default_factory=list)
    auth_sessions: list[AuthenticationResult] = Field(default_factory=list)
    tasks: list[Task] = Field(default_factory=list)
    executions: list[ExecutionResult] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    preflight: PreflightReport | None = None
    paused: bool = False
    requests_used: int = Field(default=0, ge=0)


class AssessmentListResponse(ContractModel):
    items: list[AssessmentSummary] = Field(default_factory=list)
    total: int = Field(ge=0)


class TaskListResponse(ContractModel):
    items: list[Task] = Field(default_factory=list)
    total: int = Field(ge=0)


class AssetListResponse(ContractModel):
    """Assets of the assessment's engagement, which its other assessments share."""

    items: list[Asset] = Field(default_factory=list)
    total: int = Field(ge=0)


class EndpointListResponse(ContractModel):
    """What crawling found in one assessment. None of it has been tested."""

    items: list[WebEndpoint] = Field(default_factory=list)
    total: int = Field(ge=0)


class PossibleCveResponse(ContractModel):
    """CVEs that fit the versions servers announced. Leads only: none was tested."""

    assessment_id: str
    items: list[TechnologyCves] = Field(default_factory=list)


class AssetCount(ContractModel):
    kind: AssetKind
    state: AssetState
    scope_status: ScopeStatus
    count: int = Field(ge=1)


class MappingRun(ContractModel):
    """One requested tool run. ``run`` is None until it has an outcome."""

    tool_run_id: str
    status: Literal["QUEUED", "CLAIMED", "FINISHED"]
    input_count: int = Field(ge=1)
    requested_at: datetime
    claimed_at: datetime | None = None
    run: ToolRun | None = None


class MappingStage(ContractModel):
    tool_id: str
    status: TaskStatus
    objective: str | None = None
    limitation: str | None = None
    runs: list[MappingRun] = Field(default_factory=list)


class MappingSnapshot(ContractModel):
    """Progress and result of asset mapping for one assessment."""

    assessment_id: str
    status: MappingStatus
    stages: list[MappingStage] = Field(default_factory=list)
    assets: list[AssetCount] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_complete(self) -> Self:
        if self.status is MappingStatus.COMPLETE and (
            not self.stages
            or any(stage.status is not TaskStatus.SUCCEEDED for stage in self.stages)
        ):
            raise ValueError("mapping is complete only when every stage succeeded")
        return self


class EvidenceListResponse(ContractModel):
    items: list[Evidence] = Field(default_factory=list)
    total: int = Field(ge=0)


class FindingListResponse(ContractModel):
    items: list[Finding] = Field(default_factory=list)
    total: int = Field(ge=0)


class HypothesisListResponse(ContractModel):
    items: list[Hypothesis] = Field(default_factory=list)
    total: int = Field(ge=0)


class AuditEventListResponse(ContractModel):
    items: list[AuditEvent] = Field(default_factory=list)
    total: int = Field(ge=0)
    # None: not checked here. ``POST /audit/verify`` checks the whole chain.
    chain_valid: bool | None = None


class LifecycleRequest(ContractModel):
    reason: str | None = Field(default=None, max_length=500)


class ApiError(ContractModel):
    code: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=2000)
    details: dict[str, JsonValue] = Field(default_factory=dict)


class OutboxMessage(ContractModel):
    event_id: str
    assessment_id: str
    seq: int = Field(ge=0)
    event_type: str = Field(min_length=1, max_length=100)
    payload: dict[str, JsonValue] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("event_id", "assessment_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("created_at")
    @classmethod
    def _validate_ts(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)


class EventPage(ContractModel):
    items: list[OutboxMessage] = Field(default_factory=list)
    next_seq: int = Field(ge=0)


class AuditVerificationResult(ContractModel):
    valid: bool
    total_events: int = Field(ge=0)
    verified_events: int = Field(ge=0)
    broken_event_id: str | None = None
    reason: str | None = None


class EvidenceView(ContractModel):
    evidence: Evidence
    redacted_request_preview: str | None = None
    redacted_response_preview: str | None = None
    integrity_verified: bool = False


class GenerateReportRequest(ContractModel):
    """Request one report artifact in a supported output format."""

    format: ReportFormat = ReportFormat.JSON


class ReportArtifactListResponse(ContractModel):
    items: list[ReportArtifact] = Field(default_factory=list)
    total: int = Field(ge=0)


class ReportContent(ContractModel):
    """One stored report artifact with integrity status and encoded content.

    Text formats are returned as ``utf-8`` text. Binary formats (PDF) are
    returned base64-encoded with ``content_encoding="base64"``.
    """

    artifact: ReportArtifact
    content_type: str = Field(min_length=1, max_length=200)
    content: str
    content_encoding: Literal["utf-8", "base64"]
    integrity_verified: bool


class SystemHealth(ContractModel):
    service: str = "kairos-api"
    status: str
    database_ok: bool
    object_store_ok: bool
    egress_proxy_ok: bool
    workflow_engine: str
    # None: not checked here. ``POST /audit/verify`` checks the whole chain.
    audit_chain_valid: bool | None = None
    # Only asset mapping needs one. None: unknown, never "yes".
    tool_runner_online: bool | None = None
    audit_event_count: int = Field(ge=0)
    active_assessments: int = Field(ge=0)
    version: str = "0.1.0"


class LivenessReport(ContractModel):
    """Cheap process liveness; no dependency is contacted."""

    service: str = "kairos-api"
    status: str = "ok"
    version: str = "0.1.0"


class ReadinessReport(ContractModel):
    """Readiness for traffic; every listed check must be true to be ready."""

    service: str = "kairos-api"
    status: str
    ready: bool
    checks: dict[str, bool] = Field(default_factory=dict)
    version: str = "0.1.0"
