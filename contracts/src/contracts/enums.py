"""Closed enumerations shared by every AI Hacker contract.

Values are stable wire values. Add new members only with a contract
schema-version bump; never rename or remove an existing value in place.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum
from typing import Final


class ActionType(StrEnum):
    HTTP_REQUEST = "HTTP_REQUEST"
    BROWSER_NAVIGATE = "BROWSER_NAVIGATE"
    BROWSER_INTERACT = "BROWSER_INTERACT"
    TOOL_RUN = "TOOL_RUN"


class RiskLevel(StrEnum):
    PASSIVE = "PASSIVE"
    LOW = "LOW"
    CONTROLLED = "CONTROLLED"
    STATE_CHANGING = "STATE_CHANGING"


class ScanProfile(StrEnum):
    """Ordered assessment depth. Each profile only adds bounded, non-destructive work.

    ``WEAPONIZED`` is the maximum-coverage non-destructive profile. It never
    permits persistence, denial of service, data exfiltration or uncontrolled
    exploitation; those remain outside the platform entirely.
    """

    PASSIVE = "PASSIVE"
    ACTIVE = "ACTIVE"
    DEEP = "DEEP"
    WEAPONIZED = "WEAPONIZED"


class ReportFormat(StrEnum):
    """Supported report artifact output formats."""

    MARKDOWN = "MARKDOWN"
    HTML = "HTML"
    PDF = "PDF"
    JSON = "JSON"
    SARIF = "SARIF"


SCAN_PROFILE_RANK: Final[dict[ScanProfile, int]] = {
    ScanProfile.PASSIVE: 0,
    ScanProfile.ACTIVE: 1,
    ScanProfile.DEEP: 2,
    ScanProfile.WEAPONIZED: 3,
}


def profile_at_least(candidate: ScanProfile, minimum: ScanProfile) -> bool:
    """True when ``candidate`` is at least as deep as ``minimum``."""

    return SCAN_PROFILE_RANK[candidate] >= SCAN_PROFILE_RANK[minimum]


RISK_RANK: Final[dict[RiskLevel, int]] = {
    RiskLevel.PASSIVE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.CONTROLLED: 2,
    RiskLevel.STATE_CHANGING: 3,
}


def max_risk(levels: Iterable[RiskLevel]) -> RiskLevel:
    """Return the highest risk level in ``levels`` (PASSIVE when empty)."""

    highest = RiskLevel.PASSIVE
    for level in levels:
        if RISK_RANK[level] > RISK_RANK[highest]:
            highest = level
    return highest


class AssessmentState(StrEnum):
    CREATED = "CREATED"
    PREFLIGHT = "PREFLIGHT"
    AUTHORIZED = "AUTHORIZED"
    DISCOVERY = "DISCOVERY"
    AUTHENTICATION = "AUTHENTICATION"
    CONTEXT_BUILD = "CONTEXT_BUILD"
    PLANNING = "PLANNING"
    EXECUTION = "EXECUTION"
    VALIDATION = "VALIDATION"
    CORRELATION = "CORRELATION"
    REPORTING = "REPORTING"
    COMPLETED = "COMPLETED"
    COMPLETED_WITH_LIMITATIONS = "COMPLETED_WITH_LIMITATIONS"
    PARTIAL_FAILURE = "PARTIAL_FAILURE"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


TERMINAL_ASSESSMENT_STATES: Final[frozenset[AssessmentState]] = frozenset(
    {
        AssessmentState.COMPLETED,
        AssessmentState.COMPLETED_WITH_LIMITATIONS,
        AssessmentState.PARTIAL_FAILURE,
        AssessmentState.BLOCKED,
        AssessmentState.FAILED,
        AssessmentState.CANCELLED,
    }
)


class TaskStatus(StrEnum):
    PENDING = "PENDING"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    CANCELLED = "CANCELLED"


TERMINAL_TASK_STATUSES: Final[frozenset[TaskStatus]] = frozenset(
    {
        TaskStatus.SUCCEEDED,
        TaskStatus.FAILED,
        TaskStatus.BLOCKED,
        TaskStatus.CANCELLED,
    }
)


class ErrorCode(StrEnum):
    SCOPE_VIOLATION = "SCOPE_VIOLATION"
    UNAUTHORIZED_ACTION = "UNAUTHORIZED_ACTION"
    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    MODEL_TIMEOUT = "MODEL_TIMEOUT"
    MODEL_INVALID_OUTPUT = "MODEL_INVALID_OUTPUT"
    MODEL_PROVIDER_FAILURE = "MODEL_PROVIDER_FAILURE"
    SKILL_SCHEMA_FAILURE = "SKILL_SCHEMA_FAILURE"
    SKILL_DEPENDENCY_FAILURE = "SKILL_DEPENDENCY_FAILURE"
    WORKER_FAILURE = "WORKER_FAILURE"
    NETWORK_FAILURE = "NETWORK_FAILURE"
    TARGET_UNAVAILABLE = "TARGET_UNAVAILABLE"
    EVIDENCE_CAPTURE_FAILURE = "EVIDENCE_CAPTURE_FAILURE"
    VALIDATION_INCONCLUSIVE = "VALIDATION_INCONCLUSIVE"
    RESOURCE_LIMIT_EXCEEDED = "RESOURCE_LIMIT_EXCEEDED"
    ASSESSMENT_INTERRUPTED = "ASSESSMENT_INTERRUPTED"


class EvidenceType(StrEnum):
    HTTP_EXCHANGE = "HTTP_EXCHANGE"
    BROWSER_TRACE = "BROWSER_TRACE"
    SCREENSHOT = "SCREENSHOT"
    AUTH_CONTEXT = "AUTH_CONTEXT"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    VALIDATION_CONTROL = "VALIDATION_CONTROL"
    RESEARCH_REFERENCE = "RESEARCH_REFERENCE"
    REPRODUCTION_STEPS = "REPRODUCTION_STEPS"


class ConfidenceStatus(StrEnum):
    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    SUSPECTED = "SUSPECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class VerificationLevel(StrEnum):
    DOCUMENTATION_ONLY = "documentation_only"
    POC_REVIEWED = "poc_reviewed"
    LAB_VERIFIED = "lab_verified"
    REGRESSION_VERIFIED = "regression_verified"
    TARGET_VERIFIED = "target_verified"


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"


class ExecutionStatus(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    CANCELLED = "CANCELLED"


class EngagementType(StrEnum):
    LAB = "LAB"
    REAL_WORLD = "REAL_WORLD"


class SeverityRating(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class AgentRole(StrEnum):
    PLANNER = "PLANNER"
    RECON = "RECON"
    RESEARCHER = "RESEARCHER"
    TESTER = "TESTER"
    VALIDATOR = "VALIDATOR"
    REPORTER = "REPORTER"


class ModelOutcome(StrEnum):
    SUCCESS = "SUCCESS"
    TIMEOUT = "TIMEOUT"
    INVALID_OUTPUT = "INVALID_OUTPUT"
    PROVIDER_FAILURE = "PROVIDER_FAILURE"
    BLOCKED = "BLOCKED"


class LoginType(StrEnum):
    UI_FORM = "UI_FORM"
    API_JSON = "API_JSON"
    OAUTH_REDIRECT = "OAUTH_REDIRECT"
    NONE = "NONE"


class SessionTokenSource(StrEnum):
    """Where an authenticated exchange carries the established session."""

    NONE = "NONE"
    COOKIE = "COOKIE"
    HEADER = "HEADER"
    JSON_BODY = "JSON_BODY"


class AuthenticationStatus(StrEnum):
    """Outcome of a declarative login and session-probe sequence."""

    ESTABLISHED = "ESTABLISHED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


class SkillStatus(StrEnum):
    DRAFT = "DRAFT"
    CANDIDATE = "CANDIDATE"
    APPROVED = "APPROVED"
    STALE = "STALE"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


class SkillCategory(StrEnum):
    AUTHORIZATION = "AUTHORIZATION"
    AUTHENTICATION = "AUTHENTICATION"
    SESSION = "SESSION"
    INJECTION = "INJECTION"
    CLIENT_SIDE = "CLIENT_SIDE"
    CONFIGURATION = "CONFIGURATION"
    INFORMATION_DISCLOSURE = "INFORMATION_DISCLOSURE"
    BUSINESS_LOGIC = "BUSINESS_LOGIC"
    API = "API"
    CVE = "CVE"
    OTHER = "OTHER"


class ApplicationType(StrEnum):
    WEB = "WEB"
    API = "API"
    SPA = "SPA"


class ParameterLocation(StrEnum):
    PATH = "PATH"
    QUERY = "QUERY"
    FORM = "FORM"
    BODY = "BODY"
    HEADER = "HEADER"
    COOKIE = "COOKIE"


class ParameterType(StrEnum):
    STRING = "STRING"
    INTEGER = "INTEGER"
    NUMBER = "NUMBER"
    BOOLEAN = "BOOLEAN"
    ARRAY = "ARRAY"
    OBJECT = "OBJECT"
    UNKNOWN = "UNKNOWN"


class SourceType(StrEnum):
    VENDOR_ADVISORY = "VENDOR_ADVISORY"
    STANDARD = "STANDARD"
    RESEARCH = "RESEARCH"
    COMMUNITY = "COMMUNITY"
    INTERNAL = "INTERNAL"


class StepOp(StrEnum):
    """The closed skill step language. No shell, code or raw socket operations."""

    OBSERVE = "OBSERVE"
    REPLAY_AS = "REPLAY_AS"
    STRIP_CREDENTIAL = "STRIP_CREDENTIAL"
    SWAP_OBJECT_ID = "SWAP_OBJECT_ID"
    CHECK_HEADERS = "CHECK_HEADERS"
    CHECK_COOKIE_FLAGS = "CHECK_COOKIE_FLAGS"
    CHECK_TLS = "CHECK_TLS"
    PROBE_PARAM = "PROBE_PARAM"
    CREATE_CANARY = "CREATE_CANARY"
    COMPARE = "COMPARE"
    ASSERT = "ASSERT"
    REPEAT = "REPEAT"
    WAIT = "WAIT"


STEP_OP_RISK: Final[dict[StepOp, RiskLevel]] = {
    StepOp.OBSERVE: RiskLevel.PASSIVE,
    StepOp.REPLAY_AS: RiskLevel.LOW,
    StepOp.STRIP_CREDENTIAL: RiskLevel.LOW,
    StepOp.SWAP_OBJECT_ID: RiskLevel.LOW,
    StepOp.CHECK_HEADERS: RiskLevel.PASSIVE,
    StepOp.CHECK_COOKIE_FLAGS: RiskLevel.PASSIVE,
    StepOp.CHECK_TLS: RiskLevel.PASSIVE,
    StepOp.PROBE_PARAM: RiskLevel.CONTROLLED,
    StepOp.CREATE_CANARY: RiskLevel.STATE_CHANGING,
    StepOp.COMPARE: RiskLevel.PASSIVE,
    StepOp.ASSERT: RiskLevel.PASSIVE,
    StepOp.REPEAT: RiskLevel.PASSIVE,
    StepOp.WAIT: RiskLevel.PASSIVE,
}


class AssetKind(StrEnum):
    """Attack-surface asset types. Crawled pages are ``WebEndpoint``s (ADR 020)."""

    HOSTNAME = "HOSTNAME"
    IP_ADDRESS = "IP_ADDRESS"
    WEB_ORIGIN = "WEB_ORIGIN"
    TECHNOLOGY = "TECHNOLOGY"


class AssetState(StrEnum):
    """What is known about an asset. Scope is a separate axis (``ScopeStatus``)."""

    CANDIDATE = "CANDIDATE"
    RESOLVED = "RESOLVED"
    UNRESOLVED = "UNRESOLVED"
    WILDCARD_AMBIGUOUS = "WILDCARD_AMBIGUOUS"
    HTTP_LIVE = "HTTP_LIVE"
    NO_HTTP = "NO_HTTP"
    STALE = "STALE"
    RETIRED = "RETIRED"


class ScopeStatus(StrEnum):
    """Whether the engagement covers an asset. Discovery alone never proves it."""

    IN_SCOPE = "IN_SCOPE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNKNOWN = "UNKNOWN"


class CveCheckStatus(StrEnum):
    """Whether a technology was compared with the CVE list, or why it was not."""

    CHECKED = "CHECKED"
    NO_VERSION = "NO_VERSION"
    UNREADABLE_VERSION = "UNREADABLE_VERSION"
    UNKNOWN_PRODUCT = "UNKNOWN_PRODUCT"
    # The product is known, but its CVEs were never downloaded.
    NO_DATA = "NO_DATA"


class EndpointSource(StrEnum):
    """How a crawler learned of an endpoint."""

    START = "START"
    LINK = "LINK"
    FORM = "FORM"


class RelationshipType(StrEnum):
    SUBDOMAIN_OF = "SUBDOMAIN_OF"
    ALIAS_OF = "ALIAS_OF"
    RESOLVES_TO = "RESOLVES_TO"
    SERVES = "SERVES"
    USES = "USES"


class RelationshipBasis(StrEnum):
    """How a relationship is known; only OBSERVED and DERIVED are facts."""

    OBSERVED = "OBSERVED"
    DERIVED = "DERIVED"
    INFERRED = "INFERRED"
    HYPOTHESIS = "HYPOTHESIS"


class ToolRunStatus(StrEnum):
    """Terminal outcome of one tool run. PARTIAL is never a success."""

    SUCCEEDED = "SUCCEEDED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"
    BLOCKED = "BLOCKED"


class MappingStatus(StrEnum):
    """How far asset mapping got. Only COMPLETE says that nothing is missing."""

    NOT_REQUESTED = "NOT_REQUESTED"
    WAITING = "WAITING"
    RUNNING = "RUNNING"
    COMPLETE = "COMPLETE"
    INCOMPLETE = "INCOMPLETE"


class ToolCapability(StrEnum):
    """The one kind of network use a reconnaissance tool is allowed."""

    PASSIVE_SOURCE = "PASSIVE_SOURCE"
    DNS = "DNS"
    WEB = "WEB"


class GatewayOutcome(StrEnum):
    """How an allowed gateway request ended. Only COMPLETED is a full answer.

    REFUSED means that every address of the host actively refused the connection:
    the question is answered, and no web server is there for us.
    """

    COMPLETED = "COMPLETED"
    REFUSED = "REFUSED"
    FAILED = "FAILED"
    TRUNCATED = "TRUNCATED"


class RunnerOutcome(StrEnum):
    """How a tool process ended. Only EXITED means it finished by itself."""

    EXITED = "EXITED"
    TIMED_OUT = "TIMED_OUT"
    OUTPUT_LIMIT = "OUTPUT_LIMIT"
    NOT_STARTED = "NOT_STARTED"


ALL_ENUMS: Final[dict[str, type[StrEnum]]] = {
    "ActionType": ActionType,
    "RiskLevel": RiskLevel,
    "ScanProfile": ScanProfile,
    "ReportFormat": ReportFormat,
    "AssessmentState": AssessmentState,
    "TaskStatus": TaskStatus,
    "ErrorCode": ErrorCode,
    "EvidenceType": EvidenceType,
    "ConfidenceStatus": ConfidenceStatus,
    "VerificationLevel": VerificationLevel,
    "Decision": Decision,
    "ExecutionStatus": ExecutionStatus,
    "SeverityRating": SeverityRating,
    "AgentRole": AgentRole,
    "ModelOutcome": ModelOutcome,
    "LoginType": LoginType,
    "SessionTokenSource": SessionTokenSource,
    "AuthenticationStatus": AuthenticationStatus,
    "SkillStatus": SkillStatus,
    "SkillCategory": SkillCategory,
    "ApplicationType": ApplicationType,
    "ParameterLocation": ParameterLocation,
    "ParameterType": ParameterType,
    "SourceType": SourceType,
    "StepOp": StepOp,
    "AssetKind": AssetKind,
    "AssetState": AssetState,
    "ScopeStatus": ScopeStatus,
    "EndpointSource": EndpointSource,
    "CveCheckStatus": CveCheckStatus,
    "RelationshipType": RelationshipType,
    "RelationshipBasis": RelationshipBasis,
    "ToolRunStatus": ToolRunStatus,
    "ToolCapability": ToolCapability,
    "GatewayOutcome": GatewayOutcome,
    "RunnerOutcome": RunnerOutcome,
}
