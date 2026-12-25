"""The only TUI module allowed to talk to the Application API."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from contracts.action import ActionIntent, Target
from contracts.api_models import (
    AssessmentDetail,
    AssessmentListResponse,
    AssetListResponse,
    AuditEventListResponse,
    AuditVerificationResult,
    CreateAssessmentRequest,
    EndpointListResponse,
    EventPage,
    EvidenceListResponse,
    EvidenceView,
    FindingListResponse,
    GenerateReportRequest,
    HypothesisListResponse,
    InventorySnapshot,
    LifecycleRequest,
    MappingSnapshot,
    MappingStage,
    OutboxMessage,
    PossibleCveResponse,
    ProbeActionRequest,
    ProbeResponse,
    ReadinessReport,
    ReportArtifactListResponse,
    ReportContent,
    RevokeAssessmentRequest,
    SystemHealth,
    WorkerTokenRequest,
    WorkerTokenResponse,
)
from contracts.assessment import (
    Assessment,
    AuthorizationGrant,
    AuthProfile,
    EngagementRules,
    EngagementTarget,
)
from contracts.audit import GENESIS_HASH, AuditEvent
from contracts.auth import credential_secret_ref, session_secret_ref
from contracts.enums import (
    ActionType,
    AssessmentState,
    AssetKind,
    ConfidenceStatus,
    Decision,
    LoginType,
    MappingStatus,
    SeverityRating,
    TaskStatus,
)
from contracts.finding import (
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
)
from contracts.policy import PolicyDecision
from contracts.proxy import ProxyExchange, ProxyTrafficList
from contracts.reporting import FindingReplay, ReportArtifact, ReportLimitation


class KairosClientError(RuntimeError):
    """A safe, non-secret API error suitable for display in the TUI."""


_ModelT = TypeVar("_ModelT", bound=BaseModel)
AUDIT_PAGE_SIZE = 500
MAX_AUDIT_EVENTS = 5000


def _transport_error(exc: httpx.HTTPError) -> KairosClientError:
    """Map transport failures to a message that cannot leak headers or tokens."""

    if isinstance(exc, httpx.TimeoutException):
        return KairosClientError("Application API request timed out")
    if isinstance(exc, httpx.ConnectError):
        return KairosClientError("Application API is unreachable (connection refused)")
    return KairosClientError(f"Application API transport error: {type(exc).__name__}")


class KairosClient(Protocol):
    """Typed boundary used by every Kairos screen."""

    def health(self) -> SystemHealth: ...

    def readiness(self) -> ReadinessReport: ...

    def list_assessments(self) -> AssessmentListResponse: ...

    def get_assessment(self, assessment_id: str) -> AssessmentDetail: ...

    def create_assessment(self, request: CreateAssessmentRequest) -> AssessmentDetail: ...

    def start(self, assessment_id: str) -> AssessmentDetail: ...

    def pause(self, assessment_id: str) -> AssessmentDetail: ...

    def resume(self, assessment_id: str) -> AssessmentDetail: ...

    def cancel(self, assessment_id: str) -> AssessmentDetail: ...

    def revoke(self, assessment_id: str, reason: str) -> AssessmentDetail: ...

    def issue_worker_token(
        self, assessment_id: str, scope: str, ttl_seconds: int
    ) -> WorkerTokenResponse: ...

    def policy_check(self, assessment_id: str, request: ProbeActionRequest) -> ProbeResponse: ...

    def list_evidence(self, assessment_id: str) -> EvidenceListResponse: ...

    def list_findings(self, assessment_id: str) -> FindingListResponse: ...

    def list_hypotheses(self, assessment_id: str) -> HypothesisListResponse: ...

    def get_finding_replay(self, assessment_id: str, finding_id: str) -> FindingReplay: ...

    def list_reports(self, assessment_id: str) -> ReportArtifactListResponse: ...

    def generate_report(
        self, assessment_id: str, request: GenerateReportRequest
    ) -> ReportArtifact: ...

    def get_report(self, assessment_id: str, report_id: str) -> ReportContent: ...

    def get_inventory(self, assessment_id: str) -> InventorySnapshot: ...

    def get_mapping(self, assessment_id: str) -> MappingSnapshot: ...

    def list_assets(
        self, assessment_id: str, *, kind: AssetKind, limit: int = 200
    ) -> AssetListResponse: ...

    def list_endpoints(self, assessment_id: str, *, limit: int = 500) -> EndpointListResponse: ...

    def list_possible_cves(self, assessment_id: str) -> PossibleCveResponse: ...

    def get_evidence(self, evidence_id: str) -> EvidenceView: ...

    def list_events(self, assessment_id: str, *, since_seq: int = 0) -> EventPage: ...

    def list_audit(self) -> AuditEventListResponse: ...

    def verify_audit(self) -> AuditVerificationResult: ...

    def list_proxy_traffic(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        assessment_id: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        decision: str | None = None,
        search: str | None = None,
    ) -> ProxyTrafficList: ...

    def get_proxy_traffic(self, exchange_id: str) -> ProxyExchange: ...

    def list_providers(self) -> dict[str, Any]: ...

    def create_provider(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    def update_provider(self, provider_id: str, payload: dict[str, Any]) -> dict[str, Any]: ...

    def delete_provider(self, provider_id: str) -> None: ...

    def test_provider(self, provider_id: str) -> dict[str, Any]: ...

    def discover_provider_models(self, provider_id: str) -> dict[str, Any]: ...

    def update_provider_routing(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    def stream_events(
        self, assessment_id: str, *, since_seq: int = 0
    ) -> AsyncIterator[OutboxMessage]: ...


def _token() -> str:
    value = os.environ.get("KAIROS_API_TOKEN")
    if value:
        return value
    path = Path(os.environ.get("KAIROS_API_TOKEN_FILE", ".kairos/api-token"))
    if path.is_file():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    raise KairosClientError("KAIROS_API_TOKEN or .kairos/api-token is required")


class HttpKairosClient:
    """HTTP/WebSocket implementation; never imports or starts a platform service."""

    def __init__(self, base_url: str, token: str, *, timeout: float = 10.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._client = httpx.Client(
            base_url=self._base_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )

    @classmethod
    def from_env(cls) -> HttpKairosClient:
        try:
            token = _token()
        except KairosClientError:
            # /health is public. Let the API report UNAUTHORIZED for protected
            # calls instead of crashing the shell before it can render anything.
            token = ""
        return cls(
            os.environ.get("KAIROS_API_URL", "http://127.0.0.1:8000"),
            token,
        )

    def close(self) -> None:
        self._client.close()

    def _get(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        try:
            response = self._get_with_retry(path, params=params)
        except httpx.HTTPError as exc:
            raise _transport_error(exc) from exc
        return self._payload(response)

    def _get_with_retry(self, path: str, *, params: dict[str, Any] | None = None) -> httpx.Response:
        try:
            return self._client.get(path, params=params)
        except httpx.RemoteProtocolError:
            # Retry once when a pooled keep-alive connection was closed by the server.
            return self._client.get(path, params=params)

    def _post(self, path: str, payload: Any = None) -> Any:
        try:
            response = self._client.post(path, json=payload)
        except httpx.HTTPError as exc:
            raise _transport_error(exc) from exc
        return self._payload(response)

    def _put(self, path: str, payload: Any = None) -> Any:
        try:
            response = self._client.put(path, json=payload)
        except httpx.HTTPError as exc:
            raise _transport_error(exc) from exc
        return self._payload(response)

    def _delete(self, path: str) -> None:
        try:
            response = self._client.delete(path)
        except httpx.HTTPError as exc:
            raise _transport_error(exc) from exc
        if response.status_code >= 400:
            self._payload(response)

    @staticmethod
    def _payload(response: httpx.Response) -> Any:
        if response.status_code >= 400:
            try:
                body = response.json()
                code = body.get("code", "API_ERROR") if isinstance(body, dict) else "API_ERROR"
                message = (
                    body.get("message", f"API returned {response.status_code}")
                    if isinstance(body, dict)
                    else f"API returned {response.status_code}"
                )
            except ValueError:
                code, message = "API_ERROR", f"API returned {response.status_code}"
            raise KairosClientError(f"{code}: {message}")
        try:
            return response.json()
        except ValueError as exc:
            raise KairosClientError("Application API returned invalid JSON") from exc

    @staticmethod
    def _validate(model: type[_ModelT], payload: Any) -> _ModelT:
        try:
            return model.model_validate(payload)
        except ValidationError as exc:
            raise KairosClientError(
                f"Application API returned an invalid {model.__name__} response"
            ) from exc

    def health(self) -> SystemHealth:
        return self._validate(SystemHealth, self._get("/health"))

    def readiness(self) -> ReadinessReport:
        # /readyz returns 503 with a valid ReadinessReport payload when not ready.
        try:
            response = self._get_with_retry("/readyz")
        except httpx.HTTPError as exc:
            raise _transport_error(exc) from exc
        if response.status_code not in (200, 503):
            return self._validate(ReadinessReport, self._payload(response))
        try:
            payload = response.json()
        except ValueError as exc:
            raise KairosClientError("Application API returned invalid JSON") from exc
        return self._validate(ReadinessReport, payload)

    def list_assessments(self) -> AssessmentListResponse:
        return self._validate(AssessmentListResponse, self._get("/assessments"))

    def get_assessment(self, assessment_id: str) -> AssessmentDetail:
        return self._validate(AssessmentDetail, self._get(f"/assessments/{assessment_id}"))

    def create_assessment(self, request: CreateAssessmentRequest) -> AssessmentDetail:
        return self._validate(
            AssessmentDetail, self._post("/assessments", request.model_dump(mode="json"))
        )

    def start(self, assessment_id: str) -> AssessmentDetail:
        return self._validate(AssessmentDetail, self._post(f"/assessments/{assessment_id}/start"))

    def pause(self, assessment_id: str) -> AssessmentDetail:
        return self._validate(
            AssessmentDetail,
            self._post(
                f"/assessments/{assessment_id}/pause", LifecycleRequest().model_dump(mode="json")
            ),
        )

    def resume(self, assessment_id: str) -> AssessmentDetail:
        return self._validate(
            AssessmentDetail,
            self._post(
                f"/assessments/{assessment_id}/resume", LifecycleRequest().model_dump(mode="json")
            ),
        )

    def cancel(self, assessment_id: str) -> AssessmentDetail:
        return self._validate(
            AssessmentDetail,
            self._post(
                f"/assessments/{assessment_id}/cancel", {"reason": "Cancelled in Kairos TUI"}
            ),
        )

    def revoke(self, assessment_id: str, reason: str) -> AssessmentDetail:
        return self._validate(
            AssessmentDetail,
            self._post(
                f"/assessments/{assessment_id}/revoke",
                RevokeAssessmentRequest(reason=reason).model_dump(mode="json"),
            ),
        )

    def issue_worker_token(
        self, assessment_id: str, scope: str, ttl_seconds: int
    ) -> WorkerTokenResponse:
        return self._validate(
            WorkerTokenResponse,
            self._post(
                f"/assessments/{assessment_id}/worker-token",
                WorkerTokenRequest(scope=scope, ttl_seconds=ttl_seconds).model_dump(mode="json"),
            ),
        )

    def policy_check(self, assessment_id: str, request: ProbeActionRequest) -> ProbeResponse:
        return self._validate(
            ProbeResponse,
            self._post(
                f"/assessments/{assessment_id}/policy-check", request.model_dump(mode="json")
            ),
        )

    def list_evidence(self, assessment_id: str) -> EvidenceListResponse:
        return self._validate(
            EvidenceListResponse, self._get(f"/assessments/{assessment_id}/evidence")
        )

    def list_findings(self, assessment_id: str) -> FindingListResponse:
        return self._validate(
            FindingListResponse, self._get(f"/assessments/{assessment_id}/findings")
        )

    def list_hypotheses(self, assessment_id: str) -> HypothesisListResponse:
        return self._validate(
            HypothesisListResponse, self._get(f"/assessments/{assessment_id}/hypotheses")
        )

    def get_finding_replay(self, assessment_id: str, finding_id: str) -> FindingReplay:
        return self._validate(
            FindingReplay,
            self._get(f"/assessments/{assessment_id}/findings/{finding_id}/replay"),
        )

    def list_reports(self, assessment_id: str) -> ReportArtifactListResponse:
        return self._validate(
            ReportArtifactListResponse, self._get(f"/assessments/{assessment_id}/reports")
        )

    def generate_report(self, assessment_id: str, request: GenerateReportRequest) -> ReportArtifact:
        return self._validate(
            ReportArtifact,
            self._post(f"/assessments/{assessment_id}/reports", request.model_dump(mode="json")),
        )

    def get_report(self, assessment_id: str, report_id: str) -> ReportContent:
        return self._validate(
            ReportContent,
            self._get(f"/assessments/{assessment_id}/reports/{report_id}"),
        )

    def get_inventory(self, assessment_id: str) -> InventorySnapshot:
        return self._validate(
            InventorySnapshot, self._get(f"/assessments/{assessment_id}/inventory")
        )

    def get_mapping(self, assessment_id: str) -> MappingSnapshot:
        return self._validate(MappingSnapshot, self._get(f"/assessments/{assessment_id}/mapping"))

    def list_assets(
        self, assessment_id: str, *, kind: AssetKind, limit: int = 200
    ) -> AssetListResponse:
        return self._validate(
            AssetListResponse,
            self._get(
                f"/assessments/{assessment_id}/assets",
                params={"kind": kind.value, "limit": limit},
            ),
        )

    def list_endpoints(self, assessment_id: str, *, limit: int = 500) -> EndpointListResponse:
        return self._validate(
            EndpointListResponse,
            self._get(f"/assessments/{assessment_id}/endpoints", params={"limit": limit}),
        )

    def list_possible_cves(self, assessment_id: str) -> PossibleCveResponse:
        return self._validate(
            PossibleCveResponse, self._get(f"/assessments/{assessment_id}/possible-cves")
        )

    def get_evidence(self, evidence_id: str) -> EvidenceView:
        return self._validate(EvidenceView, self._get(f"/evidence/{evidence_id}"))

    def list_events(self, assessment_id: str, *, since_seq: int = 0) -> EventPage:
        return self._validate(
            EventPage,
            self._get(f"/assessments/{assessment_id}/events", params={"since_seq": since_seq}),
        )

    def list_audit(self) -> AuditEventListResponse:
        items: list[AuditEvent] = []
        total = 0
        chain_valid = True
        offset = 0
        while True:
            page = self._validate(
                AuditEventListResponse,
                self._get("/audit", params={"limit": AUDIT_PAGE_SIZE, "offset": offset}),
            )
            items.extend(page.items)
            total = page.total
            chain_valid = chain_valid and page.chain_valid
            offset += len(page.items)
            if offset >= total or not page.items or len(items) >= MAX_AUDIT_EVENTS:
                break
        return AuditEventListResponse(items=items, total=total, chain_valid=chain_valid)

    def verify_audit(self) -> AuditVerificationResult:
        return self._validate(AuditVerificationResult, self._post("/audit/verify"))

    def list_proxy_traffic(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        assessment_id: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        decision: str | None = None,
        search: str | None = None,
    ) -> ProxyTrafficList:
        """List captured proxy exchanges from the Application API with server-side filters."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if assessment_id:
            params["assessment_id"] = assessment_id
        if method:
            params["method"] = method.upper()
        if status_code is not None:
            params["status_code"] = status_code
        if decision:
            params["decision"] = decision.upper()
        if search:
            params["search"] = search
        return self._validate(
            ProxyTrafficList,
            self._get("/proxy/traffic", params=params),
        )

    def get_proxy_traffic(self, exchange_id: str) -> ProxyExchange:
        """Return the full request/response for one captured exchange via the API."""
        return self._validate(ProxyExchange, self._get(f"/proxy/traffic/{exchange_id}"))

    def list_providers(self) -> dict[str, Any]:
        return dict(self._get("/providers"))

    def create_provider(self, payload: dict[str, Any]) -> dict[str, Any]:
        return dict(self._post("/providers", payload))

    def update_provider(self, provider_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return dict(self._put(f"/providers/{provider_id}", payload))

    def delete_provider(self, provider_id: str) -> None:
        self._delete(f"/providers/{provider_id}")

    def test_provider(self, provider_id: str) -> dict[str, Any]:
        return dict(self._post(f"/providers/{provider_id}/test"))

    def discover_provider_models(self, provider_id: str) -> dict[str, Any]:
        return dict(self._post(f"/providers/{provider_id}/discover"))

    def update_provider_routing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return dict(self._put("/providers/routing/default", payload))

    async def stream_events(
        self, assessment_id: str, *, since_seq: int = 0
    ) -> AsyncIterator[OutboxMessage]:
        from websockets.asyncio.client import connect

        websocket_url = self._base_url.replace("https://", "wss://").replace("http://", "ws://")
        url = f"{websocket_url}/assessments/{assessment_id}/events?since_seq={since_seq}"
        # In a header, because servers and proxies write URLs to their logs.
        headers = {"Authorization": f"Bearer {self._token}"}
        try:
            async with connect(url, additional_headers=headers) as websocket:
                while True:
                    raw = await websocket.recv()
                    payload = json.loads(str(raw))
                    yield self._validate(OutboxMessage, payload)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise KairosClientError(f"Event stream interrupted: {type(exc).__name__}") from exc


class FakeKairosClient:
    """Deterministic in-memory client for headless checks and screen tests."""

    def __init__(self) -> None:
        self._details: dict[str, AssessmentDetail] = {}
        self._events: dict[str, list[OutboxMessage]] = {}
        self._seq: dict[str, int] = {}
        self._audit_events: list[AuditEvent] = []
        self._inventory: dict[str, InventorySnapshot] = {}
        self._reports: dict[str, list[tuple[ReportArtifact, ReportContent]]] = {}
        self._findings: dict[str, list[Finding]] = {}
        self._proxy_exchanges: list[ProxyExchange] = []
        self._providers: dict[str, dict[str, Any]] = {}
        self._routing: dict[str, Any] = {
            "default_provider_id": None,
            "default_model_id": None,
            "task_models": {},
            "explicit_fallbacks": [],
        }
        self._next = 0

    @classmethod
    def demo(cls) -> FakeKairosClient:
        client = cls()
        now = datetime.now(UTC)
        detail = client.create(
            CreateAssessmentRequest(
                name="Aegis Shop baseline",
                target_origins=["http://aegis-shop:8000"],
                allowed_paths=["/"],
                approved_by="security-owner",
                expires_at=now + timedelta(hours=1),
            )
        )
        client.start(detail.assessment.assessment_id)
        assessment_id = detail.assessment.assessment_id
        client._append_audit(
            event_type="POLICY_DECISION",
            action="tool_grant",
            assessment_id=assessment_id,
            actor="tool-gateway",
            decision="ALLOW",
            policy_version="policy-1.0.0",
            payload={"tool_id": "httpx", "decision_id": "dec_fakegrant1", "reasons": []},
        )
        client._append_audit(
            event_type="POLICY_DECISION",
            action="tool_egress",
            assessment_id=assessment_id,
            actor="tool-gateway",
            decision="ALLOW",
            policy_version="policy-1.0.0",
            payload={
                "question": {
                    "web": {
                        "method": "GET",
                        "scheme": "http",
                        "host": "aegis-shop",
                        "port": 8000,
                        "path": "/",
                        "resolved_ips": ["172.18.0.6"],
                    }
                },
                "grant_id": "grt_fakehttpx1",
                "tool_id": "httpx",
                "decision_id": "dec_fakeegress1",
                "reasons": [],
            },
        )
        client._append_audit(
            event_type="POLICY_DECISION",
            action="tool_egress",
            assessment_id=assessment_id,
            actor="tool-gateway",
            decision="DENY",
            policy_version="policy-1.0.0",
            payload={
                "question": {"dns": {"name": "outside.example", "record_type": "A"}},
                "grant_id": "grt_fakednsx1",
                "tool_id": "dnsx",
                "decision_id": "dec_fakednsdeny1",
                "reasons": ["SCOPE_VIOLATION: outside discovery scope"],
            },
        )
        client._append_audit(
            event_type="GATEWAY_RESULT",
            action="tool_egress",
            assessment_id=assessment_id,
            actor="tool-gateway",
            payload={
                "decision_id": "dec_fakeegress1",
                "outcome": "COMPLETED",
                "http_status": 200,
                "bytes_received": 512,
                "connected_ip": "172.18.0.6",
                "duration_ms": 42,
                "grant_id": "grt_fakehttpx1",
            },
        )
        client._append_audit(
            event_type="TOOL_RUN_FINISHED",
            action="tool_run",
            assessment_id=assessment_id,
            actor="tool-runner",
            payload={
                "tool_run_id": "trn_fakehttpx1",
                "tool_id": "httpx",
                "status": "SUCCEEDED",
                "output_sha256": "a" * 64,
                "grant_id": "grt_fakehttpx1",
                "assets": 2,
                "observations": 2,
                "relationships": 1,
            },
        )
        client._findings[assessment_id] = [
            Finding(
                finding_id=f"fnd_fake_{assessment_id}",
                assessment_id=assessment_id,
                title="Demo reflected value (fake client)",
                classification=FindingClassification(
                    cwe="CWE-79", owasp_category="A03:2021 - Injection"
                ),
                severity=FindingSeverity(
                    rating=SeverityRating.MEDIUM,
                    score=5.3,
                    cvss_version="4.0",
                    rationale="Fake demo finding for offline verification.",
                ),
                confidence=FindingConfidence(status=ConfidenceStatus.PROBABLE, score=65.0),
                affected=FindingAffected(url="http://aegis-shop:8000/", method="GET"),
                proof=FindingProof(evidence_refs=["ev_fake_001"], verified=False),
                remediation=FindingRemediation(summary="Encode reflected values."),
            )
        ]
        return client

    def create(self, request: CreateAssessmentRequest) -> AssessmentDetail:
        self._next += 1
        assessment_id = f"asmt_fake{self._next:04d}"
        now = datetime.now(UTC)
        rules = EngagementRules(
            engagement_id=request.engagement_id or f"eng_fake{self._next:04d}",
            target=EngagementTarget(
                origins=request.target_origins,
                allowed_paths=request.allowed_paths,
                excluded_paths=request.excluded_paths,
            ),
            authorization=AuthorizationGrant(
                approved=True,
                approved_by=request.approved_by,
                expires_at=request.expires_at,
            ),
            constraints=request.constraints,
            allowed_action_types=list(ActionType),
            permitted_profiles=list(request.permitted_profiles),
            allow_wildcard_origins=request.allow_wildcard_origins,
            allow_private_ranges=request.allow_private_ranges,
            allowed_private_cidrs=list(request.allowed_private_cidrs),
            scan_profile=request.scan_profile,
            allow_weaponized=request.allow_weaponized,
            discovery=request.discovery,
            notes=request.notes,
            program_name=request.program_name,
            authorization_source=request.authorization_source,
            program_policy_reference=request.program_policy_reference,
            evidence_of_authorization=request.evidence_of_authorization,
            engagement_type=request.engagement_type,
        )
        assessment = Assessment(
            assessment_id=assessment_id,
            name=request.name,
            state=AssessmentState.CREATED,
            engagement_id=rules.engagement_id,
            created_at=now,
            updated_at=now,
        )
        profiles: list[AuthProfile] = []
        for profile in request.auth_profiles:
            profiles.append(
                AuthProfile(
                    profile_id=profile.profile_id,
                    assessment_id=assessment_id,
                    name=profile.name,
                    role=profile.role,
                    login_type=profile.login_type,
                    username_secret_ref=(
                        credential_secret_ref(assessment_id, profile.profile_id, "username")
                        if profile.login_type is not LoginType.NONE
                        else None
                    ),
                    password_secret_ref=(
                        credential_secret_ref(assessment_id, profile.profile_id, "password")
                        if profile.login_type is not LoginType.NONE
                        else None
                    ),
                    login_url=profile.login_url,
                    session_probe_path=profile.session_probe_path,
                    login_method=profile.login_method,
                    username_field=profile.username_field,
                    password_field=profile.password_field,
                    success_statuses=profile.success_statuses,
                    session_token_source=profile.session_token_source,
                    session_token_name=profile.session_token_name,
                    session_header=profile.session_header,
                    session_header_template=profile.session_header_template,
                    session_secret_ref=(
                        session_secret_ref(assessment_id, profile.profile_id)
                        if profile.login_type is not LoginType.NONE
                        else None
                    ),
                    probe_method=profile.probe_method,
                    probe_expected_statuses=profile.probe_expected_statuses,
                    identity_json_path=profile.identity_json_path,
                    identity_secret_ref=(
                        credential_secret_ref(assessment_id, profile.profile_id, "username")
                        if profile.identity_json_path is not None
                        else None
                    ),
                )
            )
        detail = AssessmentDetail(
            assessment=assessment,
            rules=rules,
            paused=False,
            auth_profiles=profiles,
        )
        self._details[assessment_id] = detail
        self._events[assessment_id] = []
        self._seq[assessment_id] = 0
        self._emit(assessment_id, "ASSESSMENT_CREATED", {"state": "CREATED"})
        return detail

    def _require(self, assessment_id: str) -> AssessmentDetail:
        detail = self._details.get(assessment_id)
        if detail is None:
            raise KairosClientError(f"assessment {assessment_id!r} does not exist")
        return detail

    def _emit(self, assessment_id: str, event_type: str, payload: dict[str, Any]) -> None:
        self._seq[assessment_id] += 1
        self._events.setdefault(assessment_id, []).append(
            OutboxMessage(
                event_id=f"evt_fake_{assessment_id}_{self._seq[assessment_id]}",
                assessment_id=assessment_id,
                seq=self._seq[assessment_id],
                event_type=event_type,
                payload=payload,
                created_at=datetime.now(UTC),
            )
        )

    def _update(
        self,
        assessment_id: str,
        *,
        state: AssessmentState | None = None,
        paused: bool | None = None,
    ) -> AssessmentDetail:
        detail = self._require(assessment_id)
        changes: dict[str, Any] = {}
        if state is not None:
            changes["assessment"] = detail.assessment.model_copy(
                update={"state": state, "updated_at": datetime.now(UTC)}
            )
        if paused is not None:
            changes["paused"] = paused
        updated = detail.model_copy(update=changes)
        self._details[assessment_id] = updated
        return updated

    def health(self) -> SystemHealth:
        return SystemHealth(
            status="ok",
            database_ok=True,
            object_store_ok=True,
            egress_proxy_ok=True,
            workflow_engine="fake",
            tool_runner_online=False,
            audit_event_count=len(self._audit_events),
            active_assessments=len(self._details),
        )

    def readiness(self) -> ReadinessReport:
        return ReadinessReport(
            status="ready",
            ready=True,
            checks={
                "database": True,
                "audit_chain": True,
                "object_store": True,
                "egress_proxy": True,
            },
        )

    def list_assessments(self) -> AssessmentListResponse:
        from contracts.api_models import AssessmentSummary

        items = [
            AssessmentSummary(
                assessment=detail.assessment,
                origins=list(detail.rules.target.origins),
                paused=detail.paused,
                task_count=len(detail.tasks),
                evidence_count=len(detail.evidence),
                finding_count=len(self._findings.get(detail.assessment.assessment_id, [])),
                requests_used=detail.requests_used,
                max_total_requests=detail.rules.constraints.max_total_requests,
            )
            for detail in self._details.values()
        ]
        return AssessmentListResponse(items=items, total=len(items))

    def get_assessment(self, assessment_id: str) -> AssessmentDetail:
        return self._require(assessment_id)

    def create_assessment(self, request: CreateAssessmentRequest) -> AssessmentDetail:
        return self.create(request)

    def start(self, assessment_id: str) -> AssessmentDetail:
        self._require(assessment_id)
        detail = self._update(assessment_id, state=AssessmentState.PREFLIGHT)
        self._emit(
            assessment_id, "ASSESSMENT_STATE_CHANGED", {"from": "CREATED", "to": "PREFLIGHT"}
        )
        return detail

    def pause(self, assessment_id: str) -> AssessmentDetail:
        self._require(assessment_id)
        detail = self._update(assessment_id, paused=True)
        self._emit(assessment_id, "ASSESSMENT_PAUSED", {})
        return detail

    def resume(self, assessment_id: str) -> AssessmentDetail:
        self._require(assessment_id)
        detail = self._update(assessment_id, paused=False)
        self._emit(assessment_id, "ASSESSMENT_RESUMED", {})
        return detail

    def cancel(self, assessment_id: str) -> AssessmentDetail:
        self._require(assessment_id)
        detail = self._update(assessment_id, state=AssessmentState.CANCELLED, paused=False)
        self._emit(assessment_id, "ASSESSMENT_CANCELLED", {"reason": "Cancelled in Kairos TUI"})
        return detail

    def revoke(self, assessment_id: str, reason: str) -> AssessmentDetail:
        self._require(assessment_id)
        detail = self._update(assessment_id, state=AssessmentState.CANCELLED, paused=False)
        self._emit(assessment_id, "ASSESSMENT_REVOKED", {"reason": reason})
        return detail

    def issue_worker_token(
        self, assessment_id: str, scope: str, ttl_seconds: int
    ) -> WorkerTokenResponse:
        self._require(assessment_id)
        expires = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        token = f"fake-worker-token-{assessment_id}-{uuid.uuid4().hex[:12]}"
        return WorkerTokenResponse(
            token=token,
            grant_id=f"wtok_fake_{uuid.uuid4().hex[:12]}",
            scope=scope,
            expires_at=expires.isoformat(),
        )

    def policy_check(self, assessment_id: str, request: ProbeActionRequest) -> ProbeResponse:
        detail = self._require(assessment_id)
        origin = request.origin in detail.rules.target.origins
        decision = PolicyDecision(
            decision_id=f"dec_fake_{assessment_id}_{self._seq[assessment_id] + 1}",
            intent_id=f"act_fake_{assessment_id}_{self._seq[assessment_id] + 1}",
            assessment_id=assessment_id,
            decision=Decision.ALLOW if origin else Decision.DENY,
            reasons=["WITHIN_SCOPE: fake decision"]
            if origin
            else ["SCOPE_VIOLATION: fake decision"],
            policy_version="fake-1.0.0",
            decided_at=datetime.now(UTC),
        )
        self._emit(
            assessment_id,
            "POLICY_DECISION",
            {"decision": decision.decision.value, "reasons": list(decision.reasons)},
        )
        intent = ActionIntent(
            action_id=decision.intent_id,
            assessment_id=assessment_id,
            task_id=f"tsk_fake_{assessment_id}",
            action_type=ActionType.HTTP_REQUEST,
            target=Target(origin=request.origin, path=request.path, method=request.method),
            auth_profile=request.auth_profile,
            risk_level=request.risk_level,
            purpose=request.purpose,
            expected_evidence=["http_exchange"],
        )
        return ProbeResponse(intent=intent, decision=decision)

    def list_evidence(self, assessment_id: str) -> EvidenceListResponse:
        self._require(assessment_id)
        detail = self._details[assessment_id]
        return EvidenceListResponse(items=list(detail.evidence), total=len(detail.evidence))

    def list_findings(self, assessment_id: str) -> FindingListResponse:
        self._require(assessment_id)
        items = self._findings.get(assessment_id, [])
        return FindingListResponse(items=items, total=len(items))

    def list_hypotheses(self, assessment_id: str) -> HypothesisListResponse:
        self._require(assessment_id)
        return HypothesisListResponse(items=[], total=0)

    def get_finding_replay(self, assessment_id: str, finding_id: str) -> FindingReplay:
        self._require(assessment_id)
        finding = next(
            (
                item
                for item in self._findings.get(assessment_id, [])
                if item.finding_id == finding_id
            ),
            None,
        )
        if finding is None:
            raise KairosClientError(f"finding {finding_id!r} does not exist in the fake client")
        return FindingReplay(
            finding=finding,
            assessment_id=assessment_id,
            generated_at=datetime.now(UTC),
            assessment_state=self._details[assessment_id].assessment.state,
            exchanges=[],
            validations=[],
            limitations=[
                ReportLimitation(
                    code="FAKE_CLIENT",
                    message="Generated by FakeKairosClient for offline verification.",
                )
            ],
        )

    def list_reports(self, assessment_id: str) -> ReportArtifactListResponse:
        self._require(assessment_id)
        items = [artifact for artifact, _ in self._reports.get(assessment_id, [])]
        return ReportArtifactListResponse(items=items, total=len(items))

    def generate_report(self, assessment_id: str, request: GenerateReportRequest) -> ReportArtifact:
        detail = self._require(assessment_id)
        existing = self._reports.setdefault(assessment_id, [])
        version = len(existing) + 1
        report_id = f"rpt_fake{self._next:04d}_{version}"
        body = json.dumps(
            {
                "report_id": report_id,
                "assessment_id": assessment_id,
                "state": detail.assessment.state.value,
                "complete": False,
                "limitations": [
                    {
                        "code": "FAKE_CLIENT",
                        "message": "Generated by FakeKairosClient for offline verification.",
                    }
                ],
                "format": request.format.value,
            },
            indent=2,
            sort_keys=True,
        )
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        artifact = ReportArtifact(
            report_id=report_id,
            assessment_id=assessment_id,
            format=request.format,
            object_ref=f"object://reports/{assessment_id}/{report_id}",
            sha256=digest,
            version=version,
            created_at=datetime.now(UTC),
        )
        content_type_map = {
            "JSON": "application/json",
            "SARIF": "application/sarif+json",
            "MARKDOWN": "text/markdown",
            "HTML": "text/html",
            "PDF": "application/pdf",
        }
        content = ReportContent(
            artifact=artifact,
            content_type=content_type_map.get(request.format.value, "application/octet-stream"),
            content=body,
            content_encoding="utf-8",
            integrity_verified=True,
        )
        existing.append((artifact, content))
        self._emit(
            assessment_id,
            "REPORT_GENERATED",
            {"report_id": report_id, "format": request.format.value, "version": version},
        )
        return artifact

    def get_report(self, assessment_id: str, report_id: str) -> ReportContent:
        self._require(assessment_id)
        for artifact, content in self._reports.get(assessment_id, []):
            if artifact.report_id == report_id:
                return content
        raise KairosClientError(f"report {report_id!r} does not exist in the fake client")

    def get_inventory(self, assessment_id: str) -> InventorySnapshot:
        self._require(assessment_id)
        return self._inventory.get(
            assessment_id,
            InventorySnapshot(assessment_id=assessment_id, routes=[], objects=[]),
        )

    def get_mapping(self, assessment_id: str) -> MappingSnapshot:
        """The fake client runs no tools, so requested mapping never gets further."""

        if self._require(assessment_id).rules.discovery is None:
            return MappingSnapshot(assessment_id=assessment_id, status=MappingStatus.NOT_REQUESTED)
        return MappingSnapshot(
            assessment_id=assessment_id,
            status=MappingStatus.WAITING,
            stages=[
                MappingStage(tool_id=tool_id, status=TaskStatus.PENDING)
                for tool_id in ("subfinder", "dnsx", "httpx", "katana")
            ],
        )

    def list_assets(
        self, assessment_id: str, *, kind: AssetKind, limit: int = 200
    ) -> AssetListResponse:
        self._require(assessment_id)
        return AssetListResponse(items=[], total=0)

    def list_endpoints(self, assessment_id: str, *, limit: int = 500) -> EndpointListResponse:
        self._require(assessment_id)
        return EndpointListResponse(items=[], total=0)

    def list_possible_cves(self, assessment_id: str) -> PossibleCveResponse:
        self._require(assessment_id)
        return PossibleCveResponse(assessment_id=assessment_id)

    def get_evidence(self, evidence_id: str) -> EvidenceView:
        raise KairosClientError(f"evidence {evidence_id!r} does not exist in the fake client")

    def list_events(self, assessment_id: str, *, since_seq: int = 0) -> EventPage:
        self._require(assessment_id)
        items = [item for item in self._events[assessment_id] if item.seq > since_seq]
        return EventPage(items=items, next_seq=max((item.seq for item in items), default=since_seq))

    def list_audit(self) -> AuditEventListResponse:
        return AuditEventListResponse(
            items=list(self._audit_events),
            total=len(self._audit_events),
            chain_valid=True,
        )

    def _append_audit(
        self,
        *,
        event_type: str,
        action: str,
        assessment_id: str | None = None,
        actor: str = "tool-gateway",
        decision: str | None = None,
        policy_version: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> AuditEvent:
        prev_hash = self._audit_events[-1].hash if self._audit_events else GENESIS_HASH
        timestamp = datetime.now(UTC)
        body = {
            "event_id": f"aud_fake_{len(self._audit_events) + 1:04d}",
            "assessment_id": assessment_id,
            "event_type": event_type,
            "actor": actor,
            "action": action,
            "decision": decision,
            "policy_version": policy_version,
            "payload": payload or {},
            "timestamp": timestamp.isoformat(),
            "prev_hash": prev_hash,
        }
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        event = AuditEvent.model_validate({**body, "hash": digest})
        self._audit_events.append(event)
        return event

    def verify_audit(self) -> AuditVerificationResult:
        return AuditVerificationResult(
            valid=True,
            total_events=len(self._audit_events),
            verified_events=len(self._audit_events),
        )

    def list_proxy_traffic(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        assessment_id: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        decision: str | None = None,
        search: str | None = None,
    ) -> ProxyTrafficList:
        needle = search.strip().lower() if search else ""
        items = [
            ex
            for ex in self._proxy_exchanges
            if (not assessment_id or ex.assessment_id == assessment_id)
            and (not method or ex.method.upper() == method.upper())
            and (status_code is None or ex.status_code == status_code)
            and (not decision or ex.decision.value.upper() == decision.upper())
            and (
                not needle
                or needle in ex.url.lower()
                or needle in ex.method.lower()
                or needle in (ex.error_code or "").lower()
                or needle in ex.assessment_id.lower()
            )
        ]
        page = items[offset : offset + limit]
        return ProxyTrafficList(items=page, total=len(items), limit=limit, offset=offset)

    def get_proxy_traffic(self, exchange_id: str) -> ProxyExchange:
        for exchange in self._proxy_exchanges:
            if exchange.exchange_id == exchange_id:
                return exchange
        raise KairosClientError(f"proxy exchange {exchange_id!r} does not exist in the fake client")

    def list_providers(self) -> dict[str, Any]:
        presets = [
            {
                "preset_id": "openai",
                "display_name": "OpenAI",
                "kind": "openai_compatible",
                "default_base_url": "https://api.openai.com/v1",
            },
            {
                "preset_id": "anthropic",
                "display_name": "Anthropic",
                "kind": "anthropic_native",
                "default_base_url": "https://api.anthropic.com/v1",
            },
            {
                "preset_id": "gemini",
                "display_name": "Google Gemini",
                "kind": "gemini_native",
                "default_base_url": "https://generativelanguage.googleapis.com/v1beta",
            },
            {
                "preset_id": "deepseek",
                "display_name": "DeepSeek",
                "kind": "openai_compatible",
                "default_base_url": "https://api.deepseek.com/v1",
            },
            {
                "preset_id": "nvidia",
                "display_name": "NVIDIA NIM",
                "kind": "openai_compatible",
                "default_base_url": "https://integrate.api.nvidia.com/v1",
            },
            {
                "preset_id": "groq",
                "display_name": "Groq",
                "kind": "openai_compatible",
                "default_base_url": "https://api.groq.com/openai/v1",
            },
            {
                "preset_id": "openrouter",
                "display_name": "OpenRouter",
                "kind": "openai_compatible",
                "default_base_url": "https://openrouter.ai/api/v1",
            },
            {
                "preset_id": "custom",
                "display_name": "Custom OpenAI-Compatible",
                "kind": "openai_compatible",
                "default_base_url": "",
            },
        ]
        return {
            "presets": presets,
            "providers": [dict(p) for p in self._providers.values()],
            "routing": dict(self._routing),
        }

    def create_provider(self, payload: dict[str, Any]) -> dict[str, Any]:
        pid = str(payload.get("provider_id") or "").strip().lower()
        if not pid:
            raise KairosClientError("provider_id is required")
        if pid in self._providers:
            raise KairosClientError(f"provider {pid!r} already exists")
        raw_key = str(payload.get("api_key") or "").strip()
        masked = (
            f"{raw_key[:3]}••••{raw_key[-4:]}"
            if len(raw_key) > 6
            else ("••••" if raw_key else None)
        )
        entry = {
            "provider_id": pid,
            "display_name": str(payload.get("display_name") or pid),
            "kind": str(payload.get("kind") or "openai_compatible"),
            "base_url": str(payload.get("base_url") or ""),
            "default_model": str(payload.get("default_model") or ""),
            "api_key_configured": bool(raw_key),
            "api_key_masked": masked,
            "enabled": bool(payload.get("enabled", True)),
            "available_models": [],
            "last_check_ok": None,
            "last_check_error": None,
            "last_checked_at": None,
        }
        self._providers[pid] = entry
        return dict(entry)

    def update_provider(self, provider_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        entry = self._providers.get(provider_id)
        if entry is None:
            raise KairosClientError(f"provider {provider_id!r} not found")
        for key in ("display_name", "base_url", "default_model", "enabled"):
            if key in payload and payload[key] is not None:
                entry[key] = payload[key]
        raw_key = str(payload.get("api_key") or "").strip()
        if raw_key:
            entry["api_key_configured"] = True
            entry["api_key_masked"] = (
                f"{raw_key[:3]}••••{raw_key[-4:]}" if len(raw_key) > 6 else "••••"
            )
        return dict(entry)

    def delete_provider(self, provider_id: str) -> None:
        if self._providers.pop(provider_id, None) is None:
            raise KairosClientError(f"provider {provider_id!r} not found")
        if self._routing.get("default_provider_id") == provider_id:
            self._routing["default_provider_id"] = None
            self._routing["default_model_id"] = None

    def test_provider(self, provider_id: str) -> dict[str, Any]:
        entry = self._providers.get(provider_id)
        if entry is None:
            raise KairosClientError(f"provider {provider_id!r} not found")
        raise KairosClientError("live provider testing is unavailable in offline fake mode")

    def discover_provider_models(self, provider_id: str) -> dict[str, Any]:
        entry = self._providers.get(provider_id)
        if entry is None:
            raise KairosClientError(f"provider {provider_id!r} not found")
        raise KairosClientError("live model discovery is unavailable in offline fake mode")

    def update_provider_routing(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._routing = {
            "default_provider_id": payload.get("default_provider_id"),
            "default_model_id": payload.get("default_model_id"),
            "task_models": dict(payload.get("task_models") or {}),
            "explicit_fallbacks": list(payload.get("explicit_fallbacks") or []),
        }
        return dict(self._routing)

    async def stream_events(
        self, assessment_id: str, *, since_seq: int = 0
    ) -> AsyncIterator[OutboxMessage]:
        for item in self.list_events(assessment_id, since_seq=since_seq).items:
            yield item
