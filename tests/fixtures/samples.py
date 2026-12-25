"""Canonical sample contracts used by golden-file and round-trip tests."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

from contracts.action import ActionIntent, Target
from contracts.asm import (
    Asset,
    AssetObservation,
    AssetRelationship,
    ToolRun,
    WebEndpoint,
    asset_id_for,
    endpoint_id_for,
    relationship_id_for,
)
from contracts.assessment import (
    Assessment,
    AuthorizationGrant,
    AuthProfile,
    DiscoveryScope,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
    ScopeEntry,
)
from contracts.audit import GENESIS_HASH, AuditEvent
from contracts.auth import AuthenticationResult
from contracts.base import ContractModel
from contracts.cve import CveFacts, CveRecord, VersionRange
from contracts.enums import (
    ActionType,
    AgentRole,
    ApplicationType,
    AssessmentState,
    AssetKind,
    AssetState,
    AuthenticationStatus,
    ConfidenceStatus,
    Decision,
    EndpointSource,
    EvidenceType,
    ExecutionStatus,
    GatewayOutcome,
    LoginType,
    ModelOutcome,
    ParameterLocation,
    ParameterType,
    RelationshipBasis,
    RelationshipType,
    ReportFormat,
    RiskLevel,
    RunnerOutcome,
    ScopeStatus,
    SessionTokenSource,
    SeverityRating,
    SkillCategory,
    SkillStatus,
    SourceType,
    StepOp,
    TaskStatus,
    ToolCapability,
    ToolRunStatus,
    VerificationLevel,
)
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import (
    DifferentialControl,
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
    Hypothesis,
    ValidationResult,
)
from contracts.gateway import (
    GatewayQuestion,
    GatewayResult,
    GatewaySession,
    GatewayVerdict,
    GatewayWebRequest,
)
from contracts.inventory import (
    InventoryForm,
    InventoryObject,
    InventoryParameter,
    InventoryRoute,
    InventorySnapshot,
)
from contracts.model import ModelRequest, ModelResponse
from contracts.policy import PolicyDecision
from contracts.reporting import (
    FindingReplay,
    ReplayEvidence,
    ReplaySupportingFile,
    ReportArtifact,
    ReportBundle,
    ReportLimitation,
)
from contracts.runner import (
    CrawlLimits,
    DnsAnswer,
    GatewayReport,
    PageAnswer,
    PageForm,
    ToolJob,
    ToolJobResult,
    ToolRecord,
    WebAnswer,
    WildcardProbe,
)
from contracts.skill import (
    SkillAccounts,
    SkillManifest,
    SkillMetadata,
    SkillProvenance,
    SkillQuality,
    SkillRequirements,
    SkillRisk,
    SkillSignature,
    SkillStep,
    SkillValidation,
    SkillWorkflow,
    SourceRef,
    TargetMatch,
)
from contracts.task import Task
from contracts.tool import ToolInstallCheck, ToolKind, ToolManifest

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
LATER = datetime(2026, 12, 31, 23, 59, tzinfo=UTC)
ORIGIN = "https://shop.example.test:443"
HASH_A = "a" * 64
HASH_B = "b" * 64


def sample_assessment() -> Assessment:
    return Assessment(
        assessment_id="asmt_001",
        name="Aegis Shop baseline",
        state=AssessmentState.AUTHORIZED,
        engagement_id="eng_001",
        created_at=NOW,
        updated_at=NOW,
    )


# Tests that use a public address need an engagement that may reach one.
REAL_WORLD_PROOF: dict[str, Any] = {
    "engagement_type": "REAL_WORLD",
    "program_name": "Northwind bug bounty",
    "authorization_source": "HackerOne",
    "evidence_of_authorization": "https://hackerone.com/northwind",
}


def sample_engagement_rules() -> EngagementRules:
    return EngagementRules(
        engagement_id="eng_001",
        target=EngagementTarget(
            origins=[ORIGIN],
            allowed_paths=["/", "/api/"],
            excluded_paths=["/admin", "/api/billing/live"],
        ),
        authorization=AuthorizationGrant(
            approved=True,
            approved_by="security-owner",
            expires_at=LATER,
        ),
        constraints=EngagementConstraints(
            max_requests_per_second=3,
            max_concurrent_requests=5,
            max_total_requests=10_000,
            destructive_testing=False,
            state_modification=False,
            allowed_categories=["reconnaissance", "authorization"],
            prohibited_categories=["denial_of_service", "persistence"],
        ),
        permitted_profiles=["anonymous", "user_a", "user_b"],
        notes="Lab engagement only.",
    )


def sample_scope_entry() -> ScopeEntry:
    return ScopeEntry(
        scope_id="scope_001",
        assessment_id="asmt_001",
        origin=ORIGIN,
        path="/api/",
        methods=["GET", "POST"],
    )


def sample_auth_profile() -> AuthProfile:
    return AuthProfile(
        profile_id="user_a",
        assessment_id="asmt_001",
        name="Primary test user",
        role="user",
        login_type=LoginType.UI_FORM,
        username_secret_ref="secret://assessments/asmt_001/user_a/username",
        password_secret_ref="secret://assessments/asmt_001/user_a/password",
        login_url=f"{ORIGIN}/login",
        session_probe_path="/api/me",
        login_method="POST",
        username_field="username",
        password_field="password",
        session_token_source=SessionTokenSource.COOKIE,
        session_token_name="aegis_session",
        session_header="cookie",
        session_header_template="{value}",
        session_secret_ref="secret://assessments/asmt_001/user_a/session",
        identity_json_path="$.user",
        identity_secret_ref="secret://assessments/asmt_001/user_a/username",
    )


def sample_task() -> Task:
    return Task(
        task_id="task_001",
        assessment_id="asmt_001",
        status=TaskStatus.QUEUED,
        objective="Test object-level authorization on the orders API.",
        skill_ref="web.authz.object-access@1.0.0",
        auth_profile_id="user_a",
        risk_level=RiskLevel.CONTROLLED,
        expected_evidence=[EvidenceType.HTTP_EXCHANGE, EvidenceType.VALIDATION_CONTROL],
        created_at=NOW,
        updated_at=NOW,
    )


def sample_target() -> Target:
    return Target(origin=ORIGIN, path="/api/orders/ord_001", method="GET")


def sample_action_intent() -> ActionIntent:
    return ActionIntent(
        action_id="action_001",
        assessment_id="asmt_001",
        task_id="task_001",
        action_type=ActionType.HTTP_REQUEST,
        target=sample_target(),
        auth_profile="user_a",
        skill_ref="web.authz.object-access@1.0.0",
        risk_level=RiskLevel.LOW,
        purpose="Replay the owner request under a second user session.",
        expected_evidence=["request_response_pair", "ownership_context"],
        max_attempts=2,
        timeout_seconds=15,
        scope_reference="scope_001",
        body_secret_refs={"username": "secret://assessments/asmt_001/user_a/username"},
        header_secret_refs={"cookie": "secret://assessments/asmt_001/user_a/session"},
        header_templates={"cookie": "{value}"},
    )


def sample_policy_decision() -> PolicyDecision:
    return PolicyDecision(
        decision_id="decision_001",
        intent_id="action_001",
        assessment_id="asmt_001",
        decision=Decision.ALLOW,
        reasons=["origin is in scope", "path is allowed", "authorization is current"],
        policy_version="policy-1.0",
        decided_at=NOW,
    )


def sample_execution_result() -> ExecutionResult:
    return ExecutionResult(
        execution_id="exec_001",
        action_id="action_001",
        assessment_id="asmt_001",
        task_id="task_001",
        status=ExecutionStatus.SUCCEEDED,
        started_at=NOW,
        finished_at=NOW,
        http_status=200,
        request_ref="object://assessments/asmt_001/requests/req_001",
        response_ref="object://assessments/asmt_001/responses/resp_001",
        evidence_refs=["ev_001"],
        worker_id="worker_http_1",
        metadata={"headers": {"content_type": "application/json"}, "attempt": 1},
    )


def sample_evidence() -> Evidence:
    return Evidence(
        evidence_id="ev_001",
        assessment_id="asmt_001",
        task_id="task_001",
        type=EvidenceType.HTTP_EXCHANGE,
        target={"url": f"{ORIGIN}/api/orders/ord_001", "method": "GET"},
        context={
            "auth_profile": "user_b",
            "skill_id": "web.authz.object-access",
            "skill_version": "1.0.0",
        },
        artifacts={
            "request_ref": "object://assessments/asmt_001/requests/req_001",
            "response_ref": "object://assessments/asmt_001/responses/resp_001",
        },
        integrity={"request_hash": HASH_A, "response_hash": HASH_B},
        observed_at=NOW,
        redacted_ref="object://assessments/asmt_001/redacted/req_001",
    )


def sample_hypothesis() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="hyp_001",
        assessment_id="asmt_001",
        task_id="task_001",
        statement="A second user can read another user's order by changing the order id.",
        status=ConfidenceStatus.SUSPECTED,
        evidence_refs=["ev_001"],
        skill_ref="web.authz.object-access@1.0.0",
        created_at=NOW,
    )


def sample_finding() -> Finding:
    return Finding(
        finding_id="finding_001",
        assessment_id="asmt_001",
        title="Object-level authorization bypass on GET /api/orders/{id}",
        classification=FindingClassification(cwe="CWE-639", owasp_category="API1:2023"),
        severity=FindingSeverity(
            rating=SeverityRating.HIGH,
            cvss_version="3.1",
            score=7.5,
            rationale="Cross-user read of order records exposes personal data.",
        ),
        confidence=FindingConfidence(status=ConfidenceStatus.PROBABLE, score=80),
        affected=FindingAffected(
            url=f"{ORIGIN}/api/orders/ord_001",
            method="GET",
            parameter="id",
        ),
        proof=FindingProof(
            evidence_refs=["ev_001", "ev_002"],
            reproduction_steps=[
                "Authenticate as user_a and request the owner order.",
                "Authenticate as user_b and request the same order id.",
            ],
            verified=False,
        ),
        remediation=FindingRemediation(
            summary="Enforce object ownership checks on every order read.",
        ),
    )


def sample_differential_control() -> DifferentialControl:
    return DifferentialControl(
        candidate_id="fnd_001",
        assessment_id="asmt_001",
        check_id="reflected_xss",
        test_evidence_ref="ev_001",
        control_evidence_ref="ev_002",
        marker="<kx0123456789abcdef>",
        parameter="q",
    )


def sample_validation_result() -> ValidationResult:
    return ValidationResult(
        candidate_id="hyp_001",
        validator="authz-validator@1.0.0",
        checks={"owner_baseline": True, "unauthorized_access": True, "repeatable": True},
        markers_matched=["order_id", "email"],
        evidence_refs=["ev_001", "ev_002"],
        verdict=ConfidenceStatus.PROBABLE,
        reasons=["differential reproduced with two isolated sessions"],
    )


def sample_audit_event() -> AuditEvent:
    return AuditEvent(
        event_id="audit_001",
        assessment_id="asmt_001",
        event_type="POLICY_APPROVED",
        actor="policy_engine",
        action="evaluate_action",
        decision="ALLOW",
        policy_version="policy-1.0",
        payload={"intent_id": "action_001", "reasons": ["origin in scope", "path allowed"]},
        timestamp=NOW,
        prev_hash=GENESIS_HASH,
        hash=HASH_A,
    )


def sample_model_request() -> ModelRequest:
    return ModelRequest(
        request_id="req_001",
        assessment_id="asmt_001",
        task_id="task_001",
        agent_role=AgentRole.TESTER,
        prompt_id="authz_analysis",
        prompt_version="1.0.0",
        capability_requirements=["structured_output", "reasoning"],
        system_context_ref="object://prompts/authz_analysis/system.md",
        untrusted_context_refs=["object://evidence/ev_001/redacted.txt"],
        response_schema_name="Hypothesis",
        metadata={"trace_id": "trace_001"},
    )


def sample_model_response() -> ModelResponse:
    return ModelResponse(
        response_id="resp_001",
        request_id="req_001",
        model_profile="deepseek_fast",
        model_id="deepseek-flash",
        structured_output={
            "statement": "A second user can read another user's order.",
            "confidence": "suspected",
            "evidence_refs": ["ev_001"],
        },
        input_tokens=512,
        output_tokens=96,
        latency_ms=840,
        finish_reason="stop",
        outcome=ModelOutcome.SUCCESS,
    )


def sample_skill_manifest() -> SkillManifest:
    return SkillManifest(
        metadata=SkillMetadata(
            skill_id="web.authz.object-access",
            name="Object-level authorization testing",
            version="1.0.0",
            category=SkillCategory.AUTHORIZATION,
            status=SkillStatus.APPROVED,
            author="team-a",
        ),
        target_match=TargetMatch(
            application_types=[ApplicationType.WEB, ApplicationType.API],
            required_features=["authenticated_access"],
        ),
        requirements=SkillRequirements(
            tools=["http_client", "browser"],
            capabilities=["authenticated_session", "evidence_capture"],
            accounts=SkillAccounts(minimum=2, roles=["owner", "second_user"]),
        ),
        risk=SkillRisk(level=RiskLevel.CONTROLLED, active_testing=True),
        workflow=SkillWorkflow(
            procedure="SKILL.md",
            steps=[
                SkillStep(step_id="observe_owner_request", op=StepOp.OBSERVE),
                SkillStep(step_id="replay_as_second_user", op=StepOp.REPLAY_AS),
                SkillStep(step_id="compare_responses", op=StepOp.COMPARE),
            ],
        ),
        validation=SkillValidation(
            required_evidence=["request_response_pair", "ownership_context", "access_differential"],
            confirmation_rule=(
                "Confirm only when an unauthorized account demonstrates an access violation "
                "on an explicitly controlled test object."
            ),
        ),
        quality=SkillQuality(
            verification_level=VerificationLevel.LAB_VERIFIED,
            reliability_score=0.9,
            lab_run_ids=["lab_run_001"],
        ),
        provenance=SkillProvenance(
            contributor_team="team-a",
            original_sources=[
                SourceRef(
                    source_id="owasp_wstg",
                    source_type=SourceType.STANDARD,
                    uri="https://owasp.org/www-project-web-security-testing-guide/",
                    license_spdx="CC-BY-SA-4.0",
                    trust_tier=1,
                )
            ],
        ),
        signature=SkillSignature(key_id="team-a-key-1", value="s" * 64),
    )


def sample_inventory_route() -> InventoryRoute:
    return InventoryRoute(
        method="GET",
        path_template="/api/orders/{id}",
        observed_url=f"{ORIGIN}/api/orders/ord_001",
        evidence_ref="ev_001",
        first_seen_at=NOW,
    )


def sample_inventory_parameter() -> InventoryParameter:
    return InventoryParameter(
        route_method="GET",
        route_path_template="/api/orders/{id}",
        name="include",
        location=ParameterLocation.QUERY,
        observed_type=ParameterType.STRING,
        source="query_string",
        owning_profile="user_b",
        evidence_ref="ev_001",
        first_seen_at=NOW,
    )


def sample_inventory_form() -> InventoryForm:
    return InventoryForm(
        method="POST",
        action_url=f"{ORIGIN}/api/orders",
        path_template="/api/orders",
        field_names=["quantity", "sku"],
        owning_profile="user_b",
        evidence_ref="ev_001",
        first_seen_at=NOW,
    )


def sample_inventory_object() -> InventoryObject:
    return InventoryObject(
        object_type="order",
        object_value="ord_001",
        owning_profile="user_b",
        evidence_ref="ev_001",
        created_at=NOW,
    )


def sample_authentication_result() -> AuthenticationResult:
    return AuthenticationResult(
        assessment_id="asmt_001",
        profile_id="user_a",
        status=AuthenticationStatus.ESTABLISHED,
        session_secret_ref="secret://assessments/asmt_001/user_a/session",
        evidence_ids=["ev_auth_login", "ev_auth_probe"],
        probe_status=200,
        observed_at=NOW,
    )


def sample_inventory_snapshot() -> InventorySnapshot:
    return InventorySnapshot(
        assessment_id="asmt_001",
        routes=[sample_inventory_route()],
        parameters=[sample_inventory_parameter()],
        forms=[sample_inventory_form()],
        objects=[sample_inventory_object()],
    )


def sample_tool_manifest() -> ToolManifest:
    return ToolManifest(
        tool_id="zap",
        name="OWASP Zed Attack Proxy (Automation Framework)",
        version="2.15.0",
        kind=ToolKind.WEB_SCANNER,
        capabilities=["web_passive", "web_active", "api_scan"],
        risk_level=RiskLevel.CONTROLLED,
        adapter="zap_json",
        output_format="zap_json",
        install_check=ToolInstallCheck(executables=["zap.sh"], version_args=["-version"]),
        requires_network=True,
        max_concurrency=1,
        timeout_seconds=3600,
        enabled_by_default=False,
        metadata={"framework": "automation_framework"},
    )


def sample_report_artifact() -> ReportArtifact:
    return ReportArtifact(
        report_id="rpt_001",
        assessment_id="asmt_001",
        format=ReportFormat.JSON,
        object_ref="object://reports/asmt_001/rpt_001/report.json",
        sha256=HASH_A,
        version=1,
        created_at=NOW,
    )


def sample_report_limitation() -> ReportLimitation:
    return ReportLimitation(
        code="TASK_UNFINISHED",
        message="Task task_001 is QUEUED and has not completed.",
        task_id="task_001",
    )


def sample_report_bundle() -> ReportBundle:
    return ReportBundle(
        report_id="rpt_001",
        assessment_id="asmt_001",
        generated_at=NOW,
        complete=False,
        assessment=sample_assessment(),
        rules=sample_engagement_rules(),
        scope_entries=[sample_scope_entry()],
        inventory=sample_inventory_snapshot(),
        tasks=[sample_task()],
        executions=[sample_execution_result()],
        evidence=[sample_evidence()],
        hypotheses=[sample_hypothesis()],
        findings=[sample_finding()],
        validations=[sample_validation_result()],
        limitations=[sample_report_limitation()],
        untested_areas=[
            ReportLimitation(
                code="EXCLUDED_PATH",
                message="/admin is excluded by the engagement rules.",
            )
        ],
        audit_chain_valid=True,
    )


def sample_replay_evidence() -> ReplayEvidence:
    evidence = sample_evidence()
    return ReplayEvidence(
        evidence=evidence,
        integrity_verified=True,
        deciding_response=True,
        request_preview="GET /api/orders/ord_001 HTTP/1.1\nCookie: [REDACTED]",
        response_preview='HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"ok": true}',
    )


def sample_replay_supporting_file() -> ReplaySupportingFile:
    return ReplaySupportingFile(
        kind="REQUEST",
        object_ref=sample_evidence().artifacts.request_ref,
        sha256=HASH_A,
        size_bytes=128,
    )


def sample_finding_replay() -> FindingReplay:
    return FindingReplay(
        finding=sample_finding(),
        assessment_id="asmt_001",
        generated_at=NOW,
        assessment_state=AssessmentState.AUTHORIZED,
        skill_ref="web.authz.object-access@1.0.0",
        skill_id="web.authz.object-access",
        skill_version="1.0.0",
        agent_role=AgentRole.TESTER,
        model_profile="deepseek_fast",
        model_id="deepseek-flash",
        task=sample_task(),
        hypothesis=sample_hypothesis(),
        exchanges=[sample_replay_evidence()],
        validations=[sample_validation_result()],
        supporting_files=[sample_replay_supporting_file()],
        audit_events=[sample_audit_event()],
        limitations=[
            ReportLimitation(
                code="CONFIDENCE_NOT_CONFIRMED",
                message="Finding finding_001 is PROBABLE, not CONFIRMED.",
            )
        ],
    )


def sample_discovery_scope() -> DiscoveryScope:
    return DiscoveryScope(
        root_domains=["example.test"],
        excluded_hosts=["payments.example.test"],
    )


def sample_asset() -> Asset:
    return Asset(
        asset_id=asset_id_for("eng_001", AssetKind.HOSTNAME, "app.example.test"),
        engagement_id="eng_001",
        kind=AssetKind.HOSTNAME,
        canonical_key="app.example.test",
        state=AssetState.RESOLVED,
        scope_status=ScopeStatus.IN_SCOPE,
        first_seen_at=NOW,
        last_seen_at=NOW,
    )


def sample_tool_run() -> ToolRun:
    return ToolRun(
        tool_run_id="trun_001",
        engagement_id="eng_001",
        assessment_id="asmt_001",
        task_id="task_001",
        policy_decision_id="dec_001",
        tool_id="dnsx",
        tool_version="1.2.2",
        image_digest=f"sha256:{HASH_A}",
        options={"record_type": "a", "rate_limit": 10},
        status=ToolRunStatus.SUCCEEDED,
        started_at=NOW,
        finished_at=NOW,
        exit_code=0,
        output_ref="object://tool-runs/trun_001/output.jsonl",
        output_sha256=HASH_B,
        records_parsed=1,
    )


def sample_asset_observation() -> AssetObservation:
    return AssetObservation(
        observation_id="obs_001",
        engagement_id="eng_001",
        asset_id=sample_asset().asset_id,
        tool_run_id="trun_001",
        source="dnsx",
        observed_at=NOW,
        raw_value="App.Example.Test.",
        attributes={"a": ["203.0.113.10"], "ttl": 300},
        confidence=0.95,
    )


def sample_asset_relationship() -> AssetRelationship:
    source = sample_asset().asset_id
    target = asset_id_for("eng_001", AssetKind.IP_ADDRESS, "203.0.113.10")
    return AssetRelationship(
        relationship_id=relationship_id_for(
            "eng_001", RelationshipType.RESOLVES_TO, source, target
        ),
        engagement_id="eng_001",
        type=RelationshipType.RESOLVES_TO,
        from_asset_id=source,
        to_asset_id=target,
        basis=RelationshipBasis.OBSERVED,
        confidence=0.95,
        observation_refs=["obs_001"],
        first_seen_at=NOW,
        last_seen_at=NOW,
    )


def sample_web_endpoint() -> WebEndpoint:
    origin = "https://app.example.test:443"
    return WebEndpoint(
        endpoint_id=endpoint_id_for("asmt_001", origin, "POST", "/login"),
        engagement_id="eng_001",
        assessment_id="asmt_001",
        asset_id=asset_id_for("eng_001", AssetKind.WEB_ORIGIN, origin),
        tool_run_id="trun_001",
        line=3,
        origin=origin,
        method="POST",
        path="/login",
        source=EndpointSource.FORM,
        linked_from=f"{origin}/",
        parameters=["password", "user"],
        scope_status=ScopeStatus.IN_SCOPE,
        first_seen_at=NOW,
        last_seen_at=NOW,
    )


def sample_cve_record() -> CveRecord:
    return CveRecord(
        facts=CveFacts(
            cve_id="CVE-2021-41773",
            description="A path traversal flaw was found in Apache HTTP Server 2.4.49.",
            severity=SeverityRating.HIGH,
            cvss_score=7.5,
            cvss_version="3.1",
            published_at=NOW,
            modified_at=NOW,
            known_exploited_since=date(2021, 11, 3),
        ),
        product="apache http server",
        ranges=[VersionRange(start="2.4.49", end="2.4.50", end_included=False)],
    )


def sample_gateway_session() -> GatewaySession:
    return GatewaySession(
        grant_id="grt_001",
        assessment_id="asmt_001",
        tool_id="httpx",
        capability=ToolCapability.WEB,
        max_concurrent_requests=5,
        expires_at=NOW,
    )


def sample_gateway_question() -> GatewayQuestion:
    return GatewayQuestion(
        web=GatewayWebRequest(
            method="GET",
            scheme="https",
            host="app.example.test",
            port=443,
            path="/login",
            resolved_ips=["203.0.113.10"],
        )
    )


def sample_gateway_verdict() -> GatewayVerdict:
    return GatewayVerdict(
        decision_id="dec_001",
        decision=Decision.ALLOW,
        reasons=["WITHIN_SCOPE: destination and limits verified"],
        wait_ms=250,
    )


def sample_gateway_result() -> GatewayResult:
    return GatewayResult(
        decision_id="dec_001",
        outcome=GatewayOutcome.TRUNCATED,
        http_status=200,
        bytes_received=1024,
        connected_ip="203.0.113.10",
        tls_certificate_sha256=HASH_A,
        duration_ms=12,
        detail="response exceeded the size limit",
    )


def sample_tool_job() -> ToolJob:
    return ToolJob(
        tool_run_id="trn_001",
        tool_id="httpx",
        inputs=["https://app.example.test:443"],
        requests_per_second=3,
        concurrency=2,
        timeout_seconds=600,
        max_output_bytes=8_000_000,
        wildcard_zones=["example.test"],
        crawl=CrawlLimits(
            allowed_paths=["/"], excluded_paths=["/admin"], max_depth=5, max_pages=500
        ),
    )


def sample_tool_job_result() -> ToolJobResult:
    return ToolJobResult(
        tool_run_id="trn_001",
        tool_version="1.13.1",
        image_digest=f"sha256:{HASH_A}",
        outcome=RunnerOutcome.TIMED_OUT,
        started_at=NOW,
        finished_at=NOW,
        output_base64="e30K",
        output_sha256="ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356",
        wildcard_probes=[WildcardProbe(zone="example.test", host="k0f.example.test")],
        records=[
            ToolRecord(
                line=1,
                dns=DnsAnswer(
                    host="www.example.test",
                    status="NOERROR",
                    ttl=300,
                    addresses=["203.0.113.10"],
                    aliases=["edge.cdn.test"],
                ),
            ),
            ToolRecord(
                line=3,
                web=WebAnswer(
                    origin="https://app.example.test:443",
                    status_code=302,
                    location="/login",
                    technologies=["Nginx:1.25.3"],
                ),
            ),
            ToolRecord(
                line=4,
                page=PageAnswer(
                    origin="https://app.example.test:443",
                    path="/search",
                    method="GET",
                    status_code=200,
                    parameters=["q"],
                    linked_from="https://app.example.test:443/",
                    forms=[
                        PageForm(
                            method="POST",
                            origin="https://app.example.test:443",
                            path="/login",
                            fields=["user"],
                        )
                    ],
                ),
            ),
        ],
        records_rejected=1,
        gateway_report=GatewayReport(
            grant_id="grt_001",
            complete=False,
            completed=3,
            denied=1,
            unresolved=0,
            failed=0,
            truncated=0,
            unrecorded=0,
        ),
        detail="stopped after 600 seconds",
    )


def sample_contracts() -> dict[str, ContractModel]:
    return {
        "assessment": sample_assessment(),
        "engagement_rules": sample_engagement_rules(),
        "scope_entry": sample_scope_entry(),
        "auth_profile": sample_auth_profile(),
        "authentication_result": sample_authentication_result(),
        "task": sample_task(),
        "target": sample_target(),
        "action_intent": sample_action_intent(),
        "policy_decision": sample_policy_decision(),
        "execution_result": sample_execution_result(),
        "evidence": sample_evidence(),
        "hypothesis": sample_hypothesis(),
        "finding": sample_finding(),
        "differential_control": sample_differential_control(),
        "validation_result": sample_validation_result(),
        "audit_event": sample_audit_event(),
        "model_request": sample_model_request(),
        "model_response": sample_model_response(),
        "skill_manifest": sample_skill_manifest(),
        "inventory_route": sample_inventory_route(),
        "inventory_parameter": sample_inventory_parameter(),
        "inventory_form": sample_inventory_form(),
        "inventory_object": sample_inventory_object(),
        "inventory_snapshot": sample_inventory_snapshot(),
        "tool_manifest": sample_tool_manifest(),
        "report_artifact": sample_report_artifact(),
        "report_limitation": sample_report_limitation(),
        "report_bundle": sample_report_bundle(),
        "replay_evidence": sample_replay_evidence(),
        "replay_supporting_file": sample_replay_supporting_file(),
        "finding_replay": sample_finding_replay(),
        "discovery_scope": sample_discovery_scope(),
        "asset": sample_asset(),
        "asset_observation": sample_asset_observation(),
        "asset_relationship": sample_asset_relationship(),
        "tool_run": sample_tool_run(),
        "gateway_session": sample_gateway_session(),
        "gateway_question": sample_gateway_question(),
        "gateway_verdict": sample_gateway_verdict(),
        "gateway_result": sample_gateway_result(),
        "tool_job": sample_tool_job(),
        "tool_job_result": sample_tool_job_result(),
        "web_endpoint": sample_web_endpoint(),
        "cve_record": sample_cve_record(),
    }
