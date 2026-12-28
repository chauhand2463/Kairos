"""API walking-skeleton integration tests against a real migrated PostgreSQL schema."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from api.app import create_app
from api.deps import (
    get_assessment_service,
    get_event_hub,
    get_report_service,
    get_uow_factory,
)
from api.services.assessment_service import AssessmentService
from api.services.report_service import ReportService
from api.settings import Settings
from evidence.hashing import build_integrity
from evidence.object_store import LocalContentObjectStore
from fastapi.testclient import TestClient
from policy_engine.secrets import EncryptedLocalSecretStore
from sqlalchemy import Engine
from starlette.websockets import WebSocketDisconnect

from aihacker_database import UnitOfWork, UnitOfWorkFactory, make_session_factory
from contracts.api_models import OutboxMessage
from contracts.enums import (
    ConfidenceStatus,
    EvidenceType,
    RiskLevel,
    SeverityRating,
    TaskStatus,
)
from contracts.evidence import EvidenceArtifacts
from contracts.fakes import FakeWorkflowEngine
from contracts.finding import (
    Finding,
    FindingAffected,
    FindingClassification,
    FindingConfidence,
    FindingProof,
    FindingRemediation,
    FindingSeverity,
    Hypothesis,
)
from contracts.reporting import ReportBundle
from contracts.task import Task
from tests.fixtures.samples import sample_evidence, sample_task


class _FakeEventHub:
    """No background polling; WebSocket replay comes from the durable outbox."""

    def __init__(self) -> None:
        self.started = False

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.started = False

    @asynccontextmanager
    async def subscribe(self, _assessment_id: str) -> AsyncIterator[asyncio.Queue[OutboxMessage]]:
        yield asyncio.Queue()


@pytest.fixture
def api_client(
    migrated_engine: Engine, tmp_path: Path
) -> tuple[TestClient, Settings, _FakeEventHub]:
    settings = Settings(
        database_url=str(migrated_engine.url),
        api_token="test-token",
        proxy_api_token="proxy-test-token",
        token_file=tmp_path / "api-token",
        vault_path=tmp_path / "vault.bin",
        vault_key_path=tmp_path / "vault.key",
        object_root=tmp_path / "objects",
        worker_url="http://127.0.0.1:9",
        worker_token=None,
        health_timeout_seconds=0.05,
    )
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    secrets = EncryptedLocalSecretStore(settings.vault_path, settings.vault_key_path)
    objects = LocalContentObjectStore(settings.object_root)
    workflow_engine = FakeWorkflowEngine()
    service = AssessmentService(factory, secrets, objects, workflow_engine=workflow_engine)
    report_service = ReportService(factory, objects)
    hub = _FakeEventHub()
    app = create_app(settings)
    app.state.uow_factory = factory
    app.state.assessment_service = service
    app.state.report_service = report_service
    app.state.event_hub = hub
    app.state.workflow_engine = workflow_engine
    app.dependency_overrides[get_uow_factory] = lambda: factory
    app.dependency_overrides[get_assessment_service] = lambda: service
    app.dependency_overrides[get_report_service] = lambda: report_service
    app.dependency_overrides[get_event_hub] = lambda: hub
    with TestClient(app) as client:
        yield client, settings, hub


@pytest.fixture
def auth() -> dict[str, str]:
    return {"Authorization": "Bearer test-token"}


def _create_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "name": "Aegis baseline",
        "target_origins": ["http://aegis-shop:8000"],
        "allowed_paths": ["/"],
        "excluded_paths": ["/admin"],
        "approved_by": "security-owner",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        "auth_profiles": [
            {
                "profile_id": "user_a",
                "name": "User A",
                "role": "user_a",
                "login_type": "UI_FORM",
                "login_url": "http://aegis-shop:8000/login",
                "session_probe_path": "/api/me",
                "username_field": "username",
                "password_field": "password",
                "session_token_source": "COOKIE",
                "session_token_name": "aegis_session",
                "session_header": "cookie",
                "username": "alice",
                "password": "phase1-secret-value",
            }
        ],
    }
    payload.update(overrides)
    return payload


def _create(client: TestClient, auth: dict[str, str], **overrides: object) -> str:
    response = client.post("/assessments", headers=auth, json=_create_payload(**overrides))
    assert response.status_code == 201, response.text
    return response.json()["assessment"]["assessment_id"]


def test_two_assessments_can_share_origin(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    first = client.post("/assessments", headers=auth, json=_create_payload(name="first"))
    second = client.post("/assessments", headers=auth, json=_create_payload(name="second"))
    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text
    assert (
        first.json()["assessment"]["assessment_id"] != second.json()["assessment"]["assessment_id"]
    )


def test_create_persists_scope_auth_refs_audit_and_outbox(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    response = client.post("/assessments", headers=auth, json=_create_payload())
    assert response.status_code == 201
    detail = response.json()
    assert detail["assessment"]["state"] == "CREATED"
    assert detail["rules"]["target"]["origins"] == ["http://aegis-shop:8000"]
    assert [entry["origin"] for entry in detail["scope_entries"]] == [
        "http://aegis-shop:8000",
        "http://aegis-shop:8000",
    ]
    assert detail["auth_profiles"][0]["username_secret_ref"].startswith("secret://")
    assert "phase1-secret-value" not in json.dumps(detail)

    events = client.get(
        f"/assessments/{detail['assessment']['assessment_id']}/events", headers=auth
    ).json()
    assert [event["seq"] for event in events["items"]] == [1]
    assert events["items"][0]["event_type"] == "ASSESSMENT_CREATED"

    audit = client.get("/audit", headers=auth).json()
    assert audit["chain_valid"] is None, "a list does not check the chain"
    assert audit["total"] == 1
    assert "phase1-secret-value" not in json.dumps(audit)


def test_scope_ids_do_not_collide_across_assessments_on_the_same_host(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    """Regression: a second engagement for the same host must not reuse PKs."""

    client, _, _ = api_client
    first = client.post("/assessments", headers=auth, json=_create_payload()).json()
    second = client.post("/assessments", headers=auth, json=_create_payload()).json()

    first_ids = {entry["scope_id"] for entry in first["scope_entries"]}
    second_ids = {entry["scope_id"] for entry in second["scope_entries"]}
    assert first_ids.isdisjoint(second_ids)


def test_lifecycle_start_pause_resume_cancel(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    engine = client.app.state.workflow_engine  # type: ignore[attr-defined]
    assessment_id = _create(client, auth)

    started = client.post(f"/assessments/{assessment_id}/start", headers=auth)
    assert started.status_code == 200
    assert started.json()["assessment"]["state"] == "PREFLIGHT"

    paused = client.post(f"/assessments/{assessment_id}/pause", headers=auth, json={})
    assert paused.json()["paused"] is True

    resumed = client.post(f"/assessments/{assessment_id}/resume", headers=auth, json={})
    assert resumed.json()["paused"] is False

    cancelled = client.post(
        f"/assessments/{assessment_id}/cancel",
        headers=auth,
        json={"reason": "operator stopped"},
    )
    assert cancelled.json()["assessment"]["state"] == "CANCELLED"
    assert cancelled.json()["assessment"]["terminal_reason"] == "operator stopped"

    assert engine.started == [assessment_id]
    assert engine.pauses == [assessment_id]
    assert engine.resumes == [assessment_id]
    assert engine.cancellations == [(assessment_id, "operator stopped")]

    verify = client.post("/audit/verify", headers=auth)
    assert verify.json()["valid"] is True


def test_expired_authorization_blocks_start(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    assessment_id = _create(
        client,
        auth,
        expires_at=(datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
    )
    response = client.post(f"/assessments/{assessment_id}/start", headers=auth)
    assert response.status_code == 200
    body = response.json()
    assert body["assessment"]["state"] == "BLOCKED"
    assert "expired" in body["assessment"]["terminal_reason"]


def test_policy_check_allows_in_scope_and_denies_out_of_scope(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    assessment_id = _create(client, auth)

    allowed = client.post(
        f"/assessments/{assessment_id}/policy-check",
        headers=auth,
        json={"origin": "http://aegis-shop:8000", "path": "/"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["decision"]["decision"] == "ALLOW"

    denied = client.post(
        f"/assessments/{assessment_id}/policy-check",
        headers=auth,
        json={"origin": "http://other-shop:8000", "path": "/"},
    )
    assert denied.status_code == 200
    assert denied.json()["decision"]["decision"] == "DENY"
    assert any("scope" in reason for reason in denied.json()["decision"]["reasons"])

    audit = json.dumps(client.get("/audit", headers=auth).json())
    events = json.dumps(client.get(f"/assessments/{assessment_id}/events", headers=auth).json())
    assert "phase1-secret-value" not in audit
    assert "phase1-secret-value" not in events


def test_inventory_endpoint_returns_only_stored_evidence_backed_inventory(
    api_client: tuple[TestClient, Settings, _FakeEventHub],
    auth: dict[str, str],
    migrated_engine: Engine,
) -> None:
    client, _, _ = api_client
    assessment_id = _create(client, auth)
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    with factory() as unit:
        route_id = unit.routes.upsert(
            assessment_id=assessment_id,
            method="GET",
            path_template="/api/users/{id}",
            evidence_ref="evd_inventory",
            first_seen_at=datetime.now(UTC),
            observed_url="http://aegis-shop:8000/api/users/42",
        )
        unit.parameters.upsert(
            assessment_id=assessment_id,
            route_id=route_id,
            name="include",
            location="QUERY",
            observed_type="STRING",
            source="query_string",
            owning_profile="user_a",
            evidence_ref="evd_inventory",
            first_seen_at=datetime.now(UTC),
        )
        unit.forms.upsert(
            assessment_id=assessment_id,
            route_id=route_id,
            method="POST",
            action_url="http://aegis-shop:8000/api/users/42",
            path_template="/api/users/{id}",
            field_names=["display_name"],
            owning_profile="user_a",
            evidence_ref="evd_inventory",
            first_seen_at=datetime.now(UTC),
        )
        unit.objects.upsert(
            assessment_id=assessment_id,
            object_type="users",
            object_value="42",
            owning_profile="user_a",
            evidence_ref="evd_inventory",
        )

    response = client.get(f"/assessments/{assessment_id}/inventory", headers=auth)

    assert response.status_code == 200
    body = response.json()
    assert body["assessment_id"] == assessment_id
    assert [route["path_template"] for route in body["routes"]] == ["/api/users/{id}"]
    assert body["routes"][0]["observed_url"] == "http://aegis-shop:8000/api/users/42"
    assert [
        (item["name"], item["location"], item["observed_type"]) for item in body["parameters"]
    ] == [("include", "QUERY", "STRING")]
    assert [(item["method"], item["field_names"]) for item in body["forms"]] == [
        ("POST", ["display_name"])
    ]
    assert [(item["object_type"], item["object_value"]) for item in body["objects"]] == [
        ("users", "42")
    ]
    assert body["objects"][0]["owning_profile"] == "user_a"


def test_hypotheses_endpoint_lists_agent_proposals(
    api_client: tuple[TestClient, Settings, _FakeEventHub],
    auth: dict[str, str],
    migrated_engine: Engine,
) -> None:
    client, _, _ = api_client
    assessment_id = _create(client, auth)
    now = datetime.now(UTC)
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    with factory() as unit:
        unit.tasks.create(
            Task(
                task_id="tsk_hypothesis_001",
                assessment_id=assessment_id,
                status=TaskStatus.SUCCEEDED,
                objective="Observe the login surface",
                auth_profile_id="anonymous",
                risk_level=RiskLevel.PASSIVE,
                expected_evidence=[EvidenceType.HTTP_EXCHANGE],
                created_at=now,
                updated_at=now,
            )
        )
        unit.hypotheses.upsert(
            Hypothesis(
                hypothesis_id="hyp_hypothesis_001",
                assessment_id=assessment_id,
                task_id="tsk_hypothesis_001",
                statement="The login form may allow credential stuffing without rate limits.",
                status=ConfidenceStatus.SUSPECTED,
                evidence_refs=["evd_hypothesis"],
                created_at=now,
            )
        )

    response = client.get(f"/assessments/{assessment_id}/hypotheses", headers=auth)

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["hypothesis_id"] == "hyp_hypothesis_001"
    assert body["items"][0]["status"] == "SUSPECTED"
    assert body["items"][0]["evidence_refs"] == ["evd_hypothesis"]

    missing = client.get("/assessments/asmt_missing/hypotheses", headers=auth)
    assert missing.status_code == 404


def test_hypotheses_endpoint_returns_only_persisted_suspected_proposals(
    api_client: tuple[TestClient, Settings, _FakeEventHub],
    auth: dict[str, str],
    migrated_engine: Engine,
) -> None:
    client, _, _ = api_client
    assessment_id = _create(client, auth)
    task = sample_task().model_copy(update={"assessment_id": assessment_id})
    hypothesis = Hypothesis(
        hypothesis_id="hyp_001",
        assessment_id=assessment_id,
        task_id=task.task_id,
        statement="The q parameter may reflect unsanitized input.",
        status=ConfidenceStatus.SUSPECTED,
        evidence_refs=[],
        created_at=datetime.now(UTC),
    )
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    with factory() as unit:
        unit.tasks.create(task)
        unit.hypotheses.upsert(hypothesis)

    response = client.get(f"/assessments/{assessment_id}/hypotheses", headers=auth)

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["hypothesis_id"] == "hyp_001"
    assert body["items"][0]["status"] == "SUSPECTED"
    assert body["items"][0]["evidence_refs"] == []

    missing = client.get("/assessments/asmt_missing/hypotheses", headers=auth)
    assert missing.status_code == 404


def test_websocket_replays_ordered_events(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, hub = api_client
    assessment_id = _create(client, auth)
    client.post(f"/assessments/{assessment_id}/start", headers=auth)
    paused = client.post(f"/assessments/{assessment_id}/pause", headers=auth, json={})
    assert paused.status_code == 200
    assert hub.started is True

    with client.websocket_connect(
        f"/assessments/{assessment_id}/events?since_seq=1", headers=auth
    ) as websocket:
        first = OutboxMessage.model_validate(websocket.receive_json())
        second = OutboxMessage.model_validate(websocket.receive_json())
    assert [first.seq, second.seq] == [2, 3]
    assert first.event_type == "ASSESSMENT_STATE_CHANGED"
    assert second.event_type == "ASSESSMENT_PAUSED"


@pytest.mark.parametrize(
    ("query", "headers"),
    [
        ("?token=test-token", {}),
        ("", {}),
        ("", {"Authorization": "Bearer wrong"}),
        ("?token=test-token", {"Authorization": "Bearer wrong"}),
    ],
)
def test_websocket_takes_its_token_only_from_the_header(
    api_client: tuple[TestClient, Settings, _FakeEventHub], query: str, headers: dict[str, str]
) -> None:
    client, _, _ = api_client
    with (
        pytest.raises(WebSocketDisconnect) as refused,
        client.websocket_connect(f"/assessments/asmt_1/events{query}", headers=headers),
    ):
        pass
    assert refused.value.code == 1008


def test_only_liveness_is_public(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    _create(client, auth)
    assert client.get("/healthz").status_code == 200
    assert client.get("/health").status_code == 401
    assert client.get("/readyz").status_code == 401

    health = client.get("/health", headers=auth).json()
    assert (health["status"], health["database_ok"]) == ("ok", True)
    assert health["active_assessments"] == 1
    assert health["audit_event_count"] == 1
    assert health["audit_chain_valid"] is None, "an unchecked chain is not called valid"
    ready = client.get("/readyz", headers=auth)
    assert ready.status_code == 503
    assert ready.json()["checks"] == {
        "database": True,
        "object_store": True,
        "egress_proxy": False,
    }


def test_generate_list_and_fetch_report_artifact(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    assessment_id = _create(client, auth)

    generated = client.post(
        f"/assessments/{assessment_id}/reports",
        headers=auth,
        json={"format": "JSON"},
    )
    assert generated.status_code == 201, generated.text
    artifact = generated.json()
    assert artifact["format"] == "JSON"
    assert artifact["version"] == 1
    assert artifact["object_ref"].startswith("object://")

    listing = client.get(f"/assessments/{assessment_id}/reports", headers=auth)
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    content = client.get(
        f"/assessments/{assessment_id}/reports/{artifact['report_id']}",
        headers=auth,
    )
    assert content.status_code == 200
    body = content.json()
    assert body["integrity_verified"] is True
    assert body["content_encoding"] == "utf-8"
    bundle = ReportBundle.model_validate_json(body["content"])
    assert bundle.complete is False
    codes = {item.code for item in bundle.limitations}
    assert "ASSESSMENT_NOT_COMPLETED" in codes
    assert "NO_TASKS_RECORDED" in codes
    assert "NO_EVIDENCE_RECORDED" in codes
    assert "phase1-secret-value" not in body["content"]

    second = client.post(
        f"/assessments/{assessment_id}/reports",
        headers=auth,
        json={"format": "JSON"},
    )
    assert second.status_code == 201
    assert second.json()["version"] == 2

    events = client.get(f"/assessments/{assessment_id}/events", headers=auth).json()
    assert [item["event_type"] for item in events["items"]].count("REPORT_GENERATED") == 2
    audit = client.get("/audit", headers=auth).json()
    assert any(item["event_type"] == "REPORT_GENERATED" for item in audit["items"])

    missing = client.get(
        f"/assessments/{assessment_id}/reports/rpt_missing",
        headers=auth,
    )
    assert missing.status_code == 404


def test_finding_replay_endpoint_reconstructs_stored_records(
    api_client: tuple[TestClient, Settings, _FakeEventHub],
    auth: dict[str, str],
    migrated_engine: Engine,
) -> None:
    client, settings, _ = api_client
    assessment_id = _create(client, auth)
    objects = LocalContentObjectStore(settings.object_root)
    request_bytes = b"GET /api/orders/ord_001 HTTP/1.1\r\n\r\n"
    response_bytes = b"HTTP/1.1 200 OK\r\n\r\n{}"
    request_key = f"raw/report/{assessment_id}/request"
    response_key = f"raw/report/{assessment_id}/response"
    asyncio.run(objects.put(request_key, request_bytes, "application/http"))
    asyncio.run(objects.put(response_key, response_bytes, "application/http"))

    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    task = sample_task().model_copy(
        update={
            "assessment_id": assessment_id,
            "status": TaskStatus.SUCCEEDED,
        }
    )
    evidence = sample_evidence().model_copy(
        update={
            "assessment_id": assessment_id,
            "task_id": task.task_id,
            "artifacts": EvidenceArtifacts(
                request_ref=f"object://{request_key}",
                response_ref=f"object://{response_key}",
            ),
            "integrity": build_integrity(request_bytes, response_bytes),
        }
    )
    finding = Finding(
        finding_id="fnd_report_001",
        assessment_id=assessment_id,
        title="Object-level authorization bypass on GET /api/orders/{id}",
        classification=FindingClassification(cwe="CWE-639", owasp_category="API1:2023"),
        severity=FindingSeverity(
            rating=SeverityRating.HIGH,
            rationale="Cross-user read of order records exposes personal data.",
        ),
        confidence=FindingConfidence(status=ConfidenceStatus.CONFIRMED),
        affected=FindingAffected(url=evidence.target.url, method="GET", parameter="id"),
        proof=FindingProof(
            evidence_refs=[evidence.evidence_id],
            reproduction_steps=["Replay the stored request through the scope-aware proxy."],
            verified=True,
        ),
        remediation=FindingRemediation(summary="Enforce object ownership checks server-side."),
    )
    with factory() as unit:
        unit.tasks.create(task)
        unit.evidence.create(evidence)
        unit.findings.upsert(finding)
        unit.audit.append(
            event_type="FINDING_CONFIRMED",
            actor="validator",
            action="confirm_finding",
            timestamp=datetime.now(UTC),
            assessment_id=assessment_id,
            payload={
                "finding_id": finding.finding_id,
                "validator": "differential-control@0.1.0",
                "checks": {
                    "marker_in_test": True,
                    "marker_absent_from_control": True,
                    "responses_differ": True,
                },
                "evidence_refs": [evidence.evidence_id],
            },
        )

    response = client.get(
        f"/assessments/{assessment_id}/findings/{finding.finding_id}/replay",
        headers=auth,
    )
    assert response.status_code == 200, response.text
    replay = response.json()
    assert replay["finding"]["finding_id"] == finding.finding_id
    assert replay["task"]["task_id"] == task.task_id
    assert replay["exchanges"][0]["integrity_verified"] is True
    assert replay["exchanges"][0]["deciding_response"] is True
    assert replay["validations"][0]["verdict"] == "CONFIRMED"
    codes = {item["code"] for item in replay["limitations"]}
    assert "AGENT_PROVENANCE_NOT_RECORDED" in codes
    assert "MODEL_PROVENANCE_NOT_RECORDED" in codes
    assert "VALIDATION_RECORD_RECONSTRUCTED" in codes

    missing = client.get(
        f"/assessments/{assessment_id}/findings/fnd_missing/replay",
        headers=auth,
    )
    assert missing.status_code == 404


def test_finding_replay_reads_persisted_validations_and_provenance(
    api_client: tuple[TestClient, Settings, _FakeEventHub],
    auth: dict[str, str],
    migrated_engine: Engine,
) -> None:
    """Persisted rows replace reconstruction; nothing is stated as missing."""

    from aihacker_database import AgentRunRecord, ModelCallRecord, ValidationRecord
    from contracts.enums import AgentRole
    from contracts.finding import ValidationResult

    client, settings, _ = api_client
    assessment_id = _create(client, auth)
    objects = LocalContentObjectStore(settings.object_root)
    request_bytes = b"GET /api/orders/ord_001 HTTP/1.1\r\n\r\n"
    response_bytes = b"HTTP/1.1 200 OK\r\n\r\n{}"
    request_key = f"raw/report-p/{assessment_id}/request"
    response_key = f"raw/report-p/{assessment_id}/response"
    asyncio.run(objects.put(request_key, request_bytes, "application/http"))
    asyncio.run(objects.put(response_key, response_bytes, "application/http"))

    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    task = sample_task().model_copy(
        update={"assessment_id": assessment_id, "status": TaskStatus.SUCCEEDED}
    )
    evidence = sample_evidence().model_copy(
        update={
            "assessment_id": assessment_id,
            "task_id": task.task_id,
            "artifacts": EvidenceArtifacts(
                request_ref=f"object://{request_key}",
                response_ref=f"object://{response_key}",
            ),
            "integrity": build_integrity(request_bytes, response_bytes),
        }
    )
    finding = Finding(
        finding_id="fnd_report_persisted",
        assessment_id=assessment_id,
        title="Persisted-provenance replay target",
        classification=FindingClassification(cwe="CWE-79", owasp_category="A03:2021 - Injection"),
        severity=FindingSeverity(
            rating=SeverityRating.MEDIUM,
            score=5.3,
            cvss_version="4.0",
            rationale="A controlled value was reflected verbatim.",
        ),
        confidence=FindingConfidence(status=ConfidenceStatus.CONFIRMED, score=100.0),
        affected=FindingAffected(url=evidence.target.url, method="GET", parameter="q"),
        proof=FindingProof(
            evidence_refs=[evidence.evidence_id],
            reproduction_steps=["Replay the stored request through the scope-aware proxy."],
            verified=True,
        ),
        remediation=FindingRemediation(summary="Encode reflected values."),
    )
    validation = ValidationResult(
        candidate_id=finding.finding_id,
        validator="differential-control@0.1.0",
        checks={"marker_in_test": True, "marker_absent_from_control": True},
        markers_matched=["marker:<kx0123456789abcdef>"],
        evidence_refs=[evidence.evidence_id],
        verdict=ConfidenceStatus.CONFIRMED,
        reasons=["the signal appears only in the test exchange"],
    )
    now = datetime.now(UTC)
    with factory() as unit:
        unit.tasks.create(task)
        unit.evidence.create(evidence)
        unit.findings.upsert(finding)
        unit.validations.create(
            ValidationRecord(
                validation_id="val_report_persisted",
                assessment_id=assessment_id,
                result=validation,
                created_at=now,
            )
        )
        unit.agent_runs.create(
            AgentRunRecord(
                run_id="run_report_persisted",
                task_id=task.task_id,
                agent_role=AgentRole.PLANNER.value,
                model_profile="glm",
                status="SUCCEEDED",
                started_at=now,
                finished_at=now,
                error_code=None,
                metadata={"model_used": True},
            )
        )
        unit.model_calls.create(
            ModelCallRecord(
                call_id="call_report_persisted",
                assessment_id=assessment_id,
                task_id=task.task_id,
                request_id="req_report_persisted",
                response_id="rsp_report_persisted",
                agent_role=AgentRole.PLANNER.value,
                model_profile="glm",
                model_id="glm-4-plus",
                input_tokens=100,
                output_tokens=20,
                latency_ms=15,
                outcome="SUCCESS",
                created_at=now,
            )
        )

    response = client.get(
        f"/assessments/{assessment_id}/findings/{finding.finding_id}/replay",
        headers=auth,
    )
    assert response.status_code == 200, response.text
    replay = response.json()
    codes = {item["code"] for item in replay["limitations"]}
    assert "AGENT_PROVENANCE_NOT_RECORDED" not in codes
    assert "MODEL_PROVENANCE_NOT_RECORDED" not in codes
    assert "VALIDATION_RECORD_RECONSTRUCTED" not in codes
    assert replay["agent_role"] == "PLANNER"
    assert replay["model_profile"] == "glm"
    assert replay["model_id"] == "glm-4-plus"
    assert replay["validations"][0]["markers_matched"] == ["marker:<kx0123456789abcdef>"]
    assert replay["validations"][0]["reasons"] == ["the signal appears only in the test exchange"]


def test_proxy_router_persists_traffic_and_serves_proxy_state(
    api_client: tuple[TestClient, Settings, _FakeEventHub], auth: dict[str, str]
) -> None:
    client, _, _ = api_client
    assessment_id = _create(client, auth)
    proxy_auth = {"Authorization": "Bearer proxy-test-token"}

    # Proxy endpoints require a bearer token (not the old custom header).
    assert client.get("/proxy/traffic").status_code == 401
    assert client.get(f"/proxy/rules/{assessment_id}").status_code == 401
    old_header = {"X-Kairos-Proxy-Token": "test-token"}
    assert client.get("/proxy/traffic", headers=old_header).status_code == 401
    # The operator token does not open proxy service endpoints; the proxy token
    # does not open operator read endpoints.
    assert client.get(f"/proxy/rules/{assessment_id}", headers=auth).status_code == 401
    assert client.get("/proxy/traffic", headers=proxy_auth).status_code == 401

    rules = client.get(f"/proxy/rules/{assessment_id}", headers=proxy_auth)
    assert rules.status_code == 200, rules.text
    assert rules.json()["target"]["origins"] == ["http://aegis-shop:8000"]

    state = client.get(f"/proxy/assessments/{assessment_id}/state", headers=proxy_auth)
    assert state.status_code == 200, state.text
    assert state.json()["state"] == "CREATED"
    assert state.json()["requests_used"] == 0

    now = datetime.now(UTC).isoformat()
    exchange_id = "px_integration_001"
    traffic = {
        "exchange_id": exchange_id,
        "assessment_id": assessment_id,
        "action_id": "action_integration_001",
        "method": "GET",
        "url": "http://aegis-shop:8000/api/me",
        "status_code": 200,
        "response_time_ms": 17,
        "request_headers": {"accept": "application/json"},
        "request_body_b64": None,
        "response_headers": {"content-type": "application/json"},
        "response_body_b64": "eyJvayI6dHJ1ZX0=",
        "resolved_ips": ["93.184.216.34"],
        "decision": "ALLOW",
        "error_code": None,
        "created_at": now,
    }
    posted = client.post("/proxy/traffic", headers=proxy_auth, json=traffic)
    assert posted.status_code == 200, posted.text

    listed = client.get("/proxy/traffic", headers=auth, params={"assessment_id": assessment_id})
    assert listed.status_code == 200, listed.text
    body = listed.json()
    assert body["total"] == 1
    assert body["items"][0]["exchange_id"] == exchange_id
    assert body["items"][0]["response_time_ms"] == 17

    detail = client.get(f"/proxy/traffic/{exchange_id}", headers=auth)
    assert detail.status_code == 200, detail.text
    assert detail.json()["response_body_b64"] == "eyJvayI6dHJ1ZX0="

    har_response = client.get("/proxy/traffic/export.har", headers=auth)
    assert har_response.status_code == 200
    assert har_response.headers["content-encoding"] == "gzip"
    assert har_response.headers["x-kairos-har-format"] == "1.2"
    har = json.loads(har_response.content)
    assert har["log"]["version"] == "1.2"
    assert har["log"]["entries"][0]["request"]["url"] == "http://aegis-shop:8000/api/me"
    assert har["log"]["entries"][0]["response"]["status"] == 200

    audit = client.post(
        "/proxy/audit",
        headers=proxy_auth,
        json={
            "event_type": "POLICY_DECISION",
            "actor": "egress-proxy",
            "action": "forward",
            "timestamp": now,
            "assessment_id": assessment_id,
            "decision": "ALLOW",
            "policy_version": "policy-1.0.0",
            "payload": {"reasons": ["WITHIN_SCOPE"]},
        },
    )
    assert audit.status_code == 200, audit.text
    outbox = client.post(
        "/proxy/outbox",
        headers=proxy_auth,
        json={
            "assessment_id": assessment_id,
            "event_type": "policy.evaluated",
            "payload": {"decision": "ALLOW"},
            "created_at": now,
        },
    )
    assert outbox.status_code == 200, outbox.text
    events = client.get(f"/assessments/{assessment_id}/events", headers=auth).json()
    assert "policy.evaluated" in [event["event_type"] for event in events["items"]]

    increment = client.post(
        f"/proxy/assessments/{assessment_id}/requests",
        headers=proxy_auth,
        json={"action_id": "action_integration_001", "max_total": 5},
    )
    assert increment.status_code == 200, increment.text
    assert increment.json()["consumed"] == 1

    exhausted = client.post(
        f"/proxy/assessments/{assessment_id}/requests",
        headers=proxy_auth,
        json={"action_id": "action_integration_002", "max_total": 1},
    )
    assert exhausted.status_code == 429

    after = client.get(f"/proxy/assessments/{assessment_id}/state", headers=proxy_auth).json()
    assert after["requests_used"] == 1


@pytest.mark.parametrize("broken", ["vault", "commit"])
def test_a_failed_save_leaves_neither_a_profile_nor_a_password(
    api_client: tuple[TestClient, Settings, _FakeEventHub],
    auth: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    broken: str,
) -> None:
    client, settings, _hub = api_client
    created = client.post("/assessments", headers=auth, json=_create_payload(auth_profiles=[]))
    assert created.status_code == 201, created.text
    assessment_id = created.json()["assessment"]["assessment_id"]
    put = EncryptedLocalSecretStore.put

    async def full_disk(self: EncryptedLocalSecretStore, ref: str, value: str) -> None:
        if ref.endswith("/password"):
            raise OSError("no space left on device")
        await put(self, ref, value)

    def lost_connection(_unit: UnitOfWork) -> None:
        raise OSError("connection lost")

    if broken == "vault":
        monkeypatch.setattr(EncryptedLocalSecretStore, "put", full_disk)
    else:
        monkeypatch.setattr(UnitOfWork, "commit", lost_connection)
    profile = _create_payload()["auth_profiles"][0]  # type: ignore[index]
    safe = TestClient(client.app, raise_server_exceptions=False)
    added = safe.post(f"/assessments/{assessment_id}/auth-profiles", headers=auth, json=profile)
    new = safe.post("/assessments", headers=auth, json=_create_payload())
    monkeypatch.undo()

    assert (added.status_code, new.status_code) == (500, 500)
    assert "alice" not in added.text + new.text
    assert client.get("/assessments", headers=auth).json()["total"] == 1
    detail = client.get(f"/assessments/{assessment_id}", headers=auth).json()
    assert detail["auth_profiles"] == []
    vault = EncryptedLocalSecretStore(settings.vault_path, settings.vault_key_path)
    assert "refs=[]" in repr(vault)

    # The same request works once the problem is gone.
    again = client.post(f"/assessments/{assessment_id}/auth-profiles", headers=auth, json=profile)
    assert again.status_code in (200, 201), again.text
    assert repr(vault).count("secret://") == 2
