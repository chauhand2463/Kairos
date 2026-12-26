"""The one form a passive scan may send: the operator's own login (ADR 023)."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import timedelta
from typing import Any
from urllib.parse import quote_plus

import httpx
import pytest
from orchestrator.discovery import extract_candidate_urls
from policy_engine.evaluator import NetFacts, UsageState, evaluate
from policy_engine.redaction import hide_values
from policy_engine.validators import intent_violations, is_declared_login, login_target

from contracts.action import ActionIntent, Target
from contracts.assessment import AuthProfile, EngagementRules
from contracts.enums import (
    ActionType,
    AssessmentState,
    AuthenticationStatus,
    Decision,
    ErrorCode,
    RiskLevel,
    SessionTokenSource,
    TaskStatus,
)
from contracts.fakes import InMemorySecretStore
from tests.fixtures.samples import sample_auth_profile
from tests.unit import test_authentication as worker_tests
from tests.unit import test_egress_proxy as proxy_tests
from tests.unit import test_orchestrator_runner as runner_tests
from tests.unit.phase1_fakes import UNIT_TEST_NOW, InMemoryWorkflowStore
from workers.egress_proxy import EgressProxy
from workers.models import ForwardRequest

ORIGIN = proxy_tests.ORIGIN
PASSWORD = "p@ss w0rd&1"
SESSION = "sess.7f3e91aa"


def _profile(**updates: Any) -> AuthProfile:
    return sample_auth_profile().model_copy(
        update={"login_url": f"{ORIGIN}/login", "password_field": "pwd", **updates}
    )


def _login(**updates: Any) -> ActionIntent:
    profile = _profile()
    values: dict[str, Any] = {
        "action_id": "act_login",
        "assessment_id": profile.assessment_id,
        "task_id": "tsk_login",
        "action_type": ActionType.HTTP_REQUEST,
        "target": login_target(profile),
        "auth_profile": profile.profile_id,
        "risk_level": RiskLevel.LOW,
        "purpose": "Log in",
        "expected_evidence": ["http_exchange"],
        "body_secret_refs": {
            "username": profile.username_secret_ref,
            "pwd": profile.password_secret_ref,
        },
    }
    return ActionIntent(**{**values, **updates})


def _rules(**updates: Any) -> EngagementRules:
    rules = proxy_tests._rules()
    return rules.model_copy(
        update={
            "permitted_profiles": ["anonymous", "user_a"],
            "target": rules.target.model_copy(update={"allowed_paths": ["/"]}),
            **updates,
        }
    )


def test_a_passive_scan_may_send_the_declared_login_and_says_so() -> None:
    decision = evaluate(
        _login(),
        _rules(),
        UsageState(requests_used=0),
        NetFacts(resolved_ips=[proxy_tests.PUBLIC_IP]),
        UNIT_TEST_NOW,
        login=_profile(),
    )
    assert decision.decision is Decision.ALLOW
    assert any(reason.startswith("DECLARED_LOGIN") for reason in decision.reasons)


def test_without_the_recorded_login_the_same_form_is_refused() -> None:
    messages = " ".join(str(v) for v in intent_violations(_rules(), _login(), now=UNIT_TEST_NOW))
    assert "exceeds" in messages
    assert "can change state" in messages


@pytest.mark.parametrize(
    "updates",
    [
        {"target": Target(origin=ORIGIN, path="/transfer", method="POST")},
        {"target": Target(origin=ORIGIN, path="/login?next=/transfer", method="POST")},
        {"target": Target(origin=ORIGIN, path="/login", method="PUT")},
        {"target": Target(origin="http://other.example.test:8000", path="/login", method="POST")},
        {"assessment_id": "asmt_other"},
        {"auth_profile": "user_b"},
        {"risk_level": RiskLevel.CONTROLLED},
        {"body_secret_refs": {"username": "secret://assessments/asmt_001/user_a/username"}},
        {
            "body_secret_refs": {
                **_login().body_secret_refs,
                "role": "secret://assessments/asmt_001/user_a/session",
            }
        },
        {
            "body_secret_refs": {
                "username": "secret://assessments/asmt_001/user_a/username",
                "pwd": "secret://assessments/asmt_001/user_b/password",
            }
        },
    ],
)
def test_anything_but_the_exact_login_is_an_ordinary_form(updates: dict[str, Any]) -> None:
    intent = _login(**updates)
    assert not is_declared_login(intent, _profile())
    assert intent_violations(_rules(), intent, now=UNIT_TEST_NOW, login=_profile())


@pytest.mark.parametrize(
    "rules",
    [
        _rules(permitted_profiles=["anonymous"]),
        _rules(target=_rules().target.model_copy(update={"excluded_paths": ["/login"]})),
        _rules(
            target=_rules().target.model_copy(update={"origins": ["http://other.example.test:80"]})
        ),
    ],
)
def test_the_scope_still_binds_a_declared_login(rules: EngagementRules) -> None:
    assert intent_violations(rules, _login(), now=UNIT_TEST_NOW, login=_profile())


def test_expiry_and_private_addresses_still_stop_a_declared_login() -> None:
    late = _rules().authorization.expires_at + timedelta(seconds=1)
    assert intent_violations(_rules(), _login(), now=late, login=_profile())
    assert intent_violations(
        _rules(), _login(), now=UNIT_TEST_NOW, login=_profile(), resolved_address="10.0.0.5"
    )


# --------------------------------------------------------------------- proxy


def _proxy(
    transport: proxy_tests.RecordingTransport, answer: httpx.Response
) -> tuple[EgressProxy, list[dict[str, Any]], list[str]]:
    """The proxy, the traffic records it saved, and the logins it asked for."""

    traffic: list[dict[str, Any]] = []
    asked: list[str] = []

    def api(request: httpx.Request) -> httpx.Response:
        if "/auth-profiles/" in request.url.path:
            asked.append(request.url.path)
            return answer
        if request.url.path == "/proxy/traffic":
            traffic.append(json.loads(request.content))
        return httpx.Response(200, json={"consumed": 1})

    store = InMemoryWorkflowStore(rules=_rules())
    client = httpx.Client(transport=httpx.MockTransport(api))
    return proxy_tests._proxy(store, transport, api_client=client), traffic, asked


def _send(proxy: EgressProxy, intent: ActionIntent, **more: Any) -> Any:
    return proxy.forward(
        ForwardRequest(
            assessment_id=intent.assessment_id, intent=intent.model_dump(mode="json"), **more
        )
    )


def _body(fields: dict[str, str]) -> str:
    return base64.b64encode(json.dumps(fields).encode()).decode()


def test_the_proxy_sends_the_recorded_login_and_saves_no_secret() -> None:
    transport = proxy_tests.RecordingTransport(
        status_code=200,
        content=json.dumps({"ref": SESSION}).encode(),
        headers={"content-type": "application/json", "x-ticket": SESSION},
    )
    answer = httpx.Response(200, json=_profile().model_dump(mode="json"))
    proxy, traffic, asked = _proxy(transport, answer)
    response = _send(
        proxy,
        _login(),
        headers={"content-type": "application/json"},
        body_b64=_body({"username": "alice", "pwd": PASSWORD}),
    )

    assert response.status == 200
    assert SESSION in base64.b64decode(response.body_b64 or "").decode()
    assert asked == ["/proxy/assessments/asmt_001/auth-profiles/user_a"]
    [record] = traffic
    saved = json.dumps(record) + "".join(
        base64.b64decode(value).decode()
        for name, value in record.items()
        if name.endswith("body_b64") and value
    )
    assert "[REDACTED]" in saved
    assert SESSION not in saved
    assert PASSWORD not in saved
    assert "alice" not in saved


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(404, json={"detail": "no such profile"}),
        httpx.Response(503),
        httpx.Response(200, json={"not": "a profile"}),
        httpx.Response(200, json=_profile(login_url=f"{ORIGIN}/other").model_dump(mode="json")),
    ],
)
def test_without_a_matching_record_the_proxy_sends_nothing(answer: httpx.Response) -> None:
    transport = proxy_tests.RecordingTransport(status_code=200, content=b"{}")
    proxy, _traffic, _asked = _proxy(transport, answer)
    response = _send(proxy, _login(), body_b64=_body({"username": "alice", "pwd": PASSWORD}))
    assert response.decision.decision is Decision.DENY
    assert transport.requests == []


def test_a_session_echoed_by_a_page_is_not_saved_in_the_traffic_log() -> None:
    transport = proxy_tests.RecordingTransport(
        status_code=200,
        content=f"<p>your ticket is {SESSION}</p>".encode(),
        headers={"content-type": "text/html"},
    )
    proxy, traffic, asked = _proxy(transport, httpx.Response(404))
    intent = _login(
        target=Target(origin=ORIGIN, path="/home", method="GET"),
        risk_level=RiskLevel.PASSIVE,
        body_secret_refs={},
        header_secret_refs={"X-Ticket": "secret://assessments/asmt_001/user_a/session"},
        header_templates={"X-Ticket": "Ticket {value}"},
    )
    assert _send(proxy, intent, headers={"X-Ticket": f"Ticket {SESSION}"}).status == 200
    assert asked == [], "only a request with credentials needs the recorded login"
    [record] = traffic
    assert SESSION not in json.dumps(record)
    page = base64.b64decode(record["response_body_b64"]).decode()
    assert page == "<p>your ticket is [REDACTED]</p>"


# -------------------------------------------------------------------- worker


def test_login_evidence_hides_a_token_with_an_unusual_name() -> None:
    profile = _profile(
        session_token_source=SessionTokenSource.JSON_BODY,
        session_token_name="$.ref",
        session_header="X-Ticket",
        session_header_template="{value}",
        identity_json_path=None,
        identity_secret_ref=None,
    )
    forwarder = worker_tests.ScriptedForwarder(
        worker_tests._response(body={"ref": SESSION, "said": "s3cr3t-value"}),
        worker_tests._response(body={"user": "alice", "session_id": SESSION}),
    )
    secrets: InMemorySecretStore = worker_tests._secrets()
    service, objects = worker_tests._service(forwarder, secrets)
    result, evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.ESTABLISHED
    assert asyncio.run(secrets.resolve(str(profile.session_secret_ref))) == SESSION
    assert len(evidence) == 2
    for item in evidence:
        for ref in (item.artifacts.request_ref, item.artifacts.response_ref):
            raw = asyncio.run(objects.get(str(ref).removeprefix("object://"))).decode()
            inner = json.loads(json.loads(raw)["bytes"])
            body = base64.b64decode(inner["body_b64"]).decode()
            assert SESSION not in raw + body
            assert "s3cr3t-value" not in raw + body


def test_two_assessments_with_the_same_profile_name_keep_their_own_evidence() -> None:
    ids: set[str] = set()
    for assessment_id in ("asmt_001", "asmt_002"):
        forwarder = worker_tests.ScriptedForwarder(
            worker_tests._response(headers={"set-cookie": "aegis_session=tok_123"}),
            worker_tests._response(body={"user": "alice"}),
        )
        service, _objects = worker_tests._service(forwarder, worker_tests._secrets())
        _result, evidence = service.authenticate(_profile(assessment_id=assessment_id))
        ids |= {item.evidence_id for item in evidence} | {item.task_id for item in evidence}
        ids |= {payload["intent"]["action_id"] for payload in forwarder.payloads}
    assert len(ids) == 2 * (2 + 1 + 2)


# --------------------------------------------------------------- small parts


def test_known_secrets_are_hidden_in_every_common_encoding() -> None:
    secret = 'a"b&c d<e'
    page = " | ".join(
        [secret, quote_plus(secret), "a%22b%26c%20d%3Ce", 'a\\"b&c d<e', "a&quot;b&amp;c d&lt;e"]
    )
    assert hide_values(page.encode(), [secret, ""]) == b" | ".join([b"[REDACTED]"] * 5)
    assert hide_values(b"same", []) == b"same"


def test_only_addresses_in_json_become_pages() -> None:
    body = {"user": "alice", "id": "2001", "next": "/orders/2001", "docs": "https://a.test/x"}
    inner = {
        "status": 200,
        "headers": {"content-type": "application/json"},
        "body_b64": base64.b64encode(json.dumps(body).encode()).decode(),
    }
    artifact = json.dumps({"bytes": json.dumps(inner)}).encode()
    assert extract_candidate_urls(artifact) == ("/orders/2001", "https://a.test/x")


@pytest.mark.parametrize(
    ("status", "error", "task_status"),
    [
        (AuthenticationStatus.FAILED, ErrorCode.AUTHENTICATION_FAILURE, TaskStatus.FAILED),
        (AuthenticationStatus.BLOCKED, ErrorCode.SCOPE_VIOLATION, TaskStatus.BLOCKED),
    ],
)
def test_a_login_that_did_not_work_leaves_a_failed_task(
    status: AuthenticationStatus, error: ErrorCode, task_status: TaskStatus
) -> None:
    store = InMemoryWorkflowStore(
        state=AssessmentState.AUTHORIZED, rules=runner_tests._single_target_rules()
    )
    profile = sample_auth_profile()
    store.auth_profiles[(profile.assessment_id, profile.profile_id)] = profile
    answer = runner_tests._established()
    answer["authentication"] |= {
        "status": status.value,
        "error_code": error.value,
        "session_secret_ref": None,
    }
    worker = runner_tests.FakeWorkerClient(
        report=runner_tests._report(), authentications={"user_a": answer}
    )
    assert runner_tests._runner(store, worker).run_once() == 1
    [task] = [task for task in store.tasks.values() if task.auth_profile_id == "user_a"]
    assert (task.status, task.error_code) == (task_status, error)
    assert task.limitation == "Nothing was tested as this user."


def test_users_also_log_in_after_the_domains_were_mapped() -> None:
    rules = runner_tests._single_target_rules()
    store = InMemoryWorkflowStore(state=AssessmentState.DISCOVERY, rules=rules)
    profile = sample_auth_profile()
    store.auth_profiles[(profile.assessment_id, profile.profile_id)] = profile
    worker = runner_tests.FakeWorkerClient(
        report=runner_tests._report(), authentications={"user_a": runner_tests._established()}
    )
    runner_tests._runner(store, worker)._authenticate_profiles(
        profile.assessment_id, rules, UNIT_TEST_NOW, AssessmentState.DISCOVERY
    )
    assert [item.profile_id for item in store.auth_sessions.values()] == ["user_a"]
