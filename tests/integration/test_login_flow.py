"""A login from the operator's request to the target and back (ADR 023).

Everything between them is real: API, PostgreSQL, runner, worker, vault, signed
proxy tokens, egress proxy and policy. Only the network is replaced: the apps
talk in memory, and the target is a small scripted shop.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus

import httpx
import pytest
from anyio.from_thread import BlockingPortal, start_blocking_portal
from api.app import create_app
from api.deps import get_assessment_service, get_uow_factory
from api.services.assessment_service import AssessmentService
from api.settings import Settings
from evidence.object_store import LocalContentObjectStore
from fastapi import FastAPI
from fastapi.testclient import TestClient
from orchestrator.ai_context import StoredContextResolver
from orchestrator.model_provider import model_provider_from_store
from orchestrator.runner import Phase1Runner
from orchestrator.tracing import LangfuseTracer
from orchestrator.worker_client import WorkerClient
from policy_engine.secrets import EncryptedLocalSecretStore
from sqlalchemy import Engine, func, select, table, text

from aihacker_database import UnitOfWorkFactory, make_session_factory
from contracts.enums import AssessmentState, ConfidenceStatus
from model_gateway import ProviderProfile, ProviderStore, RoutingConfig
from tests.fixtures.browser import browser_server  # noqa: F401
from tests.fixtures.samples import REAL_WORLD_PROOF
from workers.control import ProxyClient, create_worker_app
from workers.egress_proxy import create_proxy_app
from workers.settings import WorkerSettings

pytestmark = pytest.mark.integration

AUTH = {"Authorization": "Bearer test-token"}
ORIGIN = "http://shop.example.test:8000"
PASSWORDS = {"alice": "p@ss w0rd&1", "bob": "b0b/secret+2"}
SESSIONS = {
    "alice": "sess.alice-7f3e91",
    "bob": "sess.bob-2c8d44",
    "root": "sess.root-9a1b55",
}
ORDERS = {"alice": "1001", "bob": "2001"}
ADMIN = {"root": "r00t&secret"}
# No link and no form: the orders exist only once the page's script has run.
SCRIPTED_PAGE = """<html><body><script>
fetch("/api/orders").then(answer => answer.json()).then(orders => {
  for (const order of orders) {
    const button = document.body.appendChild(document.createElement("button"));
    button.textContent = "Order " + order;
    button.onclick = () => fetch("/api/orders/" + order);
  }
});
document.cookie = "seen=1";
fetch("/api/basket", {method: "POST", body: JSON.stringify({sku: "x"})});
</script></body></html>"""
# Each order has one owner, also after Kairos itself has read it as the other user.
SHARED_ORDERS = {
    f"Object '{order}' owned by 'user_{owner}' is readable under identity 'user_{other}'"
    for (owner, order), other in zip(ORDERS.items(), reversed(ORDERS), strict=True)
}


class Shop:
    """Every logged-in user can read every order: the flaw the scan must find."""

    def __init__(self) -> None:
        self.scripted = False
        self.checks_admin = True
        self.rotates_session = True  # when False, login keeps the pre-login shop_sid (fixation)
        self.opened: list[str] = []
        self.logins: list[str] = []
        self.posts: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method != "GET":
            self.posts.append(path)
        if path == "/account" and request.method == "POST":
            return self._login(request)
        cookie = request.headers.get("cookie", "")
        user = next((u for u, t in SESSIONS.items() if cookie == f"shop_session={t}"), None)
        self.opened.append(path)
        if path == "/api/session" and request.method == "GET":
            return httpx.Response(
                200,
                headers={"set-cookie": "shop_sid=presession-1; Path=/; HttpOnly"},
                json={"sid": "presession-1"},
            )
        if path == "/" and user == "root":
            return httpx.Response(
                200, html='<a href="/admin/users">all</a><a href="/admin/users/7/delete">x</a>'
            )
        if path == "/" and self.scripted:
            return httpx.Response(200, html=SCRIPTED_PAGE)
        if path == "/":
            link = f'<a href="/api/orders/{ORDERS[user]}">order</a>' if user else "welcome"
            return httpx.Response(200, html=f"<html>{link}</html>")
        if user is None:
            return httpx.Response(401, json={"detail": "log in first"})
        if path == "/api/me":
            return httpx.Response(200, json={"user": user, "ref": SESSIONS[user]})
        if path == "/admin/users":
            if self.checks_admin and user != "root":
                return httpx.Response(403, json={"detail": "only for admins"})
            return httpx.Response(200, json=[*PASSWORDS, *ADMIN])
        if path == "/api/orders":
            return httpx.Response(200, json=[ORDERS[user]])
        if path.startswith("/api/orders/"):
            number = path.rsplit("/", 1)[1]
            owner = next((u for u, order in ORDERS.items() if order == number), None)
            if owner is not None:
                return httpx.Response(200, json={"order": number, "ships_to": f"{owner} street 1"})
        return httpx.Response(404, json={"detail": "not found"})

    def _login(self, request: httpx.Request) -> httpx.Response:
        assert request.url.query == b"route=login"
        fields = {name: values[0] for name, values in parse_qs(request.content.decode()).items()}
        assert set(fields) == {"who", "pwd"}
        user = fields["who"]
        self.logins.append(user)
        if (PASSWORDS | ADMIN).get(user) != fields["pwd"]:
            return httpx.Response(403, json={"detail": "wrong"})
        cookie = f"shop_session={SESSIONS[user]}; Path=/; HttpOnly"
        if self.rotates_session:
            cookie += ", shop_sid=rotated-1; Path=/; HttpOnly"
        return httpx.Response(
            200,
            headers={"set-cookie": cookie},
            json={"hello": user, "ref": SESSIONS[user]},
        )


class InMemory(httpx.BaseTransport):
    """Deliver requests to an app without a socket."""

    def __init__(self, app: FastAPI, portal: BlockingPortal) -> None:
        self._client = TestClient(app)
        self._client.portal = portal  # one shared loop: a new one per request is slow

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        answer = self._client.request(
            request.method,
            request.url.raw_path.decode("ascii"),
            headers=dict(request.headers),
            content=request.read(),
        )
        headers = {"content-type": answer.headers.get("content-type", "application/json")}
        return httpx.Response(answer.status_code, headers=headers, content=answer.content)


class Platform:
    def __init__(
        self, engine: Engine, root: Path, portal: BlockingPortal, browser_url: str | None = None
    ) -> None:
        self.engine = engine
        self.objects = root / "objects"
        self.shop = Shop()
        self.factory = UnitOfWorkFactory(make_session_factory(engine))
        secrets = EncryptedLocalSecretStore(root / "vault.bin", root / "vault.key")
        store = LocalContentObjectStore(self.objects)
        api = create_app(
            Settings(
                database_url="postgresql+psycopg://unused@127.0.0.1:9/unused",
                api_token="test-token",
                proxy_api_token="proxy-token",
                token_file=root / "token",
                vault_path=root / "vault.bin",
                vault_key_path=root / "vault.key",
                object_root=self.objects,
                worker_url="http://127.0.0.1:9",
                worker_token=None,
            )
        )
        service = AssessmentService(self.factory, secrets, store)
        api.dependency_overrides[get_uow_factory] = lambda: self.factory
        api.dependency_overrides[get_assessment_service] = lambda: service
        self.api = TestClient(api)

        settings = WorkerSettings(
            api_url="http://api.invalid",
            api_token="test-token",
            proxy_api_token="proxy-token",
            worker_token="worker-token",
            token_signing_key="test-signing-key",
            control_plane_deny_list=[],
            proxy_url="http://proxy.invalid",
            object_root=self.objects,
            timeout_seconds=5.0,
            browser_url=browser_url,
        )
        proxy = create_proxy_app(
            settings,
            resolver=lambda _host, _port: ["93.184.216.34"],
            transport=httpx.MockTransport(self.shop),
        )
        proxy.state.proxy._api_client = httpx.Client(transport=InMemory(api, portal))
        worker = create_worker_app(
            settings,
            # No signing key: the worker can only use what the runner gave it.
            proxy=ProxyClient("http://proxy.invalid", None, transport=InMemory(proxy, portal)),
            object_store=store,
            secrets=secrets,
        )
        self.runner = Phase1Runner(
            self.factory,
            WorkerClient(
                "http://worker.invalid",
                "worker-token",
                transport=InMemory(worker, portal),
                signing_key="test-signing-key",
            ),
            object_store=store,
        )

    def create(self, passwords: dict[str, str], **scope: Any) -> httpx.Response:
        body = {
            "name": "two users",
            "target_origins": [ORIGIN],
            "allowed_paths": ["/"],
            "approved_by": "security-owner",
            "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            "auth_profiles": [_login(user, password) for user, password in passwords.items()],
            "constraints": {
                "allowed_categories": ["reconnaissance"],
                "max_requests_per_second": 1000,
            },
            **REAL_WORLD_PROOF,
            **scope,
        }
        return self.api.post("/assessments", headers=AUTH, json=body)

    def scan(self, passwords: dict[str, str]) -> str:
        created = self.create(passwords)
        assert created.status_code == 201, created.text
        assessment_id = created.json()["assessment"]["assessment_id"]
        started = self.api.post(f"/assessments/{assessment_id}/start", headers=AUTH)
        assert started.status_code == 200, started.text
        for _ in range(80):
            if self.runner.run_once() == 0:
                break
        return str(assessment_id)

    def saved_text(self) -> str:
        """All rows and files the scan left behind, with every base64 part decoded."""

        parts = [path.read_text("utf-8") for path in self.objects.rglob("*") if path.is_file()]
        with self.engine.connect() as connection:
            names = connection.execute(
                text("select tablename from pg_tables where schemaname = current_schema()")
            ).scalars()
            for name in names.all():
                rows = connection.execute(
                    select(func.to_jsonb(table(name).table_valued()))
                ).scalars()
                parts.extend(json.dumps(row) for row in rows)
        found = "\n".join(parts)
        layer = found
        for _ in range(3):
            layer = "\n".join(_decoded(layer))
            found += layer
        return found


def _decoded(value: str) -> list[str]:
    texts = []
    for run in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", value):
        try:
            texts.append(base64.b64decode(run, validate=True).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError):
            continue
    return texts


def _login(user: str, password: str, session_init_path: str | None = None) -> dict[str, Any]:
    # Unusual names on purpose: hiding secrets must not depend on a field called "password".
    return {
        "profile_id": f"user_{user}",
        "name": user,
        "role": "admin" if user in ADMIN else "user",
        "login_type": "UI_FORM",
        "login_url": f"{ORIGIN}/account?route=login",
        "session_probe_path": "/api/me",
        "username_field": "who",
        "password_field": "pwd",
        "username": user,
        "password": password,
        "session_token_source": "COOKIE",
        "session_token_name": "shop_session",
        "session_header": "Cookie",
        "identity_json_path": "$.user",
        "session_init_path": session_init_path,
    }


@pytest.fixture
def platform(migrated_engine: Engine, tmp_path: Path) -> Iterator[Platform]:
    with start_blocking_portal() as portal:
        yield Platform(migrated_engine, tmp_path, portal)


def test_two_users_log_in_and_the_shared_order_is_found(platform: Platform) -> None:
    assessment_id = platform.scan(PASSWORDS)

    # A passive scan: each login was sent once, and nothing else was submitted.
    assert sorted(platform.shop.logins) == ["alice", "bob"]
    assert platform.shop.posts == ["/account", "/account"]
    with platform.factory() as unit:
        row = unit.assessments.get(assessment_id)
        assert row is not None
        assert row.assessment.state is AssessmentState.COMPLETED, row.assessment.terminal_reason
        sessions = unit.auth_sessions.list(assessment_id)
        assert {item.status.value for item in sessions} == {"ESTABLISHED"}
        assert all(len(item.evidence_ids) == 2 for item in sessions)
        findings = [item.title for item in unit.findings.list(assessment_id)]
        decisions = [
            reason
            for event in unit.audit.list(assessment_id=assessment_id, limit=500)
            for reason in event.payload.get("reasons", [])
        ]
    assert {title for title in findings if title.startswith("Object")} == SHARED_ORDERS
    assert sum(reason.startswith("DECLARED_LOGIN") for reason in decisions) == 2

    saved = platform.saved_text()
    assert "[REDACTED]" in saved
    assert "street 1" in saved, "the check below must really see the saved answers"
    for secret in (*PASSWORDS.values(), *SESSIONS.values()):
        assert secret not in saved
        assert quote_plus(secret) not in saved


@pytest.mark.parametrize("rotates", [False, True])
def test_a_pre_login_session_id_that_survives_login_is_reported(
    platform: Platform, rotates: bool
) -> None:
    platform.shop.rotates_session = rotates
    created = platform.create(
        {"alice": PASSWORDS["alice"]},
        auth_profiles=[_login("alice", PASSWORDS["alice"], session_init_path="/api/session")],
    )
    assert created.status_code == 201, created.text
    assessment_id = created.json()["assessment"]["assessment_id"]
    assert platform.api.post(f"/assessments/{assessment_id}/start", headers=AUTH).status_code == 200
    for _ in range(80):
        if platform.runner.run_once() == 0:
            break

    with platform.factory() as unit:
        [session] = unit.auth_sessions.list(assessment_id)
        assert session.session_rotated is rotates
        fixation = [
            item
            for item in unit.findings.list(assessment_id)
            if item.classification.cwe == "CWE-384"
        ]
    assert platform.shop.opened.count("/api/session") == 1
    assert len(fixation) == (0 if rotates else 1)


@pytest.mark.parametrize("checks_admin", [False, True])
def test_an_admin_page_open_to_a_normal_user_is_found(
    platform: Platform, checks_admin: bool
) -> None:
    platform.shop.checks_admin = checks_admin
    assessment_id = platform.scan({"alice": PASSWORDS["alice"], **ADMIN})

    with platform.factory() as unit:
        row = unit.assessments.get(assessment_id)
        assert row is not None
        assert row.assessment.state is AssessmentState.COMPLETED, row.assessment.terminal_reason
        # Only the admin page: that the admin can read alice's order is not a finding.
        found = [item for item in unit.findings.list(assessment_id) if item.severity.score >= 7]
    assert [item.affected.url for item in found] == (
        [] if checks_admin else [f"{ORIGIN}/admin/users"]
    )
    # Nobody, the admin, and the normal user two times; the delete link is never opened.
    assert platform.shop.opened.count("/admin/users") == 4
    assert not [path for path in platform.shop.opened if "delete" in path]


def _use_ai(
    platform: Platform, folder: Path, answer: Callable[[httpx.Request], httpx.Response]
) -> None:
    """Connect an AI the way the app saves it."""

    keys = EncryptedLocalSecretStore(folder / "ai.bin", folder / "ai.key")
    asyncio.run(keys.put("secret://providers/glm/api_key", "ai-key-value"))
    profile = ProviderProfile(
        provider_id="glm",
        display_name="GLM",
        kind="openai_compatible",
        base_url="https://ai.example.test",
        api_key_ref="secret://providers/glm/api_key",
    )
    ProviderStore(folder / "providers.json").save(
        {"glm": profile}, RoutingConfig(default_provider_id="glm", default_model_id="glm-test")
    )
    platform.runner._model_provider = model_provider_from_store(
        folder / "providers.json",
        secret_store=keys,
        transport=httpx.MockTransport(answer),
        context_resolver=StoredContextResolver(LocalContentObjectStore(platform.objects)),
    )


def test_the_ai_gets_the_pages_of_the_scan_without_private_data(
    platform: Platform, tmp_path: Path
) -> None:
    asked: list[str] = []

    def ai(request: httpx.Request) -> httpx.Response:
        question = json.loads(request.content)["messages"][1]["content"]
        asked.append(question)
        pages = json.loads(question[question.index('{"pages"') :])["pages"]
        order = next(page for page in pages if page["page"] == "GET /api/orders/{id}")
        idea = {
            "statement": "One user may open another user's order.",
            "endpoint": order["page"],
            "parameter": "id",
            "evidence_refs": order["evidence_refs"][:1],
        }
        invented = {**idea, "endpoint": "GET /admin"}
        content = json.dumps({"hypotheses": [invented, idea]})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    _use_ai(platform, tmp_path, ai)
    assessment_id = platform.scan(PASSWORDS)

    (question,) = asked
    assert '"requested_by":["user 1","user 2"]' in question
    assert "CWE-639" in question
    for private in ("shop.example.test", "street 1", *PASSWORDS, *PASSWORDS.values()):
        assert private not in question
    for session in SESSIONS.values():
        assert session not in question
    with platform.factory() as unit:
        ideas = [
            item
            for item in unit.hypotheses.list(assessment_id)
            if "One user may open" in item.statement
        ]
        (run,) = [
            item
            for item in unit.agent_runs.list_for_assessment(assessment_id)
            if item.metadata["model_used"]
        ]
        findings = {item.title for item in unit.findings.list(assessment_id)}
    assert [item.statement for item in ideas] == [
        "GET /api/orders/{id}: One user may open another user's order."
    ]
    assert ideas[0].status is ConfidenceStatus.SUSPECTED, "an AI idea proves nothing"
    assert {title for title in findings if title.startswith("Object")} == SHARED_ORDERS
    assert run.metadata["rejected"] == 1
    (sent,) = run.metadata["context_refs"]
    saved = (platform.objects / sent.removeprefix("object://")).read_text("utf-8")
    assert question.endswith(saved), "what the AI was told must be on file"


def test_a_scan_is_one_trace_in_langfuse_without_the_customers_data(
    platform: Platform, tmp_path: Path
) -> None:
    sent: list[bytes] = []
    asked: list[bytes] = []

    def langfuse(request: httpx.Request) -> httpx.Response:
        sent.append(request.content)
        return httpx.Response(200, json={})

    def ai(request: httpx.Request) -> httpx.Response:
        asked.append(request.content)
        answer = {"message": {"content": '{"hypotheses": [], "note": "the answer"}'}}
        usage = {"prompt_tokens": 11, "completion_tokens": 7}
        return httpx.Response(200, json={"choices": [answer], "usage": usage})

    _use_ai(platform, tmp_path, ai)
    platform.runner._tracer = LangfuseTracer(
        "https://langfuse.example.test",
        "pk-test",
        "sk-test",
        environment="lab",
        transport=httpx.MockTransport(langfuse),
    )

    assessment_id = platform.scan(PASSWORDS)

    assert len(asked) == 1
    (body,) = sent
    spans = json.loads(body)["resourceSpans"][0]["scopeSpans"][0]["spans"]
    values = [
        {item["key"]: item["value"]["stringValue"] for item in span["attributes"]} for span in spans
    ]
    assert {span["traceId"] for span in spans} == {spans[0]["traceId"]}
    ids = [span["spanId"] for span in spans]
    assert len(set(ids)) == len(ids)
    assert "parentSpanId" not in spans[0]
    assert all(span["parentSpanId"] in ids for span in spans[1:])
    assert all(item["langfuse.environment"] == "lab" for item in values)
    with platform.factory() as unit:
        tasks, actions = len(unit.tasks.list(assessment_id)), unit.executions.count(assessment_id)
    kinds = [item["langfuse.observation.type"] for item in values]
    assert actions > 0
    assert (kinds.count("span"), kinds.count("tool")) == (tasks, actions)
    assert {span["name"] for span in spans} >= {"HTTP_REQUEST", "model-call"}
    call = values[kinds.index("generation")]
    assert call["langfuse.observation.model.name"] == "glm-test"
    assert json.loads(call["langfuse.observation.usage_details"]) == {"input": 11, "output": 7}
    assert call["langfuse.observation.metadata.prompt_id"] == "kairos.surface_review"

    prompt = json.loads(asked[0])["messages"][0]["content"]
    private = ["shop.example.test", "/api/", "two users", *PASSWORDS, *PASSWORDS.values()]
    for text_ in (*private, *SESSIONS.values(), "ai-key-value", "the answer", prompt[:40]):
        assert text_ not in body.decode()


def test_the_shared_order_is_found_in_a_page_made_of_scripts(
    migrated_engine: Engine,
    tmp_path: Path,
    browser_server: str,  # noqa: F811
) -> None:
    with start_blocking_portal() as portal:
        platform = Platform(migrated_engine, tmp_path, portal, browser_server)
        platform.shop.scripted = True
        assessment_id = platform.scan(PASSWORDS)

    assert platform.shop.posts == ["/account", "/account"], "the script's POST must not be sent"
    with platform.factory() as unit:
        row = unit.assessments.get(assessment_id)
        assert row is not None
        assert row.assessment.state is AssessmentState.COMPLETED, row.assessment.terminal_reason
        findings = [item.title for item in unit.findings.list(assessment_id)]
        forms = [(item.method, item.action_url) for item in unit.forms.list(assessment_id)]
    assert {title for title in findings if title.startswith("Object")} == SHARED_ORDERS
    assert ("POST", f"{ORIGIN}/api/basket") in forms
    saved = platform.saved_text()
    for secret in (*PASSWORDS.values(), *SESSIONS.values()):
        assert secret not in saved


def test_without_a_browser_a_page_made_of_scripts_is_a_named_gap(platform: Platform) -> None:
    platform.shop.scripted = True
    assessment_id = platform.scan(PASSWORDS)
    with platform.factory() as unit:
        row = unit.assessments.get(assessment_id)
    assert row is not None
    assert row.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS
    assert "3 page(s) with scripts could not be opened" in str(row.assessment.terminal_reason)


def test_a_failed_login_is_never_reported_as_a_clean_scan(platform: Platform) -> None:
    assessment_id = platform.scan({**PASSWORDS, "bob": "not-his-password"})

    assert sorted(platform.shop.logins) == ["alice", "bob"]
    with platform.factory() as unit:
        row = unit.assessments.get(assessment_id)
    assert row is not None
    assert row.assessment.state is AssessmentState.COMPLETED_WITH_LIMITATIONS
    reason = str(row.assessment.terminal_reason)
    assert "login failed for user_bob (AUTHENTICATION_FAILURE)" in reason
    assert "user_alice" not in reason


@pytest.mark.parametrize(
    ("scope", "message"),
    [
        ({"excluded_paths": ["/account"]}, "login page"),
        ({"target_origins": ["http://other.example.test:8000"]}, "login page"),
        ({"allowed_paths": ["/account"]}, "session check page"),
    ],
)
def test_a_login_outside_the_scope_is_refused_at_once(
    platform: Platform, tmp_path: Path, scope: dict[str, Any], message: str
) -> None:
    answer = platform.create(PASSWORDS, **scope)
    assert answer.status_code == 422, answer.text
    assert message in answer.text
    assert "outside the allowed scope" in answer.text
    assert not (tmp_path / "vault.bin").exists(), "a refused login must not be stored"
    assert platform.api.get("/assessments", headers=AUTH).json()["total"] == 0
