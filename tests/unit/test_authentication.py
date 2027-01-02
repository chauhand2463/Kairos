"""Worker-side declarative authentication tests.

No sockets and no labs: the proxy is a scripted in-memory forwarder and the
vault is an in-memory fake. These tests verify that credentials never escape
into contracts or evidence and that every exchange is a typed proxy forward.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
from evidence.hashing import canonical_json_bytes
from policy_engine.redaction import REDACTED

from contracts.action import ActionIntent
from contracts.assessment import AuthProfile
from contracts.auth import AuthenticationResult
from contracts.enums import (
    AuthenticationStatus,
    Decision,
    ErrorCode,
    LoginType,
    SessionTokenSource,
)
from contracts.fakes import InMemorySecretStore
from contracts.policy import PolicyDecision
from tests.fixtures.samples import sample_auth_profile
from tests.unit.phase1_fakes import UNIT_TEST_NOW, InMemoryObjectStore
from workers.authentication import (
    AuthenticationService,
    _cookie_value,
    _json_path,
    sanitize_response_bytes,
)
from workers.models import ForwardResponse

ASSESSMENT_ID = "asmt_001"


def _envelope(payload: dict[str, Any]) -> str:
    encoded = canonical_json_bytes(payload).decode("utf-8")
    return base64.b64encode(canonical_json_bytes({"bytes": encoded})).decode("ascii")


def _body(value: dict[str, Any]) -> str:
    return base64.b64encode(canonical_json_bytes(value)).decode("ascii")


def _decision() -> PolicyDecision:
    return PolicyDecision(
        decision_id="dec_auth_001",
        intent_id="act_auth",
        assessment_id=ASSESSMENT_ID,
        decision=Decision.ALLOW,
        reasons=["WITHIN_SCOPE: verified"],
        policy_version="policy-1.0.0",
        decided_at=UNIT_TEST_NOW,
    )


def _response(
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    decision: Decision = Decision.ALLOW,
    error_code: str | None = None,
    with_envelopes: bool = True,
) -> ForwardResponse:
    raw_body = _body(body or {"ok": True})
    return ForwardResponse(
        decision=_decision().model_copy(update={"decision": decision}),
        status=status,
        headers=headers or {"content-type": "application/json"},
        body_b64=raw_body,
        request_b64=_envelope(
            {
                "method": "POST",
                "url": "http://93.184.216.34:8000/login",
                "headers": {"content-type": "application/json", "cookie": "aegis_session=tok_123"},
                "body_b64": raw_body,
            }
        )
        if with_envelopes
        else base64.b64encode(b"not-a-proxy-envelope").decode("ascii"),
        response_b64=_envelope({"status": status, "headers": headers or {}, "body_b64": raw_body})
        if with_envelopes
        else None,
        resolved_ips=["93.184.216.34"],
        error_code=error_code,
    )


class ScriptedForwarder:
    """Replays scripted proxy responses and records every typed forward."""

    def __init__(self, *responses: ForwardResponse) -> None:
        self.responses = list(responses)
        self.payloads: list[dict[str, Any]] = []

    def forward(
        self, payload: dict[str, Any], *, proxy_token: str | None = None
    ) -> ForwardResponse:
        self.payloads.append(payload)
        if not self.responses:
            raise AssertionError("unexpected proxy forward")
        return self.responses.pop(0)


class _Settings:
    worker_id = "worker-unit"


def _secrets() -> InMemorySecretStore:
    store = InMemorySecretStore()
    profile = sample_auth_profile()
    import asyncio

    asyncio.run(store.put(str(profile.username_secret_ref), "alice"))
    asyncio.run(store.put(str(profile.password_secret_ref), "s3cr3t-value"))
    asyncio.run(store.put(str(profile.identity_secret_ref), "alice"))
    return store


def _service(
    forwarder: ScriptedForwarder, secrets: InMemorySecretStore
) -> tuple[AuthenticationService, InMemoryObjectStore]:
    objects = InMemoryObjectStore()
    service = AuthenticationService(
        forwarder, secrets, objects, _Settings(), clock=lambda: UNIT_TEST_NOW
    )
    return service, objects


def _profile(**updates: Any) -> AuthProfile:
    return sample_auth_profile().model_copy(update=updates)


def test_cookie_login_establishes_session_without_leaking_secrets() -> None:
    profile = _profile(login_type=LoginType.API_JSON)
    forwarder = ScriptedForwarder(
        _response(
            headers={"set-cookie": "aegis_session=tok_123; Path=/; HttpOnly"},
            body={"ok": True, "token": "tok_123"},
        ),
        _response(headers={"content-type": "application/json"}, body={"user": "alice"}),
    )
    secrets = _secrets()
    service, objects = _service(forwarder, secrets)

    result, evidence = service.authenticate(profile)

    assert isinstance(result, AuthenticationResult)
    assert result.status is AuthenticationStatus.ESTABLISHED
    assert result.session_secret_ref == profile.session_secret_ref
    assert result.probe_status == 200
    assert len(evidence) == 2
    assert result.evidence_ids == [item.evidence_id for item in evidence]
    import asyncio

    assert asyncio.run(secrets.resolve(str(profile.session_secret_ref))) == "tok_123"

    # Both exchanges went through the proxy as typed forwards.
    assert len(forwarder.payloads) == 2
    login_intent = ActionIntent.model_validate(forwarder.payloads[0]["intent"])
    assert login_intent.target.path == "/login"
    assert login_intent.body_secret_refs == {
        "username": str(profile.username_secret_ref),
        "password": str(profile.password_secret_ref),
    }
    probe_intent = ActionIntent.model_validate(forwarder.payloads[1]["intent"])
    assert probe_intent.target.path == "/api/me"
    assert probe_intent.header_secret_refs == {"cookie": str(profile.session_secret_ref)}

    # No plaintext credential or session token is persisted in evidence.
    stored = b"\n".join(objects.objects.values())
    assert b"s3cr3t-value" not in stored
    assert b"tok_123" not in stored
    assert REDACTED.encode() in stored


def test_failed_login_status_records_failure_without_session() -> None:
    profile = _profile(login_type=LoginType.API_JSON)
    forwarder = ScriptedForwarder(_response(status=401))
    secrets = _secrets()
    service, objects = _service(forwarder, secrets)

    result, _evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.FAILED
    assert result.error_code is ErrorCode.AUTHENTICATION_FAILURE
    assert result.session_secret_ref is None
    assert len(forwarder.payloads) == 1  # no probe after a failed login

    assert str(profile.session_secret_ref) not in secrets
    assert objects.objects


@pytest.mark.parametrize("code", [ErrorCode.SCOPE_VIOLATION, ErrorCode.TARGET_UNAVAILABLE])
def test_policy_blocked_login_never_issues_a_probe(code: ErrorCode) -> None:
    profile = _profile(login_type=LoginType.API_JSON)
    denied = _response(
        decision=Decision.DENY,
        error_code=code.value,
        with_envelopes=False,
    )
    forwarder = ScriptedForwarder(denied)
    secrets = _secrets()
    service, _objects = _service(forwarder, secrets)

    result, evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.FAILED
    assert result.error_code is code
    assert evidence == []
    assert len(forwarder.payloads) == 1


def test_json_body_token_and_header_replay() -> None:
    profile = _profile(
        login_type=LoginType.API_JSON,
        session_token_source=SessionTokenSource.JSON_BODY,
        session_token_name="$.data.access_token",
        session_header="authorization",
        session_header_template="Bearer {value}",
        identity_json_path=None,
        identity_secret_ref=None,
    )
    forwarder = ScriptedForwarder(
        _response(body={"data": {"access_token": "jwt-abc"}}),
        _response(body={"ok": True}),
    )
    secrets = _secrets()
    service, _objects = _service(forwarder, secrets)

    result, evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.ESTABLISHED
    assert len(evidence) == 2
    import asyncio

    assert asyncio.run(secrets.resolve(str(profile.session_secret_ref))) == "jwt-abc"
    assert forwarder.payloads[1]["headers"]["authorization"] == "Bearer jwt-abc"
    assert "jwt-abc" not in forwarder.payloads[1]["intent"]


def test_custom_session_header_is_redacted_in_probe_evidence() -> None:
    profile = _profile(
        login_type=LoginType.API_JSON,
        session_header="x-arcane-session",
        session_header_template="Bearer {value}",
        identity_json_path=None,
        identity_secret_ref=None,
    )
    forwarder = ScriptedForwarder(
        _response(headers={"set-cookie": "aegis_session=tok_123"}),
        _response(body={"ok": True}),
    )
    secrets = _secrets()
    service, objects = _service(forwarder, secrets)

    result, evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.ESTABLISHED
    assert len(evidence) == 2
    stored = b"\n".join(objects.objects.values())
    assert b"tok_123" not in stored
    assert forwarder.payloads[1]["headers"]["x-arcane-session"] == "Bearer tok_123"


def test_identity_mismatch_fails_the_session() -> None:
    profile = _profile(login_type=LoginType.API_JSON)
    forwarder = ScriptedForwarder(
        _response(headers={"set-cookie": "aegis_session=tok_123"}),
        _response(body={"user": "mallory"}),
    )
    secrets = _secrets()
    service, _objects = _service(forwarder, secrets)

    result, _evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.FAILED
    assert result.error_code is ErrorCode.AUTHENTICATION_FAILURE
    assert result.probe_status == 200
    assert result.session_secret_ref is None


def test_anonymous_profile_needs_no_exchange() -> None:
    profile = _profile(
        login_type=LoginType.NONE,
        username_secret_ref=None,
        password_secret_ref=None,
        login_url=None,
        session_probe_path=None,
        username_field=None,
        password_field=None,
        session_token_source=SessionTokenSource.NONE,
        session_header=None,
        session_secret_ref=None,
        identity_json_path=None,
        identity_secret_ref=None,
    )
    forwarder = ScriptedForwarder()
    service, objects = _service(forwarder, _secrets())

    result, evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.ESTABLISHED
    assert result.session_secret_ref is None
    assert evidence == []
    assert forwarder.payloads == []
    assert objects.objects == {}


def test_json_path_and_cookie_helpers() -> None:
    assert _json_path({"a": {"b": [{"c": 7}]}}, "$.a.b[0].c") == 7
    assert _json_path({"a": 1}, "$.missing") is None
    assert _json_path([1, 2], "$[1]") == 2
    assert _cookie_value("sid=abc; Path=/, other=def", "sid") == "abc"
    assert _cookie_value("sid=abc; Path=/", "missing") is None


def test_missing_credentials_fail_before_any_proxy_call() -> None:
    forwarder = ScriptedForwarder()
    service, _objects = _service(forwarder, InMemorySecretStore())

    result, evidence = service.authenticate(_profile(login_type=LoginType.API_JSON))

    assert result.status is AuthenticationStatus.FAILED
    assert result.error_code is ErrorCode.AUTHENTICATION_FAILURE
    assert evidence == []
    assert forwarder.payloads == []


def test_a_session_inside_a_requested_address_is_hidden() -> None:
    inner = {"requests": [{"method": "GET", "url": "http://s.test/a?ref=S3CRET", "fields": []}]}
    raw = canonical_json_bytes({"bytes": canonical_json_bytes(inner).decode()})
    cleaned = sanitize_response_bytes(raw, ["S3CRET"])
    assert b"S3CRET" not in cleaned
    assert b"http://s.test/a?ref=" in cleaned


def test_session_fixation_detected_when_pre_login_cookie_survives_login() -> None:
    profile = _profile(login_type=LoginType.API_JSON, session_init_path="/api/session")
    forwarder = ScriptedForwarder(
        _response(headers={"set-cookie": "aegis_sid=presession-xyz; Path=/; HttpOnly"}),
        # login sets only the auth cookie; it never replaces aegis_sid.
        _response(
            headers={"set-cookie": "aegis_session=tok_123; Path=/; HttpOnly"},
            body={"ok": True, "token": "tok_123"},
        ),
        _response(body={"user": "alice"}),
    )
    secrets = _secrets()
    service, objects = _service(forwarder, secrets)

    result, evidence = service.authenticate(profile)

    assert result.status is AuthenticationStatus.ESTABLISHED
    assert result.session_rotated is False
    assert len(evidence) == 3
    # The login carried the pre-login cookie...
    assert "aegis_sid=presession-xyz" in forwarder.payloads[1]["headers"]["cookie"]
    # ...but the pre-login session value is never stored in evidence.
    import asyncio

    for key in list(objects.objects):
        assert b"presession-xyz" not in asyncio.run(objects.get(key))


def test_session_rotated_when_login_replaces_the_pre_login_id() -> None:
    profile = _profile(login_type=LoginType.API_JSON, session_init_path="/api/session")
    forwarder = ScriptedForwarder(
        _response(headers={"set-cookie": "aegis_sid=presession-xyz; Path=/; HttpOnly"}),
        _response(
            headers={
                "set-cookie": "aegis_sid=rotated-new; Path=/, aegis_session=tok_123; HttpOnly"
            },
            body={"ok": True, "token": "tok_123"},
        ),
        _response(body={"user": "alice"}),
    )
    result, _evidence = _service(forwarder, _secrets())[0].authenticate(profile)

    assert result.status is AuthenticationStatus.ESTABLISHED
    assert result.session_rotated is True


def test_no_pre_login_page_means_no_fixation_verdict() -> None:
    profile = _profile(login_type=LoginType.API_JSON)
    forwarder = ScriptedForwarder(
        _response(
            headers={"set-cookie": "aegis_session=tok_123; Path=/; HttpOnly"},
            body={"ok": True, "token": "tok_123"},
        ),
        _response(body={"user": "alice"}),
    )
    result, evidence = _service(forwarder, _secrets())[0].authenticate(profile)
    assert result.session_rotated is None
    assert len(evidence) == 2
