"""Declarative, recipe-driven authentication through the scope-aware proxy.

Credential values are resolved locally from a ``SecretStore`` and exist only
for the lifetime of one login/probe exchange. Only ``secret://`` references
cross the control boundary; no plaintext value is written to a contract, an
evidence artifact, a log, or a return value. Every HTTP exchange is evaluated
by the same scope-aware proxy used for passive discovery.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import re
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlencode

from evidence.hashing import canonical_json_bytes, sha256_hex
from evidence.object_store import LocalContentObjectStore
from policy_engine.redaction import REDACTED, hide_values, redact_headers, redact_text
from policy_engine.validators import login_target

from contracts.action import ActionIntent, Target
from contracts.assessment import AuthProfile
from contracts.auth import AuthenticationResult, login_task_id
from contracts.enums import (
    ActionType,
    AuthenticationStatus,
    Decision,
    ErrorCode,
    EvidenceType,
    LoginType,
    RiskLevel,
    SessionTokenSource,
)
from contracts.evidence import (
    Evidence,
    EvidenceArtifacts,
    EvidenceContext,
    EvidenceIntegrity,
    EvidenceTarget,
)
from contracts.interfaces import SecretStore
from workers.models import ForwardResponse


class NullSecretStore:
    """Safe default for workers that never handle credentials.

    Anonymous-only workers resolve nothing and persist nothing; real secret
    access is injected only by the application factory.
    """

    async def resolve(self, ref: str) -> str:
        raise KeyError(ref)

    async def put(self, ref: str, value: str) -> None:
        return None

    async def delete(self, ref: str) -> None:
        return None


class Forwarder(Protocol):
    """Structural type for the proxy client used by the authentication service."""

    def forward(
        self, payload: dict[str, Any], *, proxy_token: str | None = None
    ) -> ForwardResponse: ...


def _run(coro: Any) -> Any:
    """Run one secret-store coroutine from a synchronous worker endpoint."""

    return asyncio.run(coro)


def _header(headers: dict[str, str], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _cookie_value(set_cookie: str, name: str) -> str | None:
    """Extract one named cookie from a (possibly combined) Set-Cookie value."""

    pattern = re.compile(
        rf"(?i)(?:^|[,;\s]){re.escape(name)}=([^;,]+)",
    )
    match = pattern.search(set_cookie)
    return match.group(1).strip() if match else None


# A cookie whose name looks like a session identifier; others (locale, csrf) are ignored.
_SESSION_COOKIE_RE = re.compile(r"(?i)sid|sess|auth|token|jwt")


def _all_cookies(set_cookie: str) -> dict[str, str]:
    """Every ``name=value`` a (possibly combined) Set-Cookie header sets."""

    cookies: dict[str, str] = {}
    for part in set_cookie.split(","):
        head = part.split(";", 1)[0].strip()
        if "=" in head:
            name, _, value = head.partition("=")
            name = name.strip()
            # shortcut: skip cookie attributes that also contain '='; none are session ids.
            if name and name.lower() not in {"expires", "max-age", "path", "domain", "samesite"}:
                cookies[name] = value.strip()
    return cookies


def session_cookies(set_cookie: str) -> dict[str, str]:
    """Only the session-identifier cookies from a Set-Cookie header."""

    return {n: v for n, v in _all_cookies(set_cookie).items() if _SESSION_COOKIE_RE.search(n)}


def session_rotated(pre_login: dict[str, str], login_set_cookie: str) -> bool | None:
    """Did login replace the pre-login session id? None when there was none to judge.

    False (session fixation) when a session cookie the client held before login is
    still valid after it, because login neither replaced nor cleared it.
    """

    if not pre_login:
        return None
    after = _all_cookies(login_set_cookie)
    survived = [name for name, value in pre_login.items() if after.get(name, value) == value]
    return not survived


def _exchange_hash(profile: AuthProfile, purpose: str) -> str:
    """Two assessments may both have a ``user_a``; their logins are different actions."""

    return sha256_hex(canonical_json_bytes([profile.assessment_id, profile.profile_id, purpose]))


def _json_path(payload: Any, path: str | None) -> Any:
    """Walk a simple ``$.field[0].field`` path; return None when absent."""

    if not path:
        return payload
    if not path.startswith("$"):
        return None
    current: Any = payload
    for token in re.findall(r"[^.\[\]]+", path[1:]):
        if isinstance(current, dict):
            if token not in current:
                return None
            current = current[token]
        elif isinstance(current, list):
            if not token.isdigit() or int(token) >= len(current):
                return None
            current = current[int(token)]
        else:
            return None
    return current


def _body_from_json(value: Any) -> bytes:
    return canonical_json_bytes(value)


def _login_body(profile: AuthProfile, username: str, password: str) -> tuple[bytes, str]:
    """Build only the typed credential fields declared by the login recipe."""

    username_field = profile.username_field
    password_field = profile.password_field
    if username_field is None or password_field is None:
        raise ValueError("login recipe requires username_field and password_field")
    values = {username_field: username, password_field: password}
    if profile.login_type is LoginType.API_JSON:
        return _body_from_json(values), "application/json"
    return urlencode(values).encode("utf-8"), "application/x-www-form-urlencoded"


def resolve_headers(
    secrets: SecretStore, intent: ActionIntent, base: dict[str, str]
) -> dict[str, str]:
    """Resolve header secret references into concrete request headers.

    This is the only place a stored secret becomes a header value. Templates
    may only wrap the value; contracts reject line breaks in templates.
    """

    headers = dict(base)
    for name, ref in intent.header_secret_refs.items():
        value = _run(secrets.resolve(ref))
        template = intent.header_templates.get(name, "{value}")
        headers[name] = template.replace("{value}", value)
    return headers


def secret_values(secrets: SecretStore, intent: ActionIntent) -> list[str]:
    """Every secret this intent sends, so that saved copies can hide them by value."""

    values: list[str] = []
    for ref in (*intent.header_secret_refs.values(), *intent.body_secret_refs.values()):
        try:
            values.append(_run(secrets.resolve(ref)))
        except KeyError:
            continue
    return values


def _decode_envelope(raw: bytes) -> dict[str, Any] | None:
    try:
        outer = json.loads(raw.decode("utf-8"))
        if not isinstance(outer, dict) or not isinstance(outer.get("bytes"), str):
            return None
        inner = json.loads(str(outer["bytes"]))
        return inner if isinstance(inner, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _encode_envelope(inner: dict[str, Any]) -> bytes:
    return canonical_json_bytes({"bytes": canonical_json_bytes(inner).decode("utf-8")})


def sanitize_request_bytes(
    raw: bytes, intent: ActionIntent, secrets: SecretStore, hide: Iterable[str] = ()
) -> bytes:
    """Return an evidence-safe copy of a captured request envelope.

    Known sensitive headers are masked, every secret-sourced header is masked
    by name, and each resolved body secret is replaced in the decoded body
    before re-encoding. The original bytes are never persisted.
    """

    inner = _decode_envelope(raw)
    if inner is None:
        return redact_bytes_text(raw)
    headers = {str(key): str(value) for key, value in (inner.get("headers") or {}).items()}
    masked = redact_headers(headers)
    for name in intent.header_secret_refs:
        if name in masked:
            masked[name] = REDACTED
    inner["headers"] = masked
    encoded = inner.get("body_b64")
    if isinstance(encoded, str) and encoded:
        try:
            body = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):  # pragma: no cover - defensive
            body = b""
        body = hide_values(body, [*secret_values(secrets, intent), *hide])
        inner["body_b64"] = base64.b64encode(
            redact_text(body.decode("utf-8", errors="replace")).encode("utf-8")
        ).decode("ascii")
    return _encode_envelope(inner)


def sanitize_response_bytes(raw: bytes, hide: Iterable[str] = ()) -> bytes:
    """Mask sensitive headers, secret-like JSON fields and every value in ``hide``."""

    hidden = list(hide)
    inner = _decode_envelope(raw)
    if inner is None:
        return redact_bytes_text(hide_values(raw, hidden))
    headers = {str(key): str(value) for key, value in (inner.get("headers") or {}).items()}
    inner["headers"] = {
        name: hide_values(value.encode("utf-8"), hidden).decode("utf-8")
        for name, value in redact_headers(headers).items()
    }
    for request in inner.get("requests", []):  # only in a browser visit
        request["url"] = redact_text(hide_values(request["url"].encode(), hidden).decode())
    encoded = inner.get("body_b64")
    if isinstance(encoded, str) and encoded:
        try:
            body = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):  # pragma: no cover - defensive
            body = b""
        cleaned = redact_text(hide_values(body, hidden).decode("utf-8", errors="replace"))
        inner["body_b64"] = base64.b64encode(cleaned.encode("utf-8")).decode("ascii")
    return _encode_envelope(inner)


def redact_bytes_text(raw: bytes) -> bytes:
    """Fallback redaction for bytes that are not a proxy envelope."""

    return redact_text(raw.decode("utf-8", errors="replace")).encode("utf-8")


class AuthenticationService:
    """Authenticate one declared profile and probe the resulting session."""

    def __init__(
        self,
        proxy: Forwarder,
        secrets: SecretStore,
        objects: LocalContentObjectStore,
        settings: Any,
        *,
        clock: Callable[[], datetime] | None = None,
        proxy_token: str | None = None,
    ) -> None:
        self._proxy = proxy
        self._secrets = secrets
        self._objects = objects
        self._settings = settings
        self._clock = clock or (lambda: datetime.now(UTC))
        # Runner-minted token for the login URL's origin; used for both the
        # login POST and the session probe against the same origin.
        self._proxy_token = proxy_token

    def authenticate(self, profile: AuthProfile) -> tuple[AuthenticationResult, list[Evidence]]:
        """Run the declarative login recipe and return only references/evidence."""

        now = self._clock()
        if profile.login_type is LoginType.NONE:
            return (
                AuthenticationResult(
                    assessment_id=profile.assessment_id,
                    profile_id=profile.profile_id,
                    status=AuthenticationStatus.ESTABLISHED,
                    evidence_ids=[],
                    observed_at=now,
                ),
                [],
            )

        evidence: list[Evidence] = []
        try:
            username = _run(self._secrets.resolve(str(profile.username_secret_ref)))
            password = _run(self._secrets.resolve(str(profile.password_secret_ref)))
        except KeyError:
            return self._failed(profile, now, ErrorCode.AUTHENTICATION_FAILURE), []

        target = login_target(profile)
        pre_login, pre_values, init_evidence = self._pre_login_session(profile, now)
        evidence.extend(init_evidence)
        body, content_type = _login_body(profile, username, password)
        login_intent = ActionIntent(
            action_id=f"act_auth_login_{_exchange_hash(profile, 'login')[:12]}",
            assessment_id=profile.assessment_id,
            task_id=login_task_id(profile.assessment_id, profile.profile_id),
            action_type=ActionType.HTTP_REQUEST,
            target=target,
            auth_profile=profile.profile_id,
            risk_level=RiskLevel.LOW,
            purpose=f"Declarative login for profile {profile.profile_id}",
            expected_evidence=["http_exchange"],
            body_secret_refs={
                str(profile.username_field): str(profile.username_secret_ref),
                str(profile.password_field): str(profile.password_secret_ref),
            },
        )
        login_response = self._proxy.forward(
            {
                "assessment_id": profile.assessment_id,
                "intent": login_intent.model_dump(mode="json"),
                "headers": {
                    "accept": "*/*",
                    "content-type": content_type,
                    "user-agent": "kairos-worker/0.1",
                    **(
                        {"cookie": "; ".join(f"{n}={v}" for n, v in pre_login.items())}
                        if pre_login
                        else {}
                    ),
                },
                "body_b64": base64.b64encode(body).decode("ascii"),
            },
            proxy_token=self._proxy_token,
        )
        token = self._extract_token(profile, login_response)
        rotated = session_rotated(
            pre_login, _header(dict(login_response.headers), "set-cookie") or ""
        )
        hidden = [password, token or "", *pre_values]
        login_evidence = self._capture(
            profile,
            login_intent,
            login_response,
            "login",
            now,
            hidden,
        )
        if login_evidence is not None:
            evidence.append(login_evidence)

        blocked = self._blocked(login_response)
        if blocked is not None:
            result = self._failed(profile, now, blocked)
            return self._with_evidence(result, evidence), evidence
        if login_response.status not in profile.success_statuses:
            result = self._failed(profile, now, ErrorCode.AUTHENTICATION_FAILURE)
            return self._with_evidence(result, evidence), evidence

        if not token:
            result = self._failed(profile, now, ErrorCode.AUTHENTICATION_FAILURE)
            return self._with_evidence(result, evidence), evidence

        _run(self._secrets.put(str(profile.session_secret_ref), token))

        probe_intent = ActionIntent(
            action_id=f"act_auth_probe_{_exchange_hash(profile, 'probe')[:12]}",
            assessment_id=profile.assessment_id,
            task_id=login_task_id(profile.assessment_id, profile.profile_id),
            action_type=ActionType.HTTP_REQUEST,
            target=Target(
                origin=target.origin,
                path=str(profile.session_probe_path),
                method=profile.probe_method,
            ),
            auth_profile=profile.profile_id,
            risk_level=RiskLevel.PASSIVE,
            purpose=f"Session probe for profile {profile.profile_id}",
            expected_evidence=["http_exchange"],
            header_secret_refs={str(profile.session_header): str(profile.session_secret_ref)},
            header_templates={
                str(profile.session_header): profile.session_header_template or "{value}"
            },
        )
        probe_headers = resolve_headers(
            self._secrets,
            probe_intent,
            {"accept": "*/*", "user-agent": "kairos-worker/0.1"},
        )
        probe_response = self._proxy.forward(
            {
                "assessment_id": profile.assessment_id,
                "intent": probe_intent.model_dump(mode="json"),
                "headers": probe_headers,
                "body_b64": None,
            },
            proxy_token=self._proxy_token,
        )
        probe_evidence = self._capture(
            profile,
            probe_intent,
            probe_response,
            "probe",
            now,
            hidden,
        )
        if probe_evidence is not None:
            evidence.append(probe_evidence)

        blocked = self._blocked(probe_response)
        if blocked is not None:
            result = self._failed(profile, now, blocked, probe_status=probe_response.status)
            return self._with_evidence(result, evidence), evidence
        if probe_response.status not in profile.probe_expected_statuses:
            result = self._failed(
                profile, now, ErrorCode.AUTHENTICATION_FAILURE, probe_status=probe_response.status
            )
            return self._with_evidence(result, evidence), evidence
        if not self._identity_matches(profile, probe_response, username):
            result = self._failed(
                profile, now, ErrorCode.AUTHENTICATION_FAILURE, probe_status=probe_response.status
            )
            return self._with_evidence(result, evidence), evidence

        result = AuthenticationResult(
            assessment_id=profile.assessment_id,
            profile_id=profile.profile_id,
            status=AuthenticationStatus.ESTABLISHED,
            session_secret_ref=str(profile.session_secret_ref),
            evidence_ids=[item.evidence_id for item in evidence],
            probe_status=probe_response.status,
            session_rotated=rotated,
            observed_at=now,
        )
        return result, evidence

    # ---------------------------------------------------------------- helpers
    def _pre_login_session(
        self, profile: AuthProfile, now: datetime
    ) -> tuple[dict[str, str], list[str], list[Evidence]]:
        """GET the pre-login page once and return its session cookies and evidence.

        Empty when no page is declared or the fetch is blocked or not 2xx, so a
        normal login proceeds without carried cookies and no fixation is judged.
        """

        if profile.session_init_path is None:
            return {}, [], []
        target = login_target(profile)
        intent = ActionIntent(
            action_id=f"act_auth_init_{_exchange_hash(profile, 'init')[:12]}",
            assessment_id=profile.assessment_id,
            task_id=login_task_id(profile.assessment_id, profile.profile_id),
            action_type=ActionType.HTTP_REQUEST,
            target=Target(origin=target.origin, path=profile.session_init_path, method="GET"),
            auth_profile=profile.profile_id,
            risk_level=RiskLevel.PASSIVE,
            purpose=f"Pre-login session page for profile {profile.profile_id}",
            expected_evidence=["http_exchange"],
        )
        response = self._proxy.forward(
            {
                "assessment_id": profile.assessment_id,
                "intent": intent.model_dump(mode="json"),
                "headers": {"accept": "*/*", "user-agent": "kairos-worker/0.1"},
                "body_b64": None,
            },
            proxy_token=self._proxy_token,
        )
        set_cookie = _header(dict(response.headers), "set-cookie") or ""
        cookies = session_cookies(set_cookie)
        values = list(_all_cookies(set_cookie).values())
        evidence = self._capture(profile, intent, response, "session_init", now, values)
        if (
            self._blocked(response) is not None
            or response.status is None
            or not 200 <= response.status < 300
        ):
            return {}, values, [evidence] if evidence is not None else []
        return cookies, values, [evidence] if evidence is not None else []

    @staticmethod
    def _blocked(response: ForwardResponse) -> ErrorCode | None:
        if response.decision.decision is not Decision.ALLOW:
            return ErrorCode.SCOPE_VIOLATION
        if response.error_code is not None:
            try:
                return ErrorCode(response.error_code)
            except ValueError:
                return ErrorCode.WORKER_FAILURE
        return None

    def _extract_token(self, profile: AuthProfile, response: ForwardResponse) -> str | None:
        headers = dict(response.headers)
        source = profile.session_token_source
        name = str(profile.session_token_name) if profile.session_token_name else ""
        if source is SessionTokenSource.COOKIE:
            return _cookie_value(_header(headers, "set-cookie") or "", name)
        if source is SessionTokenSource.HEADER:
            return _header(headers, name)
        if source is SessionTokenSource.JSON_BODY:
            if response.body_b64 is None:
                return None
            try:
                body = base64.b64decode(response.body_b64, validate=True)
                payload = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                return None
            value = _json_path(payload, name)
            return str(value) if isinstance(value, (str, int)) else None
        # SessionTokenSource.NONE: the probe relies on a cookie the proxy cannot
        # persist, so there is no reusable session for authenticated replay.
        return None

    def _identity_matches(
        self, profile: AuthProfile, response: ForwardResponse, username: str
    ) -> bool:
        if profile.identity_json_path is None or profile.identity_secret_ref is None:
            return True
        if response.body_b64 is None:
            return False
        try:
            body = base64.b64decode(response.body_b64, validate=True)
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return False
        expected = _run(self._secrets.resolve(profile.identity_secret_ref))
        return bool(_json_path(payload, profile.identity_json_path) == expected)

    def _capture(
        self,
        profile: AuthProfile,
        intent: ActionIntent,
        response: ForwardResponse,
        purpose: str,
        now: datetime,
        hidden: list[str],
    ) -> Evidence | None:
        if response.request_b64 is None or response.response_b64 is None:
            return None
        raw_request = base64.b64decode(response.request_b64, validate=True)
        raw_response = base64.b64decode(response.response_b64, validate=True)
        safe_request = sanitize_request_bytes(raw_request, intent, self._secrets, hidden)
        safe_response = sanitize_response_bytes(raw_response, hidden)
        prefix = f"raw/{profile.assessment_id}/{profile.profile_id}/{purpose}"
        request_key = f"{prefix}/{sha256_hex(safe_request)[:16]}/request.json"
        response_key = f"{prefix}/{sha256_hex(safe_response)[:16]}/response.json"
        _run(self._objects.put(request_key, safe_request, "application/json"))
        _run(self._objects.put(response_key, safe_response, "application/json"))
        evidence_id = f"evd_auth_{_exchange_hash(profile, purpose)[:16]}"
        return Evidence(
            evidence_id=evidence_id,
            assessment_id=profile.assessment_id,
            task_id=intent.task_id,
            type=EvidenceType.HTTP_EXCHANGE,
            target=EvidenceTarget(
                url=f"{intent.target.origin}{intent.target.path}",
                method=intent.target.method,
            ),
            context=EvidenceContext(auth_profile=profile.profile_id),
            artifacts=EvidenceArtifacts(
                request_ref=f"object://{request_key}",
                response_ref=f"object://{response_key}",
            ),
            integrity=EvidenceIntegrity(
                request_hash=sha256_hex(safe_request),
                response_hash=sha256_hex(safe_response),
            ),
            observed_at=now,
        )

    @staticmethod
    def _with_evidence(
        result: AuthenticationResult, evidence: list[Evidence]
    ) -> AuthenticationResult:
        if not evidence or result.evidence_ids:
            return result
        return result.model_copy(update={"evidence_ids": [item.evidence_id for item in evidence]})

    @staticmethod
    def _failed(
        profile: AuthProfile,
        now: datetime,
        code: ErrorCode,
        *,
        probe_status: int | None = None,
    ) -> AuthenticationResult:
        return AuthenticationResult(
            assessment_id=profile.assessment_id,
            profile_id=profile.profile_id,
            status=AuthenticationStatus.FAILED,
            evidence_ids=[],
            error_code=code,
            probe_status=probe_status,
            observed_at=now,
        )
