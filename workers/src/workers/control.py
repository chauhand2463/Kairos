"""Worker control API. It calls the proxy, stores evidence, and never writes PostgreSQL."""

from __future__ import annotations

import asyncio
import base64
import hmac
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx
from evidence.hashing import canonical_json_bytes, sha256_hex
from evidence.object_store import LocalContentObjectStore
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status
from policy_engine.redaction import redact_bytes
from policy_engine.secrets import EncryptedLocalSecretStore

from contracts.action import ActionIntent
from contracts.assessment import AuthProfile
from contracts.enums import ErrorCode, EvidenceType, ExecutionStatus
from contracts.evidence import (
    Evidence,
    EvidenceArtifacts,
    EvidenceContext,
    EvidenceIntegrity,
    EvidenceTarget,
)
from contracts.execution import ExecutionResult
from contracts.interfaces import SecretStore
from workers.authentication import (
    AuthenticationService,
    NullSecretStore,
    resolve_headers,
    sanitize_request_bytes,
    sanitize_response_bytes,
    secret_values,
)
from workers.models import AuthenticateRequest, ExecuteRequest, ForwardResponse, PreflightRequest
from workers.settings import WorkerSettings
from workers.token import sign_token

PROXY_AUTH_HEADER = "Proxy-Authorization"
WORKER_AUTH_HEADER = "X-Kairos-Worker-Token"


class ProxyClient:
    """HTTP client for the scope-aware proxy; it never targets a lab directly.

    Each call presents a short-lived signed token (job_id + destination scope)
    in ``Proxy-Authorization``; the proxy verifies it before forwarding.
    """

    def __init__(
        self,
        base_url: str,
        signing_key: str | None,
        *,
        token_ttl_seconds: float = 120.0,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._signing_key = signing_key
        self._token_ttl_seconds = token_ttl_seconds
        self._timeout = timeout
        self._transport = transport

    def preflight(self, request: PreflightRequest) -> dict[str, Any]:
        # The proxy wraps its report as {"report": ...}. Return the report
        # itself so the worker control API exposes exactly one wrapper and
        # the runner can validate the payload as a PreflightReport.
        payload = self._post(
            "/preflight",
            request.model_dump(mode="json"),
            job_id=request.assessment_id,
            scope=request.origin,
            proxy_token=request.proxy_token,
        )
        report = payload.get("report")
        if not isinstance(report, dict):
            raise RuntimeError("proxy preflight response is missing the report")
        return report

    def forward(
        self, payload: dict[str, Any], *, proxy_token: str | None = None
    ) -> ForwardResponse:
        intent = payload.get("intent")
        target = intent.get("target", {}) if isinstance(intent, dict) else {}
        return ForwardResponse.model_validate(
            self._post(
                "/forward",
                payload,
                job_id=str(payload.get("assessment_id", "")),
                scope=str(target.get("origin", "")) if isinstance(target, dict) else "",
                proxy_token=proxy_token,
            )
        )

    def _proxy_token(self, job_id: str, scope: str) -> str | None:
        if not self._signing_key:
            return None
        return sign_token(
            signing_key=self._signing_key,
            job_id=job_id,
            scope=scope,
            ttl_seconds=self._token_ttl_seconds,
        )

    def _post(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        job_id: str,
        scope: str,
        proxy_token: str | None = None,
    ) -> dict[str, Any]:
        # A runner-minted token always wins: the worker then needs no signing
        # key at all, and the token is bound to exactly one destination.
        token = proxy_token or self._proxy_token(job_id, scope)
        headers = {PROXY_AUTH_HEADER: f"Bearer {token}" if token else ""}
        try:
            if self._transport is None:
                response = httpx.post(
                    f"{self._base_url}{path}",
                    json=payload,
                    headers=headers,
                    timeout=self._timeout,
                )
            else:
                with httpx.Client(
                    base_url=self._base_url,
                    transport=self._transport,
                    timeout=self._timeout,
                ) as client:
                    response = client.post(path, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise RuntimeError("egress proxy unavailable") from exc
        if response.status_code >= 400:
            raise RuntimeError(f"egress proxy returned {response.status_code}")
        body = response.json()
        if not isinstance(body, dict):
            raise RuntimeError("egress proxy returned a non-object response")
        return body


class Worker:
    """Execute one authorized HTTP probe and produce canonical evidence."""

    def __init__(
        self,
        proxy: ProxyClient,
        object_store: LocalContentObjectStore,
        settings: WorkerSettings,
        *,
        secrets: SecretStore | None = None,
        clock: datetime | None = None,
    ) -> None:
        self._proxy = proxy
        self._objects = object_store
        self._settings = settings
        self._secrets = secrets or NullSecretStore()
        self._clock = clock

    def preflight(self, request: PreflightRequest) -> dict[str, Any]:
        return self._proxy.preflight(request)

    def authenticate(
        self, profile: AuthProfile, *, proxy_token: str | None = None
    ) -> dict[str, Any]:
        fixed_clock = self._clock
        clock: Callable[[], datetime] | None = None
        if fixed_clock is not None:
            clock = lambda: fixed_clock  # noqa: E731 - tiny deterministic closure
        service = AuthenticationService(
            self._proxy,
            self._secrets,
            self._objects,
            self._settings,
            clock=clock,
            proxy_token=proxy_token,
        )
        result, evidence = service.authenticate(profile)
        return {
            "authentication": result.model_dump(mode="json"),
            "evidence": [item.model_dump(mode="json") for item in evidence],
        }

    def execute(self, intent: ActionIntent, *, proxy_token: str | None = None) -> dict[str, Any]:
        now = self._clock or datetime.now(UTC)
        headers = resolve_headers(
            self._secrets,
            intent,
            {"accept": "*/*", "user-agent": "kairos-worker/0.1"},
        )
        body_b64: str | None = None
        if intent.body_secret_refs:
            resolved_body = {
                name: asyncio.run(self._secrets.resolve(ref))
                for name, ref in intent.body_secret_refs.items()
            }
            body_b64 = base64.b64encode(canonical_json_bytes(resolved_body)).decode("ascii")
        elif intent.body_values:
            if intent.body_content_type == "application/x-www-form-urlencoded":
                encoded = urlencode(intent.body_values).encode("utf-8")
            else:
                encoded = canonical_json_bytes(intent.body_values)
            body_b64 = base64.b64encode(encoded).decode("ascii")
        headers = dict(headers)
        if body_b64 is not None:
            headers.setdefault("content-type", intent.body_content_type)
        payload = self._proxy.forward(
            {
                "assessment_id": intent.assessment_id,
                "intent": intent.model_dump(mode="json"),
                "headers": headers,
                "body_b64": body_b64,
            },
            proxy_token=proxy_token,
        )
        decision = payload.decision
        request_bytes = sanitize_request_bytes(
            self._decode(payload.request_b64), intent, self._secrets
        )
        request_key = (
            f"raw/{intent.assessment_id}/{intent.action_id}/"
            f"{sha256_hex(request_bytes)[:16]}/request.json"
        )
        request_ref = self._store(request_key, request_bytes, "application/json")

        response_ref: str | None = None
        evidence: Evidence | None = None
        if payload.response_b64 is not None and decision.decision.value == "ALLOW":
            response_bytes = sanitize_response_bytes(
                self._decode(payload.response_b64), secret_values(self._secrets, intent)
            )
            response_key = (
                f"raw/{intent.assessment_id}/{intent.action_id}/"
                f"{sha256_hex(response_bytes)[:16]}/response.json"
            )
            response_ref = self._store(response_key, response_bytes, "application/json")
            evidence_id = f"evd_{sha256_hex(canonical_json_bytes([intent.action_id, 'http']))[:20]}"
            evidence = Evidence(
                evidence_id=evidence_id,
                assessment_id=intent.assessment_id,
                task_id=intent.task_id,
                type=EvidenceType.HTTP_EXCHANGE,
                target=EvidenceTarget(
                    url=f"{intent.target.origin}{intent.target.path}",
                    method=intent.target.method,
                ),
                context=EvidenceContext(auth_profile=intent.auth_profile),
                artifacts=EvidenceArtifacts(
                    request_ref=request_ref,
                    response_ref=response_ref,
                ),
                integrity=EvidenceIntegrity(
                    request_hash=sha256_hex(request_bytes),
                    response_hash=sha256_hex(response_bytes),
                ),
                observed_at=now,
            )
            # Persist the pre-redacted combined view so evidence previews and
            # reports read a stored artifact instead of re-redacting raw bytes.
            redacted = (
                b"=== REQUEST (REDACTED) ===\n"
                + redact_bytes(request_bytes)
                + b"\n\n=== RESPONSE (REDACTED) ===\n"
                + redact_bytes(response_bytes)
            )
            # Stored files are never overwritten, so the name carries the content's hash:
            # a second run of the same action may well get another answer.
            redacted_key = (
                f"raw/{intent.assessment_id}/{intent.action_id}/"
                f"{sha256_hex(redacted)[:16]}/redacted.txt"
            )
            redacted_ref = self._store(redacted_key, redacted, "text/plain; charset=utf-8")
            evidence = evidence.model_copy(update={"redacted_ref": redacted_ref})

        status = ExecutionStatus.SUCCEEDED
        error: ErrorCode | None = None
        if decision.decision.value != "ALLOW":
            status = ExecutionStatus.BLOCKED
            error = self._error_code(payload.error_code)
        elif payload.error_code is not None:
            status = ExecutionStatus.FAILED
            error = self._error_code(payload.error_code)

        execution = ExecutionResult(
            execution_id=(
                f"exe_{sha256_hex(canonical_json_bytes([intent.action_id, self._settings.worker_id]))[:20]}"
            ),
            action_id=intent.action_id,
            assessment_id=intent.assessment_id,
            task_id=intent.task_id,
            status=status,
            error_code=error,
            started_at=now,
            finished_at=now,
            http_status=payload.status,
            request_ref=request_ref,
            response_ref=response_ref,
            evidence_refs=[evidence.evidence_id] if evidence is not None else [],
            worker_id=self._settings.worker_id,
            metadata={
                "decision": decision.decision.value,
                "policy_version": decision.policy_version,
                "resolved_ips": list(payload.resolved_ips),
            },
        )
        return {
            "execution": execution.model_dump(mode="json"),
            "evidence": None if evidence is None else evidence.model_dump(mode="json"),
            "decision": decision.model_dump(mode="json"),
        }

    def _store(self, key: str, data: bytes, content_type: str) -> str:
        """Store bytes and return their ref only if the store wrote exactly these bytes."""
        stored = asyncio.run(self._objects.put(key, data, content_type))
        if stored.sha256 != sha256_hex(data):
            raise RuntimeError(f"object store returned a different digest for {key}")
        return f"object://{key}"

    @staticmethod
    def _decode(value: str) -> bytes:
        return base64.b64decode(value, validate=True)

    @staticmethod
    def _error_code(value: str | None) -> ErrorCode:
        if value is not None:
            try:
                return ErrorCode(value)
            except ValueError:
                pass
        return ErrorCode.WORKER_FAILURE


def create_worker_app(
    settings: WorkerSettings | None = None,
    *,
    proxy: ProxyClient | None = None,
    object_store: LocalContentObjectStore | None = None,
    secrets: SecretStore | None = None,
) -> FastAPI:
    resolved = settings or WorkerSettings.from_env()
    secret_store = secrets or EncryptedLocalSecretStore(
        resolved.vault_path, resolved.vault_key_path
    )
    worker = Worker(
        proxy
        or ProxyClient(
            resolved.proxy_url,
            resolved.token_signing_key,
            timeout=resolved.proxy_answer_seconds,
        ),
        object_store or LocalContentObjectStore(resolved.object_root),
        resolved,
        secrets=secret_store,
    )
    app = FastAPI(title="KAIROS isolated worker", version="0.1.0")
    app.state.worker = worker
    app.state.settings = resolved

    def authorized(
        request: Request,
    ) -> None:
        expected = resolved.worker_token
        candidate = request.headers.get(WORKER_AUTH_HEADER)
        if not expected or candidate is None or not hmac.compare_digest(expected, candidate):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")

    router = APIRouter()

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "kairos-worker"}

    @router.post("/preflight", dependencies=[Depends(authorized)])
    def preflight(request: PreflightRequest) -> dict[str, Any]:
        try:
            return {"report": worker.preflight(request)}
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    @router.post("/authenticate", dependencies=[Depends(authorized)])
    def authenticate(request: AuthenticateRequest) -> dict[str, Any]:
        try:
            return worker.authenticate(request.profile, proxy_token=request.proxy_token)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    @router.post("/execute", dependencies=[Depends(authorized)])
    def execute(request: ExecuteRequest) -> dict[str, Any]:
        try:
            intent = ActionIntent.model_validate(request.intent)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="invalid ActionIntent",
            ) from exc
        try:
            return worker.execute(intent, proxy_token=request.proxy_token)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    app.include_router(router)
    return app


def main() -> None:
    import uvicorn

    settings = WorkerSettings.from_env()
    uvicorn.run(
        create_worker_app(settings),
        host=settings.host,
        port=settings.worker_port,
        log_level="info",
    )


if __name__ == "__main__":  # pragma: no cover
    main()
