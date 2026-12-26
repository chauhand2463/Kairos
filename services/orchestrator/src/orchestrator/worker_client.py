"""Worker control-plane client. Target traffic never traverses this client."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx

WORKER_AUTH_HEADER = "X-Kairos-Worker-Token"
# Shorter than the runner's claim grace, so nobody repeats a task still being waited for.
ANSWER_MARGIN_SECONDS = 25.0


class WorkerUnavailable(RuntimeError):
    """Raised when the isolated worker cannot accept a control request."""


class WorkerClient:
    """Minimal HTTP client for the isolated worker's control API.

    When a proxy-token signing key is configured, every request carries a
    fresh short-lived ``Proxy-Authorization`` token minted here for exactly
    the intended destination, so the worker itself holds no signing material.
    """

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        timeout: float = 40.0,
        transport: httpx.BaseTransport | None = None,
        signing_key: str | None = None,
        proxy_token_ttl_seconds: float = 120.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._transport = transport
        self._signing_key = signing_key
        self._proxy_token_ttl_seconds = proxy_token_ttl_seconds

    def _proxy_token(self, job_id: str, scope: str) -> str | None:
        if not self._signing_key or not job_id or not scope:
            return None
        from workers.token import sign_token

        return sign_token(
            signing_key=self._signing_key,
            job_id=job_id,
            scope=scope,
            ttl_seconds=self._proxy_token_ttl_seconds,
        )

    @staticmethod
    def _origin_of(url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:
            return ""
        host = parts.hostname
        if not host or parts.scheme not in ("http", "https"):
            return ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        host_text = f"[{host}]" if ":" in host else host
        return f"{parts.scheme}://{host_text}:{port}"

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health", expect={200})

    def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/preflight",
            expect={200},
            json={
                "assessment_id": assessment_id,
                "origin": origin,
                "proxy_token": self._proxy_token(assessment_id, origin),
            },
        )

    def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
        login_url = str(profile.get("login_url") or "")
        return self._request(
            "POST",
            "/authenticate",
            expect={200},
            json={
                "assessment_id": assessment_id,
                "profile": profile,
                "proxy_token": self._proxy_token(assessment_id, self._origin_of(login_url)),
            },
        )

    def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
        target = intent.get("target", {}) if isinstance(intent, dict) else {}
        scope = str(target.get("origin", "")) if isinstance(target, dict) else ""
        return self._request(
            "POST",
            "/execute",
            expect={200},
            json={
                "intent": intent,
                "proxy_token": self._proxy_token(str(intent.get("assessment_id", "")), scope),
            },
            timeout=max(self._timeout, intent.get("timeout_seconds", 0) + ANSWER_MARGIN_SECONDS),
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        expect: set[int],
        json: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        headers = {WORKER_AUTH_HEADER: self._token or ""}
        try:
            if self._transport is None:
                response = httpx.request(
                    method,
                    f"{self._base_url}{path}",
                    headers=headers,
                    timeout=timeout or self._timeout,
                    json=json,
                )
            else:
                with httpx.Client(
                    base_url=self._base_url,
                    transport=self._transport,
                    timeout=timeout or self._timeout,
                ) as client:
                    response = client.request(method, path, headers=headers, json=json)
        except httpx.HTTPError as exc:
            raise WorkerUnavailable(str(exc)) from exc
        if response.status_code not in expect:
            raise WorkerUnavailable(f"worker returned {response.status_code} for {method} {path}")
        payload = response.json()
        if not isinstance(payload, dict):
            raise WorkerUnavailable("worker returned a non-object response")
        return payload
