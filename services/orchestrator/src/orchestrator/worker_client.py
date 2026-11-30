"""Worker control-plane client. Target traffic never traverses this client."""

from __future__ import annotations

from typing import Any

import httpx

WORKER_AUTH_HEADER = "X-Kairos-Worker-Token"


class WorkerUnavailable(RuntimeError):
    """Raised when the isolated worker cannot accept a control request."""


class WorkerClient:
    """Minimal HTTP client for the isolated worker's control API."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._transport = transport

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health", expect={200})

    def preflight(self, *, assessment_id: str, origin: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/preflight",
            expect={200},
            json={"assessment_id": assessment_id, "origin": origin},
        )

    def authenticate(self, *, assessment_id: str, profile: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST",
            "/authenticate",
            expect={200},
            json={"assessment_id": assessment_id, "profile": profile},
        )

    def execute(self, *, intent: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST",
            "/execute",
            expect={200},
            json={"intent": intent},
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        expect: set[int],
        json: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {WORKER_AUTH_HEADER: self._token or ""}
        try:
            if self._transport is None:
                response = httpx.request(
                    method,
                    f"{self._base_url}{path}",
                    headers=headers,
                    timeout=self._timeout,
                    json=json,
                )
            else:
                with httpx.Client(
                    base_url=self._base_url,
                    transport=self._transport,
                    timeout=self._timeout,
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
