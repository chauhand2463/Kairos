"""Post-deploy smoke checks for a public Kairos API.

This script does not deploy anything. It verifies that a deployment is actually
serving traffic and that authentication is still enforced. It fails loudly
(non-zero exit) on any mismatch, so a scheduled job or a post-deploy step can
never report a broken service as healthy.

Usage:
    KAIROS_PUBLIC_API_URL=https://api.example.com \
    KAIROS_API_TOKEN=... \
    uv run python scripts/check_public_api.py
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass

import httpx

DEFAULT_TIMEOUT = 10.0


class CheckFailure(RuntimeError):
    """A smoke check returned an unexpected result."""


@dataclass(frozen=True, slots=True)
class CheckResult:
    name: str
    status_code: int
    detail: str


def _expect(response: httpx.Response, status: int, name: str) -> httpx.Response:
    if response.status_code != status:
        raise CheckFailure(
            f"{name}: expected HTTP {status}, got {response.status_code}: {response.text[:300]}"
        )
    return response


def run_checks(base_url: str, token: str, client: httpx.Client) -> list[CheckResult]:
    """Run the read-only smoke checks against an already-constructed client."""

    root = base_url.rstrip("/")
    results: list[CheckResult] = []

    liveness = _expect(client.get(f"{root}/healthz"), 200, "liveness")
    results.append(CheckResult("liveness", liveness.status_code, "process is alive"))

    for path in ("/readyz", "/health"):
        # They describe the system, so a stranger must not read them.
        _expect(client.get(f"{root}{path}"), 401, f"{path} without a token")
    headers = {"Authorization": f"Bearer {token}"}

    readiness = _expect(client.get(f"{root}/readyz", headers=headers), 200, "readiness")
    payload = readiness.json()
    if not isinstance(payload, dict) or payload.get("ready") is not True:
        raise CheckFailure(f"readiness: service is not ready: {payload}")
    results.append(CheckResult("readiness", readiness.status_code, "all checks true"))

    health = _expect(client.get(f"{root}/health", headers=headers), 200, "health")
    results.append(CheckResult("health", health.status_code, "health endpoint reachable"))

    audit = _expect(client.post(f"{root}/audit/verify", headers=headers), 200, "audit chain")
    if audit.json().get("valid") is not True:
        raise CheckFailure(f"audit chain: the audit log was changed or damaged: {audit.json()}")
    results.append(CheckResult("audit_chain", audit.status_code, "audit log is unchanged"))

    unauthenticated = _expect(
        client.get(f"{root}/assessments", params={"limit": 1}),
        401,
        "authentication required",
    )
    results.append(
        CheckResult("auth_required", unauthenticated.status_code, "no token is rejected")
    )

    authenticated = _expect(
        client.get(
            f"{root}/assessments",
            params={"limit": 1},
            headers=headers,
        ),
        200,
        "authenticated read",
    )
    results.append(
        CheckResult("authenticated_read", authenticated.status_code, "token is accepted")
    )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("KAIROS_PUBLIC_API_URL", ""),
        help="public base URL, e.g. https://api.example.com",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("KAIROS_API_TOKEN", ""),
        help="operator API token (prefer the environment over the argument)",
    )
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)

    if not args.base_url:
        print("error: KAIROS_PUBLIC_API_URL (or --base-url) is required", file=sys.stderr)
        return 2
    if not args.token:
        print("error: KAIROS_API_TOKEN (or --token) is required", file=sys.stderr)
        return 2
    if not args.base_url.startswith(("https://", "http://")):
        print("error: base URL must be http(s)", file=sys.stderr)
        return 2

    try:
        with httpx.Client(timeout=args.timeout, follow_redirects=False) as client:
            results = run_checks(args.base_url, args.token, client)
    except (CheckFailure, httpx.HTTPError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    for result in results:
        print(f"ok  {result.name:<20} {result.status_code}  {result.detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
