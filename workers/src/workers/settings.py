"""Environment-driven settings for the worker and egress proxy.

The egress proxy no longer connects to PostgreSQL directly. It sends audit
events, outbox events, and traffic records to the control-plane API over HTTP,
and authenticates workers with short-lived signed tokens instead of a single
static shared secret.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path


def _secret_from_env(env_var: str, file_env_var: str) -> str | None:
    """Read a secret from an env var or a mounted secret file."""

    direct = os.environ.get(env_var)
    if direct:
        return direct
    path = os.environ.get(file_env_var)
    if path:
        value = Path(path).read_text(encoding="utf-8").strip()
        return value or None
    return None


def _control_plane_deny_list_from_env() -> list[str]:
    """Read CIDR/IP addresses that the proxy is never allowed to connect to.

    These are control-plane addresses (PostgreSQL, API, internal services)
    that must never be reachable from the proxy, even if they appear in an
    assessment's engagement rules. This is defense in depth: the engagement
    rules engine is the primary allowlist, this deny list is the backstop.
    """
    raw = os.environ.get("KAIROS_PROXY_DENY_LIST", "")
    entries: list[str] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        # Validate it's a parseable IP/CIDR so a bad config can't silently open
        # access. Individual IPs are stored as /32 or /128 CIDRs.
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"invalid proxy deny list entry: {item!r}") from None
        entries.append(item)
    return entries


def _cidr_list_from_env(name: str) -> tuple[list[str], bool]:
    """Read a comma-separated list of CIDR/IP strings from an environment variable.

    Returns ``(entries, configured)`` where ``configured`` is True when the
    environment variable was explicitly set (even to an empty string).
    Each entry is validated as a parseable IP network. An unset variable
    yields ``([], False)`` (no enforcement, backward compatible). An explicitly
    empty variable yields ``([], True)`` which means fail-closed: deny all.
    Invalid CIDRs raise ``ValueError`` so a bad config cannot silently open
    access.
    """
    raw = os.environ.get(name)
    if raw is None:
        return [], False
    entries: list[str] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"invalid {name} entry: {item!r}") from None
        entries.append(item)
    return entries, True


# For the proxy's own control-plane calls, on top of the target's time.
PROXY_ANSWER_MARGIN_SECONDS = 15.0


@dataclass(frozen=True, slots=True)
class WorkerSettings:
    """Runtime configuration for the worker and egress proxy.

    The proxy does not connect to PostgreSQL. It sends audit events, outbox
    events, and traffic records to the control-plane API over HTTP.
    """

    api_url: str
    api_token: str | None
    worker_token: str | None
    token_signing_key: str | None
    control_plane_deny_list: list[str]
    proxy_url: str
    object_root: Path
    # Dedicated token used by the egress proxy to call its control-plane
    # endpoints. The operator API token is never substituted for it.
    proxy_api_token: str | None = None
    # Playwright server that opens pages (ADR 024). Without it, no page is opened.
    browser_url: str | None = None
    host: str = "127.0.0.1"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8118
    worker_port: int = 8120
    worker_id: str = "worker-local-1"
    # How long the proxy waits for a target. The worker waits longer for the proxy
    # and the runner longer still, so nobody gives up on a request in progress.
    timeout_seconds: float = 15.0
    max_response_bytes: int = 10_000_000
    max_global_concurrent_requests: int = 20
    vault_path: Path = Path(".kairos/secrets.bin")
    vault_key_path: Path | None = None
    # Source-IP ACLs (Finding 7). Comma-separated CIDR/IP lists read from env.
    proxy_allowed_source_cidrs: list[str] = field(default_factory=list)
    management_allowed_source_cidrs: list[str] = field(default_factory=list)
    # Whether the corresponding ACL env var was explicitly configured.
    # When True and the CIDR list is empty, the middleware denies all requests
    # for that route group (fail-closed). When False, no enforcement happens
    # (backward compatible for development).
    _proxy_acl_configured: bool = field(default=False)
    _management_acl_configured: bool = field(default=False)

    @property
    def proxy_answer_seconds(self) -> float:
        """How long the worker waits for the proxy to answer."""

        return self.timeout_seconds + PROXY_ANSWER_MARGIN_SECONDS

    @classmethod
    def from_env(cls) -> WorkerSettings:
        proxy_cidrs, proxy_configured = _cidr_list_from_env("KAIROS_PROXY_ALLOWED_SOURCE_CIDRS")
        management_cidrs, management_configured = _cidr_list_from_env(
            "KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS"
        )
        return cls(
            api_url=os.environ.get("KAIROS_API_URL", "http://127.0.0.1:8000"),
            api_token=_secret_from_env("KAIROS_API_TOKEN", "KAIROS_API_TOKEN_FILE"),
            proxy_api_token=_secret_from_env(
                "KAIROS_PROXY_API_TOKEN", "KAIROS_PROXY_API_TOKEN_FILE"
            ),
            worker_token=_secret_from_env("KAIROS_WORKER_TOKEN", "KAIROS_WORKER_TOKEN_FILE"),
            token_signing_key=_secret_from_env(
                "KAIROS_TOKEN_SIGNING_KEY", "KAIROS_TOKEN_SIGNING_KEY_FILE"
            ),
            control_plane_deny_list=_control_plane_deny_list_from_env(),
            proxy_url=os.environ.get("KAIROS_PROXY_URL", "http://127.0.0.1:8118"),
            object_root=Path(os.environ.get("KAIROS_OBJECT_ROOT", ".kairos/objects")),
            browser_url=os.environ.get("KAIROS_BROWSER_URL") or None,
            host=os.environ.get("KAIROS_WORKER_HOST", "127.0.0.1"),
            proxy_host=os.environ.get(
                "KAIROS_PROXY_HOST", os.environ.get("KAIROS_WORKER_HOST", "127.0.0.1")
            ),
            proxy_port=int(os.environ.get("KAIROS_PROXY_PORT", "8118")),
            worker_port=int(os.environ.get("KAIROS_WORKER_PORT", "8120")),
            worker_id=os.environ.get("KAIROS_WORKER_ID", "worker-local-1"),
            timeout_seconds=float(os.environ.get("KAIROS_PROXY_TIMEOUT", "15")),
            max_response_bytes=int(os.environ.get("KAIROS_PROXY_MAX_RESPONSE_BYTES", "10000000")),
            max_global_concurrent_requests=int(
                os.environ.get("KAIROS_PROXY_MAX_GLOBAL_CONCURRENT_REQUESTS", "20")
            ),
            vault_path=Path(os.environ.get("KAIROS_VAULT_PATH", ".kairos/secrets.bin")),
            vault_key_path=(
                Path(env) if (env := os.environ.get("KAIROS_VAULT_KEY_PATH")) else None
            ),
            proxy_allowed_source_cidrs=proxy_cidrs,
            management_allowed_source_cidrs=management_cidrs,
            _proxy_acl_configured=proxy_configured,
            _management_acl_configured=management_configured,
        )

    def __repr__(self) -> str:
        return (
            "WorkerSettings("
            f"api_url={self.api_url!r}, "
            f"object_root={str(self.object_root)!r}, "
            f"worker_id={self.worker_id!r}"
            ")"
        )
