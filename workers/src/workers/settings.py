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


def _token_signing_key_from_env() -> str | None:
    """Read the token signing key from an env var or a mounted secret file."""

    direct = os.environ.get("KAIROS_TOKEN_SIGNING_KEY")
    if direct:
        return direct
    path = os.environ.get("KAIROS_TOKEN_SIGNING_KEY_FILE")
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


def _cidr_list_from_env(name: str) -> list[str]:
    """Read a comma-separated list of CIDR/IP strings from an environment variable.

    Each entry is validated as a parseable IP network. Empty or unset variables
    yield an empty list, which means the ACL is not enforced for that route
    group (operator must configure explicitly for production).
    """
    raw = os.environ.get(name, "")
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
    return entries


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
    host: str = "127.0.0.1"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8118
    worker_port: int = 8120
    worker_id: str = "worker-local-1"
    timeout_seconds: float = 15.0
    max_response_bytes: int = 10_000_000
    max_global_concurrent_requests: int = 20
    vault_path: Path = Path(".kairos/secrets.bin")
    vault_key_path: Path | None = None
    # Source-IP ACLs (Finding 7). Comma-separated CIDR/IP lists read from env.
    proxy_allowed_source_cidrs: list[str] = field(default_factory=list)
    management_allowed_source_cidrs: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> WorkerSettings:
        return cls(
            api_url=os.environ.get("KAIROS_API_URL", "http://127.0.0.1:8000"),
            api_token=os.environ.get("KAIROS_API_TOKEN"),
            worker_token=os.environ.get("KAIROS_WORKER_TOKEN"),
            token_signing_key=_token_signing_key_from_env(),
            control_plane_deny_list=_control_plane_deny_list_from_env(),
            proxy_url=os.environ.get("KAIROS_PROXY_URL", "http://127.0.0.1:8118"),
            object_root=Path(os.environ.get("KAIROS_OBJECT_ROOT", ".kairos/objects")),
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
            proxy_allowed_source_cidrs=_cidr_list_from_env("KAIROS_PROXY_ALLOWED_SOURCE_CIDRS"),
            management_allowed_source_cidrs=_cidr_list_from_env(
                "KAIROS_MANAGEMENT_ALLOWED_SOURCE_CIDRS"
            ),
        )

    def __repr__(self) -> str:
        return (
            "WorkerSettings("
            f"api_url={self.api_url!r}, "
            f"object_root={str(self.object_root)!r}, "
            f"worker_id={self.worker_id!r}"
            ")"
        )
